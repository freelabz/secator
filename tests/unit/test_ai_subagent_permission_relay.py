"""A subagent's permission requests go to its parent through the store. Only what the parent's run allows, or its user
approves when asked, comes back as an approval: the model of the parent alone can only deny.

The parent and the subagent are separate runs sharing one store (a dict-backed query engine)."""
import threading
import time

import pytest

from secator.definitions import ADDONS_ENABLED

if not ADDONS_ENABLED['ai']:
	pytest.skip('ai addon not installed', allow_module_level=True)

from secator.ai.agent import State
from secator.ai.guardrails import PermissionEngine
from secator.ai.interactivity import Answer, Frontend, Prompt, Subagent
from secator.ai.tools.base import Call, ToolError, lookup
from secator.ai.tools.jobs import Jobs
from secator.ai.tools.permissions import UNANSWERED_ASK, ask
from secator.ai.tools.pipeline import dispatch
from secator.ai.tools.subagent import relay, subagent_requests
from secator.output_types import Ai, Error
from tests.unit.test_ai_agent import make_run, started
from tests.unit.test_ai_session import FakeStore

RULES = {"allow": ["target({targets})"], "deny": [], "ask": ["target(*)"]}
SA, CHILD = 'sa-1a2b3c4d', 'child-session'


@pytest.fixture(autouse=True)
def fast_poll(monkeypatch):
	monkeypatch.setattr(Subagent, 'poll_interval', 0)


class Store(FakeStore):
	"""One store for both runs: what a run emits is stored with its own context, like a driver does."""

	def emit_for(self, session):
		def emit(item):
			self.docs.append({**item.toDict(), '_uuid': item._uuid or f'doc-{len(self.docs)}',
			                  '_context': {'session_id': session, **(item._context or {})}})
		return emit


class User(Frontend):
	"""A parent's front end somebody answers: every prompt gets ``answer`` and is recorded."""
	interactive = True

	def __init__(self, answer):
		self.answer, self.asked = answer, []

	def ask(self, prompt):
		yield from ()
		self.asked.append(prompt)
		return self._granted(prompt, Answer(self.answer))


class Asking:
	"""A subagent asking for one target in its own thread, as its call would, until its parent answers."""

	def __init__(self, tmp_path, store, target, timeout=5, parent_has_user=True):
		self.store, self.items, self.denial, self.target = store, [], 'unset', target
		self.aborted = threading.Event()
		self.run = make_run(tmp_path / 'child', frontend=Subagent(timeout), subagent=True, mode='scan',
		                    session_id=CHILD, _query_engine=store, emit=store.emit_for(CHILD),
		                    context={'ai_parent_interactive': parent_has_user},
		                    aborted=self.aborted.is_set, permission_engine=PermissionEngine(RULES, targets=['10.0.0.5']))
		self.thread = threading.Thread(target=self._ask, daemon=True)
		self.thread.start()
		for _ in range(300):
			if self.request() or not self.thread.is_alive():
				break
			time.sleep(0.01)

	def _ask(self):
		steps = ask(self.run, f"Target {self.target} requires approval", "target", self.target,
		            f"Action denied: target {self.target} not approved", command=f"httpx {self.target}")
		try:
			while True:
				item = next(steps)
				self.items.append(item)
				self.run.emit(item)
		except StopIteration as stop:
			self.denial = stop.value
		except BaseException as e:  # noqa: BLE001 - a stop
			self.denial = e

	def request(self):
		return next((d for d in self.store.docs if d['ai_type'] == 'permission' and d['_context']['session_id'] == CHILD),
		            None)

	def result(self):
		self.thread.join(5)
		assert not self.thread.is_alive()
		return self.denial


def _parent(tmp_path, store, frontend=None, targets=('10.0.0.5', '10.0.0.6')):
	run = make_run(tmp_path / 'parent', frontend=frontend or Frontend(), mode='scan', session_id='parent',
	               _query_engine=store, emit=store.emit_for('parent'),
	               permission_engine=PermissionEngine(RULES, targets=list(targets)))
	run.subagents[SA] = {'session': CHILD, 'ended': False}
	return run


def _answer(parent, **args):
	"""The items of one message_subagent call and its model-facing result."""
	call = Call('message_subagent', {'subagent_id': SA, **args}, id='m1')
	items = list(dispatch(call, parent))
	errors = [i.message for i in items if isinstance(i, Error)]
	return items, errors[0] if errors else lookup('message_subagent').empty_result(call)


def _request_id(child):
	return child.request()['extra_data']['request_id']


class TestRequest:

	def test_the_call_waits_on_a_doc_of_its_session_its_parent_sees(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		parent = _parent(tmp_path, store, frontend=User('allow'))
		doc = child.request()
		assert child.thread.is_alive() and doc['status'] == 'pending'
		assert doc['extra_data']['to'] == 'parent' and doc['extra_data']['value'] == '10.9.9.9'
		notes = [i for i in relay(parent) if isinstance(i, Ai) and i.ai_type == 'note']
		assert [n.content for n in notes] == [f'Permission request from subagent {SA}: Target 10.9.9.9 requires approval']
		assert not list(relay(parent))   # shown once
		rid = _request_id(child)
		status = Jobs().status(subagent_requests(parent))
		assert f'PERMISSION REQUEST {rid} from {SA}, waiting: Target 10.9.9.9 requires approval (httpx 10.9.9.9)' in status
		child.aborted.set()
		child.result()

	def test_what_the_parent_rules_allow_is_approved_without_anyone(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.0.0.6')   # one of the parent's targets
		frontend = User('deny')
		parent = _parent(tmp_path, store, frontend=frontend)
		assert not list(relay(parent)) and not frontend.asked
		assert child.result() is None
		assert child.run.permission_engine.check_value('target', '10.0.0.6').decision == 'allow'
		assert child.items[-1].content == 'Parent approved: Target 10.0.0.6 requires approval'

	def test_with_no_user_in_the_parent_run_nothing_is_asked(self, tmp_path):
		"""Its parent's model could only deny: denied at once, unanswered, as when nobody can approve."""
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9', parent_has_user=False)
		denial = child.result()
		assert denial.unanswered and UNANSWERED_ASK in denial and not store.docs

	def test_a_parent_without_a_user_denies_it_unanswered(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		parent = _parent(tmp_path, store)
		assert not list(relay(parent))
		denial = child.result()
		assert denial.unanswered and UNANSWERED_ASK in denial
		assert child.request()['answer'] == '' and child.request()['extra_data']['answered_by'] == 'parent'

	def test_a_parent_waiting_on_its_jobs_answers_meanwhile(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.0.0.6')
		parent = _parent(tmp_path, store)
		parent.jobs.jobs = {'bg-1': type('J', (), {'running': True, 'seen': False, 'announced': False})()}
		agent = started(parent)
		calls = []

		def pause(seconds):
			calls.append(seconds)
			parent.jobs.jobs['bg-1'].running = len(calls) < 3

		agent.pause = pause
		list(agent.steps[State.WAIT]())
		assert child.result() is None   # answered while the parent waited

	def test_other_prompts_are_not_asked(self, tmp_path):
		store = Store()
		run = make_run(tmp_path, frontend=Subagent(), subagent=True, _query_engine=store)
		steps = run.backend.ask(Prompt('stopped', 'next?'))
		with pytest.raises(StopIteration) as stop:
			next(steps)
		assert stop.value.value is None and not store.docs


class TestGuardrail:

	def test_allow_of_what_the_parent_was_allowed_since(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		frontend = User('deny')
		parent = _parent(tmp_path, store, frontend=frontend)
		parent.permission_engine.add_runtime_allow([('target', '10.9.9.9')])
		_, result = _answer(parent, request_id=_request_id(child), decision='allow')
		assert not frontend.asked and result == f'Approved: {SA} runs the call.'
		assert child.result() is None
		assert child.run.permission_engine.check_value('target', '10.9.9.9').decision == 'allow'

	def test_model_allow_without_the_permission_and_nobody_to_ask_is_a_denial(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		parent = _parent(tmp_path, store)
		_, result = _answer(parent, request_id=_request_id(child), decision='allow')
		assert result.startswith('Denied: you do not have this permission yourself and no user can approve it')
		denial = child.result()
		assert denial == 'Action denied: target 10.9.9.9 not approved' and not denial.unanswered
		assert parent.permission_engine.check_value('target', '10.9.9.9').decision == 'ask'

	@pytest.mark.parametrize('user, granted', [('allow', True), ('deny', False)])
	def test_otherwise_the_parent_user_decides_in_the_parent_prompt(self, tmp_path, user, granted):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		frontend = User(user)
		parent = _parent(tmp_path, store, frontend=frontend)
		_, result = _answer(parent, request_id=_request_id(child), decision='allow')
		[asked] = frontend.asked
		assert (asked.kind, asked.ptype, asked.value) == ('permission', 'target', '10.9.9.9')
		assert asked.question == f'Permission request from subagent {SA}: Target 10.9.9.9 requires approval'
		assert asked.command == f'subagent {SA}: httpx 10.9.9.9'
		assert result == (f'Approved: {SA} runs the call.' if granted else
		                  f'Denied: the user did not approve it; {SA} is told its call was not approved.')
		assert (child.result() is None) is granted
		assert (parent.permission_engine.check_value('target', '10.9.9.9').decision == 'allow') is granted

	def test_the_value_is_the_stored_request_never_an_argument(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		frontend = User('allow')
		parent = _parent(tmp_path, store, frontend=frontend)
		_answer(parent, request_id=_request_id(child), decision='allow', value='*', target='*')
		assert [p.value for p in frontend.asked] == ['10.9.9.9']
		child.result()

	def test_a_shell_command_the_user_approved_is_the_parent_run_own(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		child.request()['extra_data'].update(permission_type='shell', value='python3 -c "print(1)"',
		                                     command='python3 -c "print(1)"')
		parent = _parent(tmp_path, store, frontend=User('allow'))
		_answer(parent, request_id=_request_id(child), decision='allow')
		assert 'python3 -c "print(1)"' in parent.permission_engine.approved_shell_commands
		child.result()

	def test_a_deny_never_asks_and_its_note_comes_first(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		frontend = User('allow')
		parent = _parent(tmp_path, store, frontend=frontend)
		items, result = _answer(parent, request_id=_request_id(child), decision='deny', text='Use the in-scope host')
		assert result == f'Denied: {SA} is told its call was not approved.' and not frontend.asked
		[steer] = [i for i in items if isinstance(i, Ai) and i.ai_type == 'steer']
		assert steer._context['session_id'] == CHILD and steer.extra_data['from'] == 'parent'
		assert child.result() == 'Action denied: target 10.9.9.9 not approved'

	@pytest.mark.parametrize('args, error', [
		({'request_id': 'r-00000000', 'decision': 'allow'}, 'has no pending permission request'),
		({'decision': 'allow_all'}, "decision 'allow' or 'deny'"),
		({}, "decision 'allow' or 'deny'"),
	])
	def test_refused_answers_leave_it_pending(self, tmp_path, args, error):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		parent = _parent(tmp_path, store, frontend=User('allow'))
		_, result = _answer(parent, **{'request_id': _request_id(child), **args})
		assert error in result and child.request()['status'] == 'pending'
		child.aborted.set()
		child.result()

	def test_an_answer_to_a_request_no_longer_waiting_sends_nothing(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		parent = _parent(tmp_path, store, frontend=User('allow'))
		call = Call('message_subagent', {'subagent_id': SA, 'request_id': _request_id(child), 'decision': 'deny',
		                                 'text': 'x'}, id='m')
		list(lookup('message_subagent').preflight(call, parent) or [])
		child.request()['status'] = 'timed_out'   # e.g. the subagent was stopped meanwhile
		with pytest.raises(ToolError, match='no longer waits'):
			list(lookup('message_subagent').run(call, parent))
		child.aborted.set()
		child.result()


class TestEnd:

	def test_a_stopped_subagent_gives_up_its_request(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		child.aborted.set()
		child.result()
		assert child.request()['status'] == 'timed_out'

	def test_the_timeout_is_an_unanswered_denial(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9', timeout=0.2)
		assert child.result().unanswered and child.request()['status'] == 'timed_out'

	def test_the_parent_ending_denies_what_waits(self, tmp_path):
		store = Store()
		child = Asking(tmp_path, store, '10.9.9.9')
		parent = _parent(tmp_path, store, frontend=User('allow'))
		started(parent).finish(State.DONE)
		assert child.result().unanswered
		assert child.items[-1].content == 'Parent denied: Target 10.9.9.9 requires approval'
