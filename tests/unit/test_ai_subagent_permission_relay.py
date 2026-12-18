"""A subagent's permission requests go to its parent, and only what the parent's run allows, or its user approves
when asked, comes back as an approval. The model of the parent alone can only deny.

What needs nobody is answered at once on the subagent's side: what the parent's rules allow is approved, and with
nobody to approve it in the parent's run it is denied as before (unanswered). The rest waits for the parent."""
import threading

import pytest

from secator.definitions import ADDONS_ENABLED

if not ADDONS_ENABLED['ai']:
	pytest.skip('ai addon not installed', allow_module_level=True)

from secator.ai.agent import State
from secator.ai.guardrails import PermissionEngine
from secator.ai.interactivity import Answer, Frontend, ParentChannel, Prompt, Subagent
from secator.ai.tools.base import Call, ToolError, lookup
from secator.ai.tools.permissions import UNANSWERED_ASK, ask
from secator.ai.tools.pipeline import dispatch
from secator.ai.tools.subagent import SubagentHandle, parent_decision, request_notes, requests_block, subagent_requests
from secator.output_types import Error
from tests.unit.test_ai_agent import make_run, started

RULES = {"allow": ["target({targets})"], "deny": [], "ask": ["target(*)"]}
SA = 'sa-1a2b3c4d'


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

	def __init__(self, tmp_path, target, parent=None):
		self.channel = ParentChannel(decide=parent and (lambda prompt: parent_decision(parent, prompt)))
		self.aborted = threading.Event()
		self.run = make_run(tmp_path / 'child', frontend=Subagent(self.channel), subagent=True, mode='scan',
		                    aborted=self.aborted.is_set, permission_engine=PermissionEngine(RULES, targets=['10.0.0.5']))
		self.items, self.denial, self.target = [], 'unset', target
		self.thread = threading.Thread(target=self._ask, daemon=True)
		self.thread.start()
		for _ in range(200):
			if self.items or not self.thread.is_alive():   # its note is shown once its request is added
				break
			threading.Event().wait(0.01)
		self.request = self.channel.requests[0] if self.channel.requests else None

	def _ask(self):
		steps = ask(self.run, f"Target {self.target} requires approval", "target", self.target,
		            f"Action denied: target {self.target} not approved", command=f"httpx {self.target}")
		while True:
			try:
				self.items.append(next(steps))
			except StopIteration as stop:
				self.denial = stop.value
				return

	def result(self):
		self.thread.join(5)
		assert not self.thread.is_alive()
		return self.denial


def _parent(tmp_path, frontend=None, targets=('10.0.0.5', '10.0.0.6')):
	return make_run(tmp_path / 'parent', frontend=frontend or Frontend(), mode='scan',
	                permission_engine=PermissionEngine(RULES, targets=list(targets)))


def _answer(parent, **args):
	"""The items of one message_subagent call and its model-facing result."""
	from secator.ai.tools.base import lookup
	call = Call('message_subagent', {'subagent_id': SA, **args}, id='m1')
	items = list(dispatch(call, parent))
	errors = [i.message for i in items if isinstance(i, Error)]
	return items, errors[0] if errors else lookup('message_subagent').empty_result(call)


class TestRequest:

	def test_the_call_waits_and_its_parent_sees_the_request(self, tmp_path):
		parent = _parent(tmp_path, frontend=User('allow'))
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		assert child.thread.is_alive()   # the call waits
		assert child.items[0].content == 'Asked the parent agent: Target 10.9.9.9 requires approval'
		assert subagent_requests(parent) == [(SA, child.request)]
		block = requests_block(parent)
		assert f'PERMISSION REQUEST r-1 from {SA}, waiting: Target 10.9.9.9 requires approval (httpx 10.9.9.9)' in block
		assert block.startswith('<subagent_requests>') and 'message_subagent(subagent_id, request_id' in block
		assert [n.content for n in request_notes(parent)] == [
			f'Permission request from subagent {SA}: Target 10.9.9.9 requires approval']
		assert not list(request_notes(parent))  # once
		child.request.resolve(None)
		child.result()

	def test_what_the_parent_rules_allow_needs_nobody(self, tmp_path):
		parent = _parent(tmp_path, frontend=User('deny'))
		child = Asking(tmp_path, '10.0.0.6', parent)   # one of the parent's targets
		assert child.result() is None and child.request is None and not parent.backend.asked and not child.items
		assert child.run.permission_engine.check_value('target', '10.0.0.6').decision == 'allow'

	def test_with_nobody_to_approve_it_in_the_parent_run_it_is_denied_at_once(self, tmp_path):
		"""The model of a parent with no user could only deny: the call is denied as before, unanswered."""
		parent = _parent(tmp_path)
		child = Asking(tmp_path, '10.9.9.9', parent)
		denial = child.result()
		assert denial.unanswered and UNANSWERED_ASK in denial and child.request is None
		assert parent.permission_engine.check_value('target', '10.9.9.9').decision == 'ask'

	def test_other_prompts_are_not_relayed(self, tmp_path):
		run = make_run(tmp_path, frontend=Subagent(ParentChannel()), subagent=True)
		steps = run.backend.ask(Prompt('stopped', 'next?'))
		with pytest.raises(StopIteration) as stop:
			next(steps)
		assert stop.value.value is None and not run.backend.channel.requests


class TestGuardrail:

	def test_allow_of_what_the_parent_was_allowed_since(self, tmp_path):
		frontend = User('deny')
		parent = _parent(tmp_path, frontend=frontend)
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		parent.permission_engine.add_runtime_allow([('target', '10.9.9.9')])   # e.g. approved for another call meanwhile
		_, result = _answer(parent, request_id='r-1', decision='allow')
		assert not frontend.asked
		assert result == f'Approved: {SA} runs the call.'
		assert child.result() is None
		assert child.run.permission_engine.check_value('target', '10.9.9.9').decision == 'allow'
		assert child.items[-1].content == 'Parent approved: Target 10.9.9.9 requires approval'

	def test_model_allow_without_the_permission_and_nobody_to_ask_is_a_denial(self, tmp_path):
		parent = _parent(tmp_path)
		child = Asking(tmp_path, '10.9.9.9')   # pending (e.g. its parent lost its user since)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		_, result = _answer(parent, request_id='r-1', decision='allow')
		assert result.startswith('Denied: you do not have this permission yourself and no user can approve it')
		denial = child.result()
		assert denial == 'Action denied: target 10.9.9.9 not approved' and not denial.unanswered
		assert child.run.permission_engine.check_value('target', '10.9.9.9').decision == 'ask'
		assert parent.permission_engine.check_value('target', '10.9.9.9').decision == 'ask'

	@pytest.mark.parametrize('user, granted', [('allow', True), ('deny', False)])
	def test_otherwise_the_parent_user_decides_in_the_parent_prompt(self, tmp_path, user, granted):
		frontend = User(user)
		parent = _parent(tmp_path, frontend=frontend)
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		_, result = _answer(parent, request_id='r-1', decision='allow')
		[asked] = frontend.asked
		assert (asked.kind, asked.ptype, asked.value) == ('permission', 'target', '10.9.9.9')
		assert asked.question == f'Permission request from subagent {SA}: Target 10.9.9.9 requires approval'
		assert asked.command == f'subagent {SA}: httpx 10.9.9.9'
		assert result == (f'Approved: {SA} runs the call.' if granted else
		                  f'Denied: the user did not approve it; {SA} is told its call was not approved.')
		assert (child.result() is None) is granted
		# what the user approved is this conversation's: the parent holds it, its subagents read it live
		assert (parent.permission_engine.check_value('target', '10.9.9.9').decision == 'allow') is granted

	def test_a_shell_command_the_user_approved_is_the_parent_run_own(self, tmp_path):
		frontend = User('allow')
		parent = _parent(tmp_path, frontend=frontend)
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		child.request.prompt = Prompt('permission', 'Run python3 -c "print(1)"?', ptype='shell',
		                              value='python3 -c "print(1)"', command='python3 -c "print(1)"')
		_, result = _answer(parent, request_id='r-1', decision='allow')
		assert result == f'Approved: {SA} runs the call.'
		assert 'python3 -c "print(1)"' in parent.permission_engine.approved_shell_commands
		child.result()

	def test_an_answer_to_a_request_answered_meanwhile_sends_nothing(self, tmp_path):
		parent = _parent(tmp_path, frontend=User('allow'))
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		call = Call('message_subagent', {'subagent_id': SA, 'request_id': 'r-1', 'decision': 'deny', 'text': 'x'}, id='m')
		admitted = list(lookup('message_subagent').preflight(call, parent) or [])
		assert admitted == [] and call.state.outcome == 'deny'
		child.request.resolve(None)   # e.g. a second answer of the same batch won
		with pytest.raises(ToolError, match='no longer waits'):
			list(lookup('message_subagent').run(call, parent))
		assert child.channel.inbox == []
		child.result()

	def test_a_deny_never_asks(self, tmp_path):
		frontend = User('allow')
		parent = _parent(tmp_path, frontend=frontend)
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		_, result = _answer(parent, request_id='r-1', decision='deny', text='Use the in-scope host instead')
		assert result == f'Denied: {SA} is told its call was not approved.' and not frontend.asked
		assert child.result() == 'Action denied: target 10.9.9.9 not approved'
		assert child.channel.inbox == ['Use the in-scope host instead']   # read at its next turn

	@pytest.mark.parametrize('args, error', [
		({'request_id': 'r-9', 'decision': 'allow'}, 'has no pending permission request'),
		({'request_id': 'r-1', 'decision': 'allow_all'}, "decision 'allow' or 'deny'"),
		({'request_id': 'r-1'}, "decision 'allow' or 'deny'"),
	])
	def test_refused_answers_leave_it_pending(self, tmp_path, args, error):
		parent = _parent(tmp_path, frontend=User('allow'))
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		_, result = _answer(parent, **args)
		assert error in result and not child.request.done.is_set()
		child.request.resolve(None)
		child.result()


class TestEnd:

	def test_a_stopped_subagent_denies_its_own_request(self, tmp_path):
		parent = _parent(tmp_path, frontend=User('allow'))
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		child.aborted.set()
		denial = child.result()
		assert denial.unanswered and UNANSWERED_ASK in denial
		assert subagent_requests(parent) == []
		_, result = _answer(parent, request_id='r-1', decision='allow')
		assert 'has no pending permission request' in result

	def test_an_allow_that_arrives_after_the_stop_is_a_denial(self, tmp_path):
		parent = _parent(tmp_path, frontend=User('allow'))
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		child.aborted.set()   # stopped, then the parent's allow comes in before the child sees the stop
		child.request.resolve(Answer('allow'))
		denial = child.result()
		assert denial.unanswered and child.items[-1].content == 'Parent denied: Target 10.9.9.9 requires approval'
		assert child.run.permission_engine.check_value('target', '10.9.9.9').decision == 'ask'

	def test_the_parent_ending_denies_what_waits(self, tmp_path):
		parent = _parent(tmp_path, frontend=User('allow'))
		child = Asking(tmp_path, '10.9.9.9', parent)
		parent.subagents[SA] = SubagentHandle(SA, 'session', 'scan', channel=child.channel)
		started(parent).finish(State.DONE)
		assert child.result().unanswered
		assert child.items[-1].content == 'Parent denied: Target 10.9.9.9 requires approval'
