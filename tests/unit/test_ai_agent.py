"""The agent of the ai task: what each state does to a run, the next state, and the items it yields."""
import contextlib
import copy
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from secator.ai import agent as agent_module, interactivity
from secator.ai.agent import CEILING, EXTENSIONS_SPENT, LIMITS, NUDGE, Agent, Budget, Run, State
from secator.ai.guardrails import PermissionEngine
from secator.ai.history import STEER_PREFIX, ChatHistory
from secator.ai.commands import Action
from secator.ai.interactivity import Aborted, Answer, Frontend, Remote, Steer, UserInputTimeout
from secator.ai.llm import Reply
from secator.ai.mode import detect_mode, fast_detect_mode
from secator.ai.session import DISMISS_ANSWER, Session
from secator.ai.tools.base import USAGE_COUNTERS, Call
from secator.ai.tools.pipeline import Outcome, Result
from secator.config import CONFIG, AiAddon
from secator.definitions import ADDONS_ENABLED
from secator.output_types import Ai, Error, Info, Warning
from tests.unit.test_ai_session import FakeStore, _DownStore

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')
REAL_PAUSE = interactivity.pause   # the autouse `pauses` fixture replaces it in every test

MODEL = 'gpt-4o-mini'
USAGE = {'tokens': 10, 'prompt_tokens': 7, 'completion_tokens': 3, 'cached_tokens': 4, 'cache_write_tokens': 1,
         'cost': 0.5, 'provider_cost': 0.5}


def drive(gen):
	"""Run a generator to its end: (the items it yielded, the value it returned)."""
	items = []
	while True:
		try:
			items.append(next(gen))
		except StopIteration as done:
			return items, done.value


class Script(Frontend):
	"""A front end that plays a script (answers, steers, control changes) and records what it is told."""

	def __init__(self, answers=(), steers=(), control=None, first='', pick=None, interactive=False, persistent=False):
		self.interactive, self.persistent = interactive, persistent
		self.answers, self.pending, self.changes = list(answers), list(steers), dict(control or {})
		self.first, self.pick = first, pick
		self.asked, self.consumed, self.said, self.told = [], [], [], []
		self._claim = ''

	def on_session(self, run):
		self.run, self.engine = run, run.get_query_engine()
		self.told.append(('session', run.session_id))

	def kind(self):
		"""The front end whose handling of the session this one stands for."""
		return Remote if self.persistent else Frontend

	def load(self, saved=None):
		return self.kind().load(self, saved)

	def claim(self):
		return self.kind().claim(self)

	def release(self, completed):
		return self.kind().release(self, completed)

	def save(self):
		return self.kind().save(self)

	def ask(self, prompt):
		yield from ()
		self.asked.append(prompt)
		answer = self.answers.pop(0)
		if isinstance(answer, BaseException):
			raise answer
		return answer

	def steers(self):
		steers, self.pending = self.pending, []
		return steers

	def consume(self, steer, message=None):
		self.consumed.append((steer, message))

	def control(self):
		changes, self.changes = self.changes, {}
		return changes

	def adopt(self, doc):
		self.told.append(('adopt', doc))

	def withdraw(self, doc):
		self.told.append(('withdraw', doc))

	def initial_prompt(self):
		return self.first

	def pick_session(self, sessions):
		self.told.append(('pick', sessions))
		return self.pick

	def replay(self, saved):
		self.told.append(('replay', saved))

	def report(self):
		self.told.append(('report',))

	def park(self):
		self.told.append(('park',))

	def say(self, item):
		self.said.append(item)

	def status(self, text, short=""):
		return contextlib.nullcontext()

	def heard(self, what):
		return [entry for entry in self.told if entry[0] == what]


def make_run(workspace, frontend=None, **fields):
	"""A real run in ``workspace``: pinned to chat on a scripted front end unless ``fields`` say otherwise."""
	frontend = frontend or Script()
	context = fields.setdefault('context', {})
	for _, key, cast in USAGE_COUNTERS:
		context.setdefault(key, cast(0))
	store = fields.setdefault('_query_engine', FakeStore())
	defaults = dict(
		targets=['example.com'], model=MODEL, mode='chat', mode_is_auto=False, session_id='sess',
		emit=lambda item: store.docs.append({**item.toDict(), '_context': {'session_id': 'sess', **context}}),
		relocate=[].append, workspace=str(workspace),
		permission_engine=PermissionEngine(
			copy.deepcopy(AiAddon.model_fields['permissions'].default), targets=['example.com'], workspace=str(workspace)))
	run = Run(backend=frontend, **{**defaults, **fields})
	frontend.on_session(run)
	return run


def started(run):
	"""An agent whose run is past START."""
	agent = Agent(run)
	run.history.model = run.model
	agent.set_mode(run.mode or 'chat')
	agent.live = True
	return agent


def step(agent, state):
	"""Run one state: (the items it yielded, the next state)."""
	return drive(agent.steps[state]())


def tool_call(call_id='c1', name='run_shell', **args):
	return SimpleNamespace(id=call_id, function=SimpleNamespace(name=name, arguments=json.dumps(args)))


def markers(run):
	"""The delivery markers of the run's store, as (status, delivery id)."""
	return [(d['status'], d['extra_data']['turn_uuid']) for d in run.get_query_engine().docs
	        if d['ai_type'] == 'turn_completed']


def notices(items):
	"""The Info / Warning / Error items, as (type, message)."""
	return [(type(i).__name__, i.message) for i in items if isinstance(i, (Info, Warning, Error))]


def ai_types(items):
	return [i.ai_type for i in items if isinstance(i, Ai)]


def users(run):
	return [m['content'] for m in run.history.messages if m['role'] == 'user']


def batch(outcome, *items):
	"""An ``execute`` that yields ``items`` and comes to ``outcome``."""
	def execute(calls, ctx):
		yield from items
		return outcome
	return execute


def result(name='run_shell', call_id='c1', content='out', **fields):
	return Result(Call(name, {}, id=call_id), content, **fields)


@pytest.fixture
def llm(monkeypatch):
	"""The scripted model: ``replies`` are served in order, ``calls`` are the requests it got."""
	script = SimpleNamespace(replies=[], calls=[])

	def call_llm(messages, model, temperature, api_base, api_key, **kwargs):
		script.calls.append(SimpleNamespace(messages=[dict(m) for m in messages], model=model, **kwargs))
		reply = script.replies.pop(0)
		if isinstance(reply, BaseException):
			raise reply
		return reply

	monkeypatch.setattr(agent_module, 'call_llm', call_llm)
	return script


@pytest.fixture(autouse=True)
def pauses(monkeypatch):
	"""No real sleep: the seconds the agent asked to wait."""
	waited = []
	monkeypatch.setattr('secator.ai.interactivity.pause', lambda seconds, aborted: waited.append(seconds))
	return waited


def stored(*turns, **fields):
	"""A session read back from the store, with these user turns."""
	history = ChatHistory()
	for turn in turns:
		history.add_user(turn)
		history.add_assistant(f'answer to {turn}')
	return Session(history=history, found=True, **fields)


# --- Budget -------------------------------------------------------------------------------------------------

class TestBudget:

	@pytest.mark.parametrize('limit, expected', [(5, 5), (0, CEILING), (-1, CEILING), (None, CEILING)])
	def test_a_cap_switched_off_is_the_ceiling(self, limit, expected):
		assert Budget(limit).limit == expected

	def test_spent_and_extend(self):
		budget = Budget(2, used=2)
		assert budget.spent
		assert budget.extend()
		assert (budget.limit, budget.spent) == (3, False)
		budget.extend(4)
		assert budget.limit == 7

	def test_every_extension_is_charged_against_one_ceiling(self):
		budget = Budget(2)
		granted = [budget.extend(n) for n in (1, 5) * LIMITS['extension']]
		assert sum(granted) == LIMITS['extension'] and not any(granted[LIMITS['extension']:])
		assert budget.limit == 2 + 3 * LIMITS['extension']

	def test_strike_reaches_its_limit_and_clear_starts_over(self):
		budget = Budget()
		assert [budget.strike('same_answer') for _ in range(LIMITS['same_answer'])] == [False, False, True]
		budget.clear('same_answer', 'never counted')
		assert budget.strike('same_answer') is False

	@pytest.mark.parametrize('limit, expected', [
		(None, [True] * LIMITS['overflow'] + [False]), (1, [True, False]), (0, [False])])
	def test_grant_counts_what_it_allows(self, limit, expected):
		budget = Budget()
		assert [budget.grant('overflow', limit) for _ in expected] == expected
		assert budget.counts['overflow'] == sum(expected)


# --- mode ---------------------------------------------------------------------------------------------------

class TestMode:

	@pytest.mark.parametrize('prompt, expected', [
		('scan the target', 'scan'),
		('summarize the findings', 'chat'),
		('', 'chat'),
		('write an exploit for this CVE-2024-1234', None),
		('exploit the redis CVE', None),
		('exploit the top 3 vulnerabilities', None),
		('find the top 3 exploitable vulnerabilities', 'chat'),
		('which CVEs are exploitable?', 'chat'),
		('list the exploitable vulnerabilities', 'chat'),
		('summarize how the server was compromised and list vulnerabilities', 'chat'),
		('find vulnerabilities and scan the target', None),
		('scan and explain the results', None),
		('please handle the situation', None),
	])
	def test_fast_detect_mode(self, prompt, expected):
		assert fast_detect_mode(prompt) == expected

	@pytest.mark.parametrize('prompt, current, reply, expected, notice', [
		('scan the target', 'chat', None, 'scan', 'Detected intent: scan (fast-path)'),
		('summarize the findings', '', None, 'chat', 'Detected intent: chat (fast-path)'),
		('summarize the findings', 'scan', None, 'scan', "Keeping scan mode (auto won't de-escalate to chat)"),
		('summarize the findings', 'exploit', None, 'exploit', "Keeping exploit mode (auto won't de-escalate to chat)"),
		('handle it', 'chat', Reply(content='exploit'), 'exploit', 'Detected intent: exploit'),
		('handle it', 'chat', Reply(content='attack'), 'scan', 'Detected intent: scan'),
		('handle it', '', Reply(content='chat'), 'chat', 'Detected intent: chat'),
		('handle it', 'scan', Reply(content='chat'), 'scan', "Keeping scan mode (auto won't de-escalate to chat)"),
		('handle it', 'scan', Reply(content='no idea'), 'scan', ''),
		('handle it', '', Reply(content='no idea'), 'chat', ''),
		('handle it', '', Reply(stop='error', error='down'), 'chat',
		 'Could not detect mode using LLM. Falling back to "chat" mode.'),
	])
	def test_detect_mode(self, prompt, current, reply, expected, notice):
		asked = []
		mode = detect_mode(prompt, current, lambda text: asked.append(text) or reply)
		assert mode == (expected, notice)
		assert asked == ([] if reply is None else [prompt])

	@pytest.mark.parametrize('mode, auto, subagent, offered, withheld', [
		('chat', True, False, {'query_workspace', 'run_subagent', 'change_mode', 'stop'},
		 {'run_shell', 'run_task', 'run_workflow', 'add_finding', 'update_finding', 'mark_vuln_exploited'}),
		('chat', False, False, {'query_workspace', 'stop'}, {'change_mode', 'run_shell'}),
		('scan', True, False, {'run_shell', 'run_task', 'stop'}, set()),
		('scan', True, True, {'run_shell', 'change_mode', 'stop'}, {'run_subagent'}),   # child of an auto run
		('scan', False, True, {'run_shell', 'stop'}, {'change_mode', 'run_subagent'}),
		('exploit', False, False, {'run_shell', 'stop'}, set()),
	])
	def test_set_mode_offers_the_tools_and_the_system_prompt_of_the_mode(
			self, tmp_path, mode, auto, subagent, offered, withheld):
		run = make_run(tmp_path, mode='', mode_is_auto=auto, subagent=subagent)
		Agent(run).set_mode(mode)
		assert run.mode == mode
		assert run.tools == {schema['function']['name'] for schema in run.schemas}
		assert offered <= run.tools and not withheld & run.tools
		assert [m['role'] for m in run.history.messages] == ['system']

	def test_set_mode_replaces_the_system_prompt(self, tmp_path):
		run = make_run(tmp_path)
		agent = started(run)
		chat = run.history.messages[0]['content']
		agent.set_mode('scan')
		assert [m['role'] for m in run.history.messages] == ['system']
		assert run.history.messages[0]['content'] != chat

	@pytest.mark.parametrize('pinned, auto', [(True, False), (False, True), (None, True)])
	def test_set_mode_pins_only_when_told(self, tmp_path, pinned, auto):
		run = make_run(tmp_path, mode_is_auto=True)
		Agent(run).set_mode('scan', pinned=pinned)
		assert run.mode_is_auto is auto
		assert run.context.get('ai_mode_is_auto') == (None if pinned is None else auto)

	def test_ambiguous_message_is_classified_by_the_intent_model_on_the_encrypted_text(self, tmp_path, llm):
		from secator.ai.encryption import SensitiveDataEncryptor
		run = make_run(
			tmp_path, mode='', mode_is_auto=True, intent_model='intent-model', encryptor=SensitiveDataEncryptor(),
			prompt='please handle 10.20.30.40')
		llm.replies = [Reply(content='scan', usage=USAGE)]
		_, state = step(Agent(run), State.START)
		assert (state, run.mode) == (State.PREPARE, 'scan')
		[call] = llm.calls
		assert (call.model, call.purpose) == ('intent-model', 'intent detection')
		assert '10.20.30.40' not in call.messages[0]['content']
		assert run.context['ai_tokens'] == USAGE['tokens']
		[record] = run.records  # yielded after the state
		assert (record.ai_type, record.extra_data) == ('usage', {'purpose': 'intent detection', **USAGE})

	@pytest.mark.parametrize('floor, limit, expected', [(0, 5, CEILING), (-1, 5, CEILING), (7, 2000, 2000)])
	def test_iteration_cap_follows_the_detected_mode(self, tmp_path, floor, limit, expected):
		run = make_run(tmp_path, mode='', mode_is_auto=True, prompt='scan the target', budget=Budget(limit))
		with mock.patch.dict(CONFIG.addons.ai, {'max_iterations': floor}):
			step(Agent(run), State.START)
		assert run.budget.limit == expected

	def test_iteration_cap_is_never_below_the_configured_one(self, tmp_path):
		run = make_run(tmp_path, mode='', mode_is_auto=True, prompt='scan the target', budget=Budget(1))
		with mock.patch.dict(CONFIG.addons.ai, {'max_iterations': 7}):
			step(Agent(run), State.START)
		assert run.budget.limit >= 7


# --- START --------------------------------------------------------------------------------------------------

class TestStart:

	def test_prompt_is_the_first_user_turn(self, tmp_path):
		run = make_run(tmp_path, prompt='hello there')
		agent = Agent(run)
		items, state = step(agent, State.START)
		assert state is State.PREPARE and agent.live
		assert ai_types(items) == ['prompt']
		# The opening message carries the run targets so the model has them from the start.
		opening = 'hello there\n\nTargets:\n- example.com'
		assert (items[0].content, items[0].message) == (opening, {'role': 'user', 'content': opening})
		assert [m['role'] for m in run.history.messages] == ['system', 'user']
		assert run.history.model == MODEL
		assert (run.session_name, run.context['session_name']) == ('hello there', 'hello there')
		assert not run.resumed and 'subagent' not in run.context

	@pytest.mark.parametrize('first, state, expected', [
		('', State.DONE, [('Info', 'No prompt provided. Exiting.')]),
		('typed in', State.PREPARE, []),
	])
	def test_run_without_a_prompt_asks_the_front_end_for_one(self, tmp_path, first, state, expected):
		run = make_run(tmp_path, Script(first=first))
		agent = Agent(run)
		items, next_state = step(agent, State.START)
		assert (next_state, notices(items)) == (state, expected)
		assert agent.live is (state is State.PREPARE)
		# A non-empty opening message carries the run targets.
		assert users(run) == ([f'{first}\n\nTargets:\n- example.com'] if first else [])

	@pytest.mark.parametrize('prompt, name', [('x' * 81, 'x' * 80 + '...'), ('x' * 80, 'x' * 80)])
	def test_session_is_named_after_the_prompt(self, tmp_path, prompt, name):
		run = make_run(tmp_path, prompt=prompt)
		step(Agent(run), State.START)
		assert run.session_name == name

	def test_given_name_wins_and_names_a_subagent(self, tmp_path):
		run = make_run(tmp_path, prompt='look at it', session_name='recon', subagent=True)
		step(Agent(run), State.START)
		assert (run.context['session_name'], run.context['subagent']) == ('recon', 'recon')

	def test_only_a_persistent_front_end_reads_the_store(self, tmp_path, monkeypatch):
		load = mock.Mock(return_value=Session())
		monkeypatch.setattr(interactivity, 'load', load)
		step(Agent(make_run(tmp_path, prompt='hi')), State.START)
		load.assert_not_called()
		run = make_run(tmp_path, Script(persistent=True), prompt='hi', context={'celery_id': 'd1'})
		step(Agent(run), State.START)
		load.assert_called_once_with('sess', run.get_query_engine(), run.encryptor, 'd1')

	def test_completed_delivery_is_not_run_again(self, tmp_path, monkeypatch):
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: Session(completed=True))
		run = make_run(tmp_path, Script(persistent=True), prompt='again')
		agent = Agent(run)
		items, state = step(agent, State.START)
		assert state is State.DONE and not agent.live
		assert ai_types(items) == [] and run.history.messages == []

	@pytest.mark.parametrize('prompt, delivered, new, state', [
		('other', False, True, State.PREPARE),
		('last', False, True, State.PREPARE),    # a user who repeats a message gets a turn
		('first', False, True, State.PREPARE),
		('last', True, False, State.SETTLE),     # this delivery already recorded its prompt: it ran before
		('', False, False, State.SETTLE),        # nothing new to answer: no model call, the user is waited for
	])
	def test_stored_session_and_what_counts_as_a_new_turn(self, tmp_path, monkeypatch, prompt, delivered, new, state):
		session = stored('first', 'middle', 'last', delivered=delivered)
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: session)
		frontend = Script(persistent=True, first='never asked')
		run = make_run(tmp_path, frontend, prompt=prompt)
		items, next_state = step(Agent(run), State.START)
		assert next_state is state and run.resumed
		assert ai_types(items) == (['prompt'] if new else [])
		assert users(run) == ['first', 'middle', 'last'] + ([prompt] if new else [])
		assert run.history.messages[0]['role'] == 'system'

	@pytest.mark.parametrize('tail', [
		{'role': 'user', 'content': 'never answered'},
		{'role': 'tool', 'tool_call_id': 'c1', 'content': '{}'},
		{'role': 'assistant', 'tool_calls': [{'id': 'c1', 'function': {'name': 'run_shell', 'arguments': '{}'}}]},
	])
	def test_run_without_a_message_goes_on_with_a_turn_that_did_not_end(self, tmp_path, monkeypatch, tail):
		session = stored('first')
		session.history.messages.append(tail)
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: session)
		assert step(Agent(make_run(tmp_path, Script(persistent=True))), State.START) == ([], State.PREPARE)

	def test_answer_given_after_the_run_ended_is_recorded_as_a_turn(self, tmp_path, monkeypatch):
		session = stored('first', answer='yes, go on')
		session.history.add_user('yes, go on')
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: session)
		run = make_run(tmp_path, Script(persistent=True))
		[item], state = step(Agent(run), State.START)
		assert (state, item.ai_type, item.content, item.message) == (
			State.PREPARE, 'prompt', 'yes, go on', {'role': 'user', 'content': 'yes, go on'})
		assert users(run) == ['first', 'yes, go on']

	def test_store_that_cannot_be_read_fails_the_run(self, tmp_path, llm):
		run = make_run(tmp_path, Script(persistent=True), prompt='exploit it', _query_engine=_DownStore())
		agent = Agent(run)
		items = list(agent.run())
		assert (agent.state, llm.calls, run.history.messages) == (State.FAILED, [], [])
		assert [kind for kind, _ in notices(items)] == ['Error'] and 'store down' in notices(items)[0][1]

	def test_delivery_is_claimed_before_anything_runs(self, tmp_path):
		run = make_run(tmp_path, Script(persistent=True), prompt='hi', context={'celery_id': 'd1'})
		agent = Agent(run)
		assert step(agent, State.START)[1] is State.PREPARE
		assert markers(run) == [('running', 'd1')] and agent.frontend._claim

	def test_delivery_another_run_took_is_not_run(self, tmp_path):
		store = FakeStore()
		first = make_run(tmp_path, Script(persistent=True), prompt='hi', context={'celery_id': 'd1'}, _query_engine=store)
		second = make_run(tmp_path, Script(persistent=True), prompt='hi', context={'celery_id': 'd1'}, _query_engine=store)
		step(Agent(first), State.START)
		agent = Agent(second)
		items, state = step(agent, State.START)
		assert (state, agent.live, agent.frontend._claim) == (State.DONE, False, '')
		assert notices(items) == [('Info', 'This turn is already being run: nothing to do.')]
		assert markers(first) == [('running', 'd1'), ('aborted', 'd1')] and second.history.messages == []

	@pytest.mark.parametrize('mode, auto, session, expected', [
		('', True, dict(mode='scan'), ('scan', True)),
		('', True, dict(mode='scan', pinned=True), ('scan', False)),
		('chat', False, dict(mode='scan', pinned=True), ('chat', False)),   # a mode given with the run wins
		('', True, dict(), ('chat', True)),
	])
	def test_stored_mode_is_restored_for_a_run_without_one(self, tmp_path, monkeypatch, mode, auto, session, expected):
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: stored('first', **session))
		run = make_run(tmp_path, Script(persistent=True), mode=mode, mode_is_auto=auto)
		step(Agent(run), State.START)
		assert (run.mode, run.mode_is_auto) == expected
		assert run.schemas
		if session.get('mode') and auto:
			assert run.context['ai_mode_is_auto'] is expected[1]

	def test_delivery_that_ran_before_keeps_the_mode_the_conversation_reached(self, tmp_path, monkeypatch):
		session = stored('scan the target', 'exploit it', mode='exploit', delivered=True)
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: session)
		run = make_run(tmp_path, Script(persistent=True), mode='', mode_is_auto=True, prompt='scan the target')
		items, _ = step(Agent(run), State.START)
		assert (run.mode, run.mode_is_auto, items) == ('exploit', True, [])
		assert users(run) == ['scan the target', 'exploit it']

	def test_stored_placeholders_are_restored(self, tmp_path, monkeypatch):
		from secator.ai.encryption import SensitiveDataEncryptor
		session = stored(
			'first', pii_map={'[HOST:aaaaaaaaaaaa]': 'a.example.com'}, hash_map={'aaaaaaaaaaaa': 'a.example.com'})
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: session)
		run = make_run(tmp_path, Script(persistent=True), encryptor=SensitiveDataEncryptor())
		step(Agent(run), State.START)
		assert run.encryptor.decrypt('[HOST:aaaaaaaaaaaa]') == 'a.example.com'

	@pytest.mark.parametrize('auto, prompt, session, detected', [
		(True, 'scan the target', None, True),
		(False, 'scan the target', None, False),      # a mode the user chose is never detected again
		(True, 'first', stored('first', delivered=True), False),   # no new turn
		(True, 'scan the target', stored('first', mode='chat', pinned=True), False),
	])
	def test_mode_is_detected_only_for_an_auto_run_with_a_new_turn(
			self, tmp_path, monkeypatch, auto, prompt, session, detected):
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: copy.deepcopy(session))
		detect = mock.Mock(return_value=('scan', 'Detected intent: scan (fast-path)'))
		monkeypatch.setattr(agent_module, 'detect_mode', detect)
		frontend = Script(persistent=session is not None)
		run = make_run(tmp_path, frontend, mode='' if auto else 'chat', mode_is_auto=auto, prompt=prompt)
		step(Agent(run), State.START)
		assert detect.called is detected
		assert run.mode == ('scan' if detected else 'chat')
		assert notices(frontend.said) == ([('Info', 'Detected intent: scan (fast-path)')] if detected else [])


class TestResume:
	"""START of a run that resumes a saved local session."""

	def saved(self, tmp_path, session_id='PRIOR'):
		folder = tmp_path / 'prior'
		folder.mkdir()
		return {'name': 'prior chat', 'folder': str(folder), 'session_id': session_id}

	def resume(self, tmp_path, monkeypatch, saved, session, sessions=None):
		sessions = [saved or self.saved(tmp_path)] if sessions is None else sessions
		monkeypatch.setattr(agent_module, 'list_sessions', mock.Mock(return_value=sessions))
		load = mock.Mock(return_value=session)
		monkeypatch.setattr(interactivity, 'load', load)
		frontend, moved = Script(pick=saved, interactive=True), []
		run = make_run(tmp_path / 'own', frontend, resume=True, workspace_name='wsB', relocate=moved.append, mode='',
		               mode_is_auto=True)
		agent = Agent(run)
		items, state = step(agent, State.START)
		return SimpleNamespace(run=run, agent=agent, items=items, state=state, load=load, moved=moved, frontend=frontend)

	def test_picked_session_is_loaded_and_the_run_waits_for_a_message(self, tmp_path, monkeypatch):
		saved, session = self.saved(tmp_path), stored('scan the target', mode='scan')
		got = self.resume(tmp_path, monkeypatch, saved, session)
		run = got.run
		assert got.state is State.WAIT and got.agent.live and got.items == []
		agent_module.list_sessions.assert_called_once_with(workspace='wsB')
		assert got.frontend.heard('pick') == [('pick', [saved])]
		# The docs this run adds continue the same session, in its folder.
		assert (run.session_id, run.context['session_id']) == ('PRIOR', 'PRIOR')
		assert (run.workspace, got.moved) == (saved['folder'], [saved['folder']])
		assert got.frontend.heard('session')[-1] == ('session', 'PRIOR')
		got.load.assert_called_once_with('PRIOR', run.get_query_engine(), run.encryptor, saved=saved)
		assert run.history is session.history
		assert [m['role'] for m in run.history.messages] == ['system', 'user', 'assistant']
		assert (run.mode, run.session_name, run.context['session_name']) == ('scan', 'prior chat', 'prior chat')
		assert got.frontend.heard('replay') == [('replay', saved)]
		assert not run.resumed   # the banner of a local session is the one of a new run

	def test_session_without_id_keeps_the_id_of_this_run(self, tmp_path, monkeypatch):
		saved = self.saved(tmp_path, session_id='')
		got = self.resume(tmp_path, monkeypatch, saved, stored('hi'))
		assert got.state is State.WAIT
		assert got.run.session_id == 'sess' and 'session_id' not in got.run.context
		assert got.load.call_args.args[0] == 'sess'
		assert len(got.frontend.heard('session')) == 1

	def test_restored_placeholders_are_stored_under_the_id_of_this_run(self, tmp_path, monkeypatch):
		session = stored('hi', pii_map={'[HOST:aaaaaaaaaaaa]': 'a.example.com'})
		emitted, saved = [], self.saved(tmp_path, '')
		monkeypatch.setattr(agent_module, 'list_sessions', lambda workspace: [saved])
		monkeypatch.setattr(interactivity, 'load', lambda *args, **kwargs: session)
		run = make_run(tmp_path, Script(pick=saved), resume=True, emit=emitted.append)
		step(Agent(run), State.START)
		assert [(i.ai_type, i.extra_data['pii_map']) for i in emitted] == [('pii_map', session.pii_map)]

	def test_session_that_cannot_be_loaded_is_an_error(self, tmp_path, monkeypatch):
		got = self.resume(tmp_path, monkeypatch, self.saved(tmp_path), Session())
		assert (got.state, notices(got.items)) == (State.DONE, [('Error', 'Failed to restore session.')])
		assert not got.agent.live and got.frontend.heard('replay') == []

	def test_no_pick_ends_the_run(self, tmp_path, monkeypatch):
		got = self.resume(tmp_path, monkeypatch, None, Session())
		assert (got.state, got.items, got.agent.live) == (State.DONE, [], False)
		assert len(got.frontend.heard('pick')) == 1
		got.load.assert_not_called()

	def test_nothing_to_resume_is_a_warning_and_nothing_is_asked(self, tmp_path, monkeypatch):
		got = self.resume(tmp_path, monkeypatch, self.saved(tmp_path), Session(), sessions=[])
		assert (got.state, notices(got.items)) == (State.DONE, [('Warning', 'No previous AI sessions found.')])
		assert got.frontend.heard('pick') == [] and not got.agent.live
		got.load.assert_not_called()


# --- PREPARE ------------------------------------------------------------------------------------------------

class TestPrepare:

	@pytest.mark.parametrize('resumed, banner', [
		(False, None),
		(True, 'Resumed session (2 messages)'),
	])
	def test_banner_once_then_one_iteration_towards_the_model(self, tmp_path, resumed, banner):
		frontend = Script()
		run = make_run(tmp_path, frontend, resumed=resumed)
		agent = started(run)
		run.history.add_user('hi')
		items, state = step(agent, State.PREPARE)
		assert (state, notices(items), run.budget.used) == (State.MODEL, [('Info', banner)] if banner else [], 1)
		assert frontend.heard('report') == [('report',)]
		items, state = step(agent, State.PREPARE)
		assert (state, items, run.budget.used) == (State.MODEL, [], 2)

	def test_spent_budget_settles_without_an_iteration(self, tmp_path):
		run = make_run(tmp_path, budget=Budget(3, used=3), announced=True)
		_, state = step(started(run), State.PREPARE)
		assert (state, run.budget.used) == (State.SETTLE, 3)

	def test_steers_become_user_messages_and_buy_their_model_call(self, tmp_path):
		steers = [Steer('focus on the login form', 'u1'), Steer('and be quick', 'u2')]
		frontend = Script(steers=steers)
		run = make_run(tmp_path, frontend, budget=Budget(1, used=1), announced=True)
		items, state = step(started(run), State.PREPARE)
		assert (state, items) == (State.MODEL, [])
		assert users(run) == [STEER_PREFIX + 'focus on the login form', STEER_PREFIX + 'and be quick']
		assert [steer for steer, _ in frontend.consumed] == steers
		assert (run.budget.limit, run.budget.used) == (2, 2)

	@pytest.mark.parametrize('mode, auto, control, items, after', [
		('chat', False, {}, [], ('chat', False, False)),
		('chat', False, {'dangerous': True},
		 [('note', 'Permission guardrails bypassed — guardrails OFF (scope filtering off) (user toggle).')],
		 ('chat', False, True)),
		('chat', False, {'dangerous': False}, [('note', 'Permission guardrails enforced (user toggle).')],
		 ('chat', False, False)),
		('chat', False, {'mode': 'attack'}, [('mode_changed', 'scan')], ('scan', False, False)),   # the earlier name
		('scan', True, {'mode': 'scan'}, [('mode_changed', 'scan')], ('scan', False, False)),      # pins it
		('chat', False, {'mode': 'chat'}, [], ('chat', False, False)),
		('chat', False, {'mode': None}, [], ('chat', False, False)),
		('scan', False, {'mode': 'auto'}, [('mode_changed', 'scan')], ('scan', True, False)),
		('scan', True, {'mode': 'auto'}, [], ('scan', True, False)),
	])
	def test_control_changes(self, tmp_path, mode, auto, control, items, after):
		run = make_run(tmp_path, Script(control=control), mode=mode, mode_is_auto=auto, announced=True, prompt='scan it')
		agent = started(run)
		got, state = step(agent, State.PREPARE)
		assert state is State.MODEL
		assert [(i.ai_type, i.content) for i in got] == items
		assert (run.mode, run.mode_is_auto, run.dangerous) == after
		assert run.context.get('ai_dangerous') == control.get('dangerous')   # the session picker reads the last switch
		assert ('run_shell' in run.tools) is (run.mode == 'scan')

	def test_control_renames_the_session(self, tmp_path):
		run = make_run(tmp_path, Script(control={'session_name': '  recon  '}), announced=True)
		step(started(run), State.PREPARE)
		assert (run.session_name, run.context['session_name']) == ('recon', 'recon')

	def test_compaction_asked_by_the_user_is_done_once(self, tmp_path, llm):
		run = make_run(tmp_path, Script(control={'compact': True}), announced=True)
		agent = started(run)
		for n in range(4):
			run.history.add_user(f'question {n}')
			run.history.add_assistant(f'answer {n}')
		llm.replies = [Reply(content='what happened so far', usage=USAGE)]
		items, state = step(agent, State.PREPARE)
		assert (state, ai_types(items), run.compact) == (State.MODEL, ['chat_compacted'], False)
		assert [call.purpose for call in llm.calls] == ['compaction']
		assert run.context['ai_tokens'] == USAGE['tokens']
		assert [(i.ai_type, i.extra_data['purpose']) for i in agent._records()] == [('usage', 'compaction')]
		assert run.records == []
		assert users(run)[0] == 'question 0' and 'what happened so far' in users(run)[1]
		assert step(agent, State.PREPARE) == ([], State.MODEL)

	def test_failed_summary_is_a_warning_and_the_run_goes_on(self, tmp_path, llm):
		run = make_run(tmp_path, announced=True, compact=True)
		agent = started(run)
		for n in range(4):
			run.history.add_user(f'question {n}')
			run.history.add_assistant(f'answer {n}')
		before = list(run.history.messages)
		llm.replies = [Reply(stop='error', error='provider down')]
		items, state = step(agent, State.PREPARE)
		assert state is State.MODEL and run.history.messages == before
		assert run.records == []  # nothing billed, nothing recorded
		assert notices(items) == [
			('Warning', 'The chat history could not be summarised (provider down): going on without a summary.')]

	def test_failed_summary_is_not_tried_again_before_the_history_grows(self, tmp_path, llm):
		run = make_run(tmp_path, announced=True)
		agent = started(run)
		for n in range(4):
			run.history.add_user(f'question {n}')
			run.history.add_assistant(f'answer {n}')
		llm.replies = [Reply(stop='error', error='provider down'), Reply(stop='error', error='provider down')]
		with mock.patch.object(ChatHistory, 'should_compact', return_value=True):
			step(agent, State.PREPARE)
			assert step(agent, State.PREPARE) == ([], State.MODEL)
			run.history.add_user('a question that grows the history ' + 'word ' * 1000)
			step(agent, State.PREPARE)
			assert [call.purpose for call in llm.calls] == ['compaction'] * 2
			llm.replies = [Reply(content='what happened so far', usage=USAGE)]
			run.compact = True  # asked by the user: tried whatever the growth
			items, _ = step(agent, State.PREPARE)
		assert ai_types(items) == ['chat_compacted'] and len(llm.calls) == 3
		assert run.compact_failed == 0

	def test_history_under_the_threshold_is_left_alone(self, tmp_path, llm):
		run = make_run(tmp_path, announced=True)
		agent = started(run)
		run.history.add_user('hi')
		assert step(agent, State.PREPARE) == ([], State.MODEL)
		assert llm.calls == []

	def test_subagent_reports_its_context_use(self, tmp_path):
		run = make_run(tmp_path, subagent=True, announced=True)
		[item], state = step(started(run), State.PREPARE)
		assert (state, item.ai_type) == (State.MODEL, 'token_usage')
		assert item.extra_data['tokens'] == run.history.count_tokens(MODEL) and item.extra_data['context_window'] > 0

	@pytest.mark.parametrize('subagent, existing, emitted', [(False, False, 1), (False, True, 0), (True, False, 0)])
	def test_placeholder_map_is_stored_when_it_grew(self, tmp_path, subagent, existing, emitted):
		from secator.ai.encryption import SensitiveDataEncryptor
		docs = [{'_type': 'ai', 'ai_type': 'pii_map', '_context': {'session_id': 'sess'}}] if existing else []
		store, out = FakeStore(docs), []
		run = make_run(
			tmp_path, encryptor=SensitiveDataEncryptor(), subagent=subagent, _query_engine=store, emit=out.append,
			announced=True)
		agent = started(run)
		run.encryptor.encrypt('the password is hunter2 on 10.20.30.40')
		assert run.encryptor.pii_map
		step(agent, State.PREPARE)
		step(agent, State.PREPARE)   # no growth: not stored again
		assert [i.ai_type for i in out] == ['pii_map'] * emitted
		assert len([op for op, _ in store.ops if op == 'update']) == (0 if subagent else 1)
		if existing:
			assert store.docs[0]['extra_data']['pii_map'] == run.encryptor.pii_map

	def test_unreachable_store_does_not_stop_the_run_and_the_map_is_tried_again(self, tmp_path):
		from secator.ai.encryption import SensitiveDataEncryptor
		store = FakeStore()
		store.update = mock.Mock(side_effect=[RuntimeError('store down'), 0])
		out = []
		run = make_run(tmp_path, encryptor=SensitiveDataEncryptor(), _query_engine=store, emit=out.append, announced=True)
		agent = started(run)
		run.encryptor.encrypt('reach 10.20.30.40')
		assert step(agent, State.PREPARE)[1] is State.MODEL and out == []
		step(agent, State.PREPARE)
		assert [i.ai_type for i in out] == ['pii_map']


# --- MODEL --------------------------------------------------------------------------------------------------

def refusal(model=MODEL, category='safety'):
	return Reply(stop='refusal', model=model, error='declined: use another model', category=category, usage=USAGE)


RATE_LIMIT_GIVE_UP = 'Rate limit exceeded on 4 consecutive attempts - aborting. Check your provider quota/billing.'
REPLIES = [
	# id, run fields, counts so far, reply, next state, notices
	('tool calls', {}, {}, dict(stop='tools', tool_calls=[1]), 'TOOLS', []),
	('text in a chat', {}, {}, dict(content='It is fine.'), 'SETTLE', []),
	('cut text', {}, {}, dict(content='It is', stop='length'), 'SETTLE', []),
	('text in a mode that acts', dict(mode='scan'), {}, dict(content='I will scan.'), 'PREPARE', []),
	('text again after the nudge', dict(mode='scan'), {'nudge': 1}, dict(content='Done.'), 'SETTLE', []),
	('text of a subagent', dict(mode='scan', subagent=True), {}, dict(content='Handback.'), 'SETTLE', []),
	('text with a spent budget', dict(mode='scan', budget=(1, 1)), {}, dict(content='I will.'), 'SETTLE', []),
	('blank text', dict(mode='scan'), {}, dict(content=' \n'), 'SETTLE', []),
	('empty', {}, {}, dict(error='empty response (no content, no tool calls)'), 'PREPARE',
	 [('Warning', 'LLM returned an empty response (no content, no tool calls)')]),
	('empty, cut', {}, {'empty': 3}, dict(stop='length', error='empty response (output limit reached)'), 'PREPARE',
	 [('Warning', 'LLM returned an empty response (output limit reached)')]),
	('declined, no fallback', {}, {}, refusal, 'SETTLE',
	 [('Info', f"'{MODEL}' declined this turn. Restart with --model to pick another model, or set "
	   "--fallback-model to fail over automatically.")]),
	('declined, fallback', dict(fallback_model='other'), {}, refusal, 'MODEL',
	 [('Warning', f"'{MODEL}' declined this turn; continuing this turn on 'other'. "
	   f"Your next answer to the end-of-turn prompt goes back to '{MODEL}'.")]),
	('declined, fallback is the model', dict(fallback_model=MODEL), {}, refusal, 'SETTLE',
	 [('Info', f"'{MODEL}' declined this turn. Restart with --model to pick another model, or set "
	   "--fallback-model to fail over automatically.")]),
	('declined by the fallback too', dict(fallback_model='other'), {}, lambda: refusal(model='other'), 'SETTLE',
	 [('Info', "'other' declined this turn. Restart with --model to pick another model, or set "
	   "--fallback-model to fail over automatically.")]),
	('declined to show reasoning', dict(fallback_model='other'), {}, lambda: refusal(category='reasoning_extraction'),
	 'SETTLE', [('Info', f"'{MODEL}' declined this turn. Use /fallback to switch to 'other', "
	   "or restart with --model to pick another model.")]),
	# non-interactive (scan / subagent): with no usable fallback, a block or an outage ends the run as before
	('blocked, no fallback', {}, {}, dict(stop='blocked', error='flagged for cybersecurity'), 'FAILED',
	 [('Error', 'flagged for cybersecurity')]),
	('blocked, fallback', dict(fallback_model='other'), {}, dict(stop='blocked', error='flagged'), 'MODEL',
	 [('Warning', f"'{MODEL}' was content-blocked; continuing this turn on 'other'. "
	   f"Your next answer to the end-of-turn prompt goes back to '{MODEL}'.")]),
	('unavailable, no fallback', {}, {}, dict(stop='unavailable', error='503 overloaded'), 'FAILED',
	 [('Error', '503 overloaded')]),
	('unavailable, fallback', dict(fallback_model='other'), {}, dict(stop='unavailable', error='503'), 'MODEL',
	 [('Warning', f"'{MODEL}' is unavailable right now; continuing this turn on 'other'. "
	   f"Your next answer to the end-of-turn prompt goes back to '{MODEL}'.")]),
	('rate limit', {}, {}, dict(stop='rate_limit'), 'PREPARE',
	 [('Warning', 'Rate limit exceeded (attempt 1/4) - retrying in 15s')]),
	('rate limit, third', {}, {'rate_limit': 2}, dict(stop='rate_limit'), 'PREPARE',
	 [('Warning', 'Rate limit exceeded (attempt 3/4) - retrying in 60s')]),
	('rate limit, provider asks', {}, {}, dict(stop='rate_limit', retry_after=7.5), 'PREPARE',
	 [('Warning', 'Rate limit exceeded (attempt 1/4) - retrying in 7.5s')]),
	('rate limit, fourth', {}, {'rate_limit': 3}, dict(stop='rate_limit'), 'FAILED', [('Error', RATE_LIMIT_GIVE_UP)]),
	('overflow, fourth', {}, {'overflow': 3}, dict(stop='overflow', error='too long'), 'FAILED', [('Error', 'too long')]),
	('auth', {}, {}, dict(stop='auth', error='bad key'), 'FAILED',
	 [('Error', 'bad key'), ('Error', 'Please set a valid API key with `secator config set addons.ai.api_key <KEY>`')]),
	('connection', {}, {}, dict(stop='connection', error='refused', model=MODEL), 'FAILED',
	 [('Error', f"Cannot connect to model '{MODEL}': refused"),
	  ('Error', 'Check api_base and connectivity: `secator config set addons.ai.api_base <URL>`')]),
	('error', {}, {}, dict(stop='error', error='boom'), 'FAILED', [('Error', 'boom')]),
]


class TestModel:

	def agent(self, tmp_path, fields=(), counts=()):
		fields = dict(fields)
		if 'budget' in fields:
			fields['budget'] = Budget(*fields['budget'])
		run = make_run(tmp_path, announced=True, **fields)
		run.budget.counts.update(counts)
		agent = started(run)
		run.history.add_user('do it')
		return agent, run

	@pytest.mark.parametrize('fields, counts, reply, state, expected', [case[1:] for case in REPLIES],
	                         ids=[case[0] for case in REPLIES])
	def test_reply(self, tmp_path, llm, fields, counts, reply, state, expected):
		reply = reply() if callable(reply) else Reply(**{'model': MODEL, 'usage': USAGE, **reply})
		if reply.tool_calls:
			reply.tool_calls = [tool_call()]
		agent, run = self.agent(tmp_path, fields, counts)
		llm.replies = [reply]
		items, next_state = step(agent, State.MODEL)
		assert (next_state, notices(items)) == (State[state], expected)
		assert {key: run.context[key] for _, key, _ in USAGE_COUNTERS} == {
			'ai_tokens': 10, 'ai_prompt_tokens': 7, 'ai_completion_tokens': 3, 'ai_cached_tokens': 4,
			'ai_cache_write_tokens': 1, 'ai_cost': 0.5}
		[call] = llm.calls
		assert (call.model, call.tools) == (MODEL, run.schemas)
		assert [m['role'] for m in call.messages] == ['system', 'user']

	@pytest.mark.parametrize('reply, record', [
		(dict(content='It is fine.'), 'response'),
		(dict(stop='tools', tool_calls=[tool_call()]), 'response'),
		(dict(stop='refusal', error='declined'), 'response'),
		(dict(error='empty response'), 'usage'),
		(dict(stop='length', error='empty response (output limit reached)'), 'usage'),
		(dict(stop='error', error='no choices'), 'usage'),
		(dict(stop='blocked', error='flagged'), 'usage'),
		(dict(stop='unavailable', error='503'), 'usage'),
		(dict(stop='rate_limit', usage={}), None),
	])
	def test_a_billed_call_has_one_record(self, tmp_path, llm, reply, record):
		agent, run = self.agent(tmp_path)
		llm.replies = [Reply(**{'model': MODEL, 'usage': USAGE, **reply})]
		items, _ = step(agent, State.MODEL)
		records = [i for i in items if isinstance(i, Ai) and i.ai_type in ('response', 'usage')]
		assert [i.ai_type for i in records] == ([record] if record else [])
		for item in records:
			assert item.model == MODEL and {key: item.extra_data[key] for key in USAGE} == USAGE
			assert item.extra_data.get('purpose') == ('main' if record == 'usage' else None)

	def test_tool_calls_are_kept_for_the_tools_state(self, tmp_path, llm):
		agent, run = self.agent(tmp_path, counts={'nudge': 1, 'empty': 2, 'rate_limit': 1, 'overflow': 1})
		calls = [tool_call('c1', command='id'), tool_call('c2', 'query_workspace', query={})]
		llm.replies = [Reply(content='', tool_calls=calls, usage=USAGE, model=MODEL, stop='tools')]
		run.budget.used = 2
		[item], _ = step(agent, State.MODEL)
		message = run.history.messages[-1]
		assert run.calls == calls and 'content' not in message
		assert [(c['id'], c['type'], c['function']) for c in message['tool_calls']] == [
			('c1', 'function', {'name': 'run_shell', 'arguments': '{"command": "id"}'}),
			('c2', 'function', {'name': 'query_workspace', 'arguments': '{"query": {}}'})]
		assert (item.ai_type, item.content, item.summary, item.mode, item.model) == ('response', '', False, 'chat', MODEL)
		assert item.message == message
		assert item.extra_data == {'iteration': 2, 'max_iterations': CEILING, **USAGE}
		assert run.budget.counts == {}

	def test_text_ends_the_turn_with_its_question(self, tmp_path, llm):
		agent, run = self.agent(tmp_path, dict(stop=Ai(content='old', ai_type='stopped')))
		llm.replies = [Reply(content='All good. Anything else?', usage=USAGE, model=MODEL)]
		[item], state = step(agent, State.MODEL)
		assert (item.ai_type, item.content, item.summary) == ('response', 'All good. Anything else?', True)
		assert item.message == run.history.messages[-1] == {'role': 'assistant', 'content': 'All good. Anything else?'}
		assert (state, run.stop, run.question) == (State.SETTLE, None, 'All good. Anything else?')

	@pytest.mark.parametrize('limit, nudges', [(1, 1), (2, 2), (0, 0)])
	def test_text_only_reply_is_sent_back_as_often_as_configured(self, tmp_path, llm, limit, nudges):
		agent, run = self.agent(tmp_path, dict(mode='scan'))
		llm.replies = [Reply(content='I will scan now.', model=MODEL) for _ in range(nudges + 1)]
		with mock.patch.dict(CONFIG.addons.ai, {'text_only_nudges': limit}):
			states = [step(agent, State.MODEL)[1] for _ in llm.replies[:]]
		assert states == [State.PREPARE] * nudges + [State.SETTLE]
		assert users(run).count(NUDGE) == nudges

	def test_empty_replies_back_off_then_give_up(self, tmp_path, llm, pauses):
		agent, run = self.agent(tmp_path)
		llm.replies = [Reply(error='empty response (blocked)', model=MODEL) for _ in range(LIMITS['empty'])]
		steps = [step(agent, State.MODEL) for _ in llm.replies[:]]
		assert [state for _, state in steps] == [State.PREPARE] * 4 + [State.FAILED]
		assert pauses == [2, 4, 8, 8]
		[warning, error] = steps[-1][0]
		assert isinstance(warning, Warning) and isinstance(error, Error)
		assert error.message.startswith('5 consecutive empty responses — empty response (blocked).')
		assert 'Not a lack of tool-calling support' in error.message
		assert [m['role'] for m in run.history.messages] == ['system', 'user']

	@pytest.mark.parametrize('retry_after, expected', [(0, [15, 30, 60]), (20, [20, 20, 20]), (3600, [120, 120, 120])])
	def test_rate_limits_back_off_then_give_up(self, tmp_path, llm, pauses, retry_after, expected):
		agent, run = self.agent(tmp_path)
		llm.replies = [Reply(stop='rate_limit', retry_after=retry_after, model=MODEL) for _ in range(4)]
		states = [step(agent, State.MODEL)[1] for _ in llm.replies[:]]
		assert states == [State.PREPARE] * 3 + [State.FAILED]
		assert pauses == expected

	def test_reply_between_two_empty_ones_starts_the_count_over(self, tmp_path, llm):
		agent, run = self.agent(tmp_path, counts={'empty': 4})
		llm.replies = [Reply(content='here', model=MODEL), Reply(error='empty response', model=MODEL)]
		assert [step(agent, State.MODEL)[1] for _ in range(2)] == [State.SETTLE, State.PREPARE]

	def test_refusal_switches_the_whole_turn_to_the_fallback(self, tmp_path, llm):
		agent, run = self.agent(tmp_path, dict(fallback_model='other'))
		llm.replies = [refusal(), Reply(content='fine', model='other', usage=USAGE)]
		items1, state1 = step(agent, State.MODEL)   # the main model declines: switch the override to the fallback
		assert state1 is State.MODEL
		assert (run.model_override, run.override_reason, run.active_model) == ('other', 'refused', 'other')
		assert [i.ai_type for i in items1 if isinstance(i, Ai)] == ['response', 'model_changed']
		items2, state2 = step(agent, State.MODEL)   # the rest of the turn runs on the fallback
		assert state2 is State.SETTLE
		assert [(i.ai_type, i.model) for i in items2 if isinstance(i, Ai)] == [('response', 'other')]
		assert [call.model for call in llm.calls] == [MODEL, 'other']
		assert run.model_override == 'other' and run.model == MODEL   # still sticky until the next user turn
		assert run.context['ai_tokens'] == 2 * USAGE['tokens']
		assert [m['role'] for m in run.history.messages] == ['system', 'user', 'assistant']

	@pytest.mark.parametrize('fallback', ['other', ''])
	def test_a_blocked_message_is_answered_by_the_fallback_then_withheld(self, tmp_path, llm, fallback):
		run = make_run(tmp_path, Script([Answer('next')], interactive=True), announced=True, fallback_model=fallback)
		agent = started(run)
		run.history.add_user('look at example.com')
		llm.replies = [Reply(stop='blocked', error='flagged', model=MODEL, usage=USAGE)]
		items, state = step(agent, State.MODEL)
		assert [(i.ai_type, i.content) for i in items if isinstance(i, Ai) and i.ai_type == 'message_blocked'] == [
			('message_blocked', 'Withheld from later turns: the provider blocked the last message.')]
		assert run.history.messages[-1]['_blocked']
		if fallback:  # the fallback answers the blocked turn as it is
			llm.replies = [Reply(content='Answered.', model='other', usage=USAGE)]
			assert step(agent, State.MODEL)[1] is State.SETTLE
			assert llm.calls[-1].messages[-1]['content'] == 'look at example.com'
		assert step(agent, State.WAIT)[1] is State.PREPARE
		llm.replies = [Reply(content='ok', model=MODEL, usage=USAGE)]
		step(agent, State.MODEL)
		sent = llm.calls[-1]
		assert sent.model == MODEL and 'look at example.com' not in json.dumps(sent.messages)
		assert [m['content'] for m in sent.messages if m['role'] == 'user'] == [
			'[message withheld: the provider blocked it]', 'next']

	def test_unavailable_with_no_fallback_in_an_interactive_run_asks_instead_of_failing(self, tmp_path, llm):
		run = make_run(tmp_path, Script(interactive=True), announced=True)
		agent = started(run)
		run.history.add_user('do it')
		llm.replies = [Reply(stop='unavailable', error='503 overloaded', model=MODEL, usage=USAGE)]
		items, state = step(agent, State.MODEL)
		assert state is State.SETTLE and run.model_override == ''
		assert notices(items) == [('Info', f"'{MODEL}' is unavailable right now. Restart with --model to pick another "
			"model, or set --fallback-model to fail over automatically.")]

	def test_status_line_names_the_active_model_on_the_fallback(self, tmp_path, llm, monkeypatch):
		agent, run = self.agent(tmp_path, dict(fallback_model='other', model_override='other', override_reason='refused'))
		seen = {}

		def spy(total, window, by_role, model=None, fallback=False):
			seen['model'], seen['fallback'] = model, fallback
			return 'status'

		monkeypatch.setattr(agent_module, 'format_llm_status', spy)
		llm.replies = [Reply(content='ok', model='other', usage=USAGE)]
		step(agent, State.MODEL)
		assert (seen['model'], seen['fallback'], llm.calls[0].model) == ('other', True, 'other')

	def test_overflow_sends_three_quarters_of_what_was_sent(self, tmp_path, llm):
		agent, run = self.agent(tmp_path, dict(window=100000))
		sent = min(run.history.count_tokens(MODEL), run.history._trim_budget(100000))
		llm.replies = [Reply(stop='overflow', error='too long', model=MODEL)]
		items, state = step(agent, State.MODEL)
		assert (state, run.window) == (State.MODEL, int(sent * 0.75))
		assert notices(items) == [('Warning', (
			f"Prompt over the context window of '{MODEL}': retrying with history compacted or trimmed "
			f"to {run.window} tokens."))]

	def long_history(self, run):
		for n in range(10):
			run.history.add_user(f'question {n} ' + 'word ' * 400)
			run.history.add_assistant(f'answer {n} ' + 'word ' * 400)

	def test_overflow_compacts_the_history_before_trimming_it(self, tmp_path, llm):
		agent, run = self.agent(tmp_path)
		self.long_history(run)
		llm.replies = [
			Reply(stop='overflow', error='too long', model=MODEL), Reply(content='what happened so far', usage=USAGE),
			Reply(content='done', model=MODEL)]
		items, state = step(agent, State.MODEL)
		assert (state, ai_types(items)) == (State.MODEL, ['chat_compacted'])
		assert [getattr(call, 'purpose', 'main') for call in llm.calls] == ['main', 'compaction']
		assert run.history.count_tokens(MODEL) < run.window
		messages = list(run.history.messages)
		step(agent, State.MODEL)
		assert [m['content'] for m in llm.calls[-1].messages] == [m['content'] for m in messages]  # nothing trimmed
		assert 'what happened so far' in users(run)[1]

	def test_overflow_trims_the_history_when_it_cannot_be_summarised(self, tmp_path, llm):
		agent, run = self.agent(tmp_path)
		self.long_history(run)
		count = len(run.history.messages)
		llm.replies = [
			Reply(stop='overflow', error='too long', model=MODEL), Reply(stop='error', error='provider down'),
			Reply(content='done', model=MODEL)]
		items, state = step(agent, State.MODEL)
		assert state is State.MODEL and run.compact_failed > 0
		assert notices(items)[1] == (
			'Warning', 'The chat history could not be summarised (provider down): going on without a summary.')
		step(agent, State.MODEL)
		sent = llm.calls[-1].messages
		assert len(sent) < count and sent[1]['content'] == 'do it'
		assert not any('Summary of previous iterations' in (m.get('content') or '') for m in sent)

	def test_window_shrinks_three_times_for_one_call(self, tmp_path, llm):
		agent, run = self.agent(tmp_path)
		llm.replies = [Reply(stop='overflow', error='too long', model=MODEL) for _ in range(4)]
		windows, states = [], []
		for _ in range(4):
			states.append(step(agent, State.MODEL)[1])
			windows.append(run.window)
		assert states == [State.MODEL] * 3 + [State.FAILED]
		assert windows[0] > windows[1] > windows[2] == windows[3] > 0

	@pytest.mark.parametrize('usage, expected', [
		({}, (0, 0, 0, 0, 0, 0.0)),
		({'tokens': None, 'cost': None}, (0, 0, 0, 0, 0, 0.0)),
		({'tokens': 5}, (5, 0, 0, 0, 0, 0.0)),
		({'tokens': '5', 'prompt_tokens': 4.0, 'completion_tokens': 1, 'cached_tokens': 3, 'cache_write_tokens': '1',
		  'cost': '0.25'}, (5, 4, 1, 3, 1, 0.25)),
	])
	def test_account_adds_to_the_totals_of_the_run(self, tmp_path, usage, expected):
		run = make_run(tmp_path)
		agent = Agent(run)
		agent.account(usage)
		agent.account(usage)
		totals = tuple(run.context[key] for _, key, _ in USAGE_COUNTERS)
		assert totals == tuple(2 * value for value in expected)
		assert [type(value) for value in totals] == [int] * 5 + [float]

	def test_sensitive_text_is_encrypted_in_the_history_and_plain_in_the_item(self, tmp_path, llm):
		from secator.ai.encryption import SensitiveDataEncryptor
		agent, run = self.agent(tmp_path, dict(encryptor=SensitiveDataEncryptor()))
		placeholder = run.encryptor.encrypt('10.20.30.40')
		llm.replies = [Reply(content=f'Seen {placeholder}.', model=MODEL)]
		[item], _ = step(agent, State.MODEL)
		assert (item.content, run.question) == ('Seen 10.20.30.40.', 'Seen 10.20.30.40.')
		assert run.history.messages[-1]['content'] == f'Seen {placeholder}.'


# --- TOOLS --------------------------------------------------------------------------------------------------

class TestTools:

	def agent(self, tmp_path, monkeypatch, outcome, *items, **fields):
		frontend = Script()
		run = make_run(tmp_path, frontend, mode='scan', announced=True, **fields)
		agent = started(run)
		run.budget.used = 1
		run.calls = [tool_call()]
		seen = []

		def execute(calls, ctx):
			seen.append((calls, ctx, ctx.result_budget, ctx.stop))
			return (yield from batch(outcome, *items)(calls, ctx))

		monkeypatch.setattr(agent_module, 'execute', execute)
		return agent, run, seen

	def test_results_go_to_the_history_and_the_model_is_told_to_go_on(self, tmp_path, monkeypatch):
		card = Ai(content='id', ai_type='shell')
		outcome = Outcome(results=[result(content='uid=0', runner_id='r1', runner_type='task')], ran=[Call('run_shell')])
		agent, run, seen = self.agent(tmp_path, monkeypatch, outcome, card, stop=Ai(content='old', ai_type='stopped'))
		items, state = step(agent, State.TOOLS)
		assert (state, items, run.progress) == (State.PREPARE, [card], 1)
		[(calls, ctx, result_budget, stop)] = seen   # the batch starts with a budget for its results and no stop
		assert calls is run.calls and ctx is run and result_budget > 0 and stop is None
		tool, user = run.history.messages[-2:]
		assert {key: tool[key] for key in ('role', 'tool_call_id', 'name', 'content', '_runner_id', '_runner_type')} == {
			'role': 'tool', 'tool_call_id': 'c1', 'name': 'run_shell', 'content': 'uid=0', '_runner_id': 'r1',
			'_runner_type': 'task'}
		go_on = json.loads(user['content'])
		assert (user['role'], go_on['iteration'], go_on['max']) == ('user', 1, CEILING) and go_on['instruction']

	def test_spent_budget_gets_no_message_to_go_on(self, tmp_path, monkeypatch):
		outcome = Outcome(results=[result()], ran=[Call('run_shell')])
		agent, run, _ = self.agent(tmp_path, monkeypatch, outcome, budget=Budget(1))
		assert step(agent, State.TOOLS) == ([], State.PREPARE)
		assert run.history.messages[-1]['role'] == 'tool'

	@pytest.mark.parametrize('kinds, text', [
		(['denied'], 'Some actions were denied by guardrails. Try alternative approaches that stay within allowed'),
		(['malformed', 'denied'], 'No tool call ran:'),
	])
	def test_batch_where_nothing_ran_is_sent_back_even_with_a_spent_budget(self, tmp_path, monkeypatch, kinds, text):
		results = [result(call_id=f'c{n}', content='{"error": "no"}', kind=kind) for n, kind in enumerate(kinds)]
		agent, run, _ = self.agent(tmp_path, monkeypatch, Outcome(results=results), budget=Budget(1))
		assert step(agent, State.TOOLS) == ([], State.PREPARE)
		assert [m['role'] for m in run.history.messages[-len(kinds) - 1:]] == ['tool'] * len(kinds) + ['user']
		assert text in users(run)[-1] and run.progress == 0

	def test_turn_that_ends_on_a_workspace_query_gets_three_more_iterations(self, tmp_path, monkeypatch):
		outcome = Outcome(results=[result('query_workspace')], ran=[Call('run_shell'), Call('query_workspace')])
		agent, run, _ = self.agent(tmp_path, monkeypatch, outcome, budget=Budget(10))
		limits = []
		for _ in range(5):
			step(agent, State.TOOLS)
			limits.append(run.budget.limit)
		assert limits == [11, 12, 13, 13, 13]

	def test_query_that_is_not_the_last_call_buys_nothing(self, tmp_path, monkeypatch):
		outcome = Outcome(results=[result()], ran=[Call('query_workspace'), Call('run_shell')])
		agent, run, _ = self.agent(tmp_path, monkeypatch, outcome, budget=Budget(10))
		step(agent, State.TOOLS)
		assert run.budget.limit == 10

	def test_stop_ends_the_turn_and_its_item_is_the_prompt(self, tmp_path, monkeypatch):
		stopped = Ai(content='Next?', ai_type='stopped', choices=['a', 'b'], extra_data={'prompt_uuid': 'p1'})
		outcome = Outcome(results=[result()], ran=[Call('run_shell'), Call('stop')])
		agent, run, _ = self.agent(tmp_path, monkeypatch, outcome, stopped)
		items, state = step(agent, State.TOOLS)
		assert (state, items, run.stop, run.progress) == (State.SETTLE, [stopped], stopped, 1)
		assert agent.frontend.heard('adopt') == [('adopt', stopped)]
		assert [m['role'] for m in run.history.messages[-1:]] == ['tool']

	def test_mode_change_takes_effect_as_it_passes(self, tmp_path, monkeypatch):
		changed = Ai(content='exploit', ai_type='mode_changed')
		agent, run, _ = self.agent(tmp_path, monkeypatch, Outcome(results=[result('change_mode')], ran=[Call('change_mode')]),
		                           changed, mode_is_auto=True)
		items, state = step(agent, State.TOOLS)
		assert (state, items, run.mode, run.mode_is_auto) == (State.PREPARE, [changed], 'exploit', True)
		assert notices(agent.frontend.said) == [('Info', 'Switched to exploit mode')]

	def test_subagent_whose_calls_nobody_can_approve_hands_back(self, tmp_path, monkeypatch):
		blocked = {'unapproved': {f'shell: cmd{n}': 'needs approval' for n in range(22)}, 'denied': {'target: x': 'scope'}}
		agent, run, _ = self.agent(
			tmp_path, monkeypatch, Outcome(kind='blocked', results=[result()]), subagent=True, blocked=blocked,
			unapproved_streak=3)
		[item], state = step(agent, State.TOOLS)
		assert (state, item.ai_type, item.summary, item.mode, item.model) == (State.DONE, 'response', True, 'scan', MODEL)
		assert item.extra_data == {
			'blocked_unapproved': list(blocked['unapproved']), 'blocked_denied': ['target: x']}
		lines = item.content.split('\n')
		assert lines[0].startswith('Stopped early: 3 actions in a row were denied')
		assert lines[2] == '- shell: cmd0: needs approval' and '- ... and 2 more' in lines
		assert '- target: x: scope' in lines
		assert run.history.messages[-1] == {'role': 'assistant', 'content': item.content}

	def test_message_instead_of_an_approval_is_the_next_turn(self, tmp_path, monkeypatch):
		steers = (Steer('stop that, look at port 80', 'u1'),)
		outcome = Outcome(kind='interjected', results=[result(content='{"error": "not run"}')], steers=steers)
		agent, run, _ = self.agent(tmp_path, monkeypatch, outcome)
		assert step(agent, State.TOOLS) == ([], State.PREPARE)
		assert [m['role'] for m in run.history.messages[-2:]] == ['tool', 'user']
		assert users(run)[-1] == STEER_PREFIX + 'stop that, look at port 80'
		assert [steer for steer, _ in agent.frontend.consumed] == list(steers)

	def test_batch_of_a_revoked_run_aborts_it_and_stops_what_it_started(self, tmp_path, monkeypatch, llm):
		def execute(calls, ctx):
			yield from ()
			raise Aborted()
		monkeypatch.setattr(agent_module, 'execute', execute)
		child = mock.Mock(done=False, sync=True)
		run = make_run(tmp_path, mode='scan', prompt='go', spawned_runners={'r1': child})
		llm.replies = [Reply(tool_calls=[tool_call()], stop='tools', usage=USAGE, model=MODEL)]
		agent = Agent(run)
		list(agent.run())
		assert (agent.state, [m['role'] for m in run.history.messages]) == (State.ABORTED, ['system', 'user', 'assistant'])
		child.stop_process.assert_called_once()

	def test_real_batch_gives_the_model_what_its_item_stores(self, tmp_path):
		run = make_run(tmp_path, mode='scan', announced=True)
		agent = started(run)
		run.calls = [SimpleNamespace(id='c1', function=SimpleNamespace(name='run_shell', arguments='{not json'))]
		items, state = step(agent, State.TOOLS)
		[doc] = [i for i in items if isinstance(i, Ai) and i.ai_type == 'tool_result']
		tool, user = run.history.messages[-2:]
		assert (state, tool['role'], tool['tool_call_id'], user['role']) == (State.PREPARE, 'tool', 'c1', 'user')
		assert doc.message['content'] == tool['content'] and 'malformed JSON arguments' in tool['content']


# --- a front end that reads the store -----------------------------------------------------------------------

def steer_doc(text, uuid='s1', **fields):
	return {'_type': 'ai', 'ai_type': 'steer', 'status': 'pending', 'content': text, '_uuid': uuid, '_timestamp': 1,
	        '_context': {'session_id': 'sess'}, **fields}


class TestStoreFrontEnd:
	"""PREPARE of a run whose user writes to the store."""

	def prepare(self, tmp_path, store, **fields):
		run = make_run(tmp_path, Remote(timeout=0), _query_engine=store, announced=True, **fields)
		agent = started(run)
		return run, agent, step(agent, State.PREPARE)

	def test_pending_steer_is_read_once(self, tmp_path):
		store = FakeStore([steer_doc('actually focus on the login form'), steer_doc('of another session', 's2') | {
			'_context': {'session_id': 'other'}}])
		run, agent, (items, state) = self.prepare(tmp_path, store)
		assert (state, items) == (State.MODEL, [])   # the steer doc is the stored entry: no other item
		assert users(run) == [STEER_PREFIX + 'actually focus on the login form']
		assert [doc['status'] for doc in store.docs] == ['consumed', 'pending']
		step(agent, State.PREPARE)
		assert len(users(run)) == 1

	def test_steer_the_store_cannot_mark_as_read_is_still_read_once(self, tmp_path, llm):
		store = FakeStore([steer_doc('focus on the login form')])
		store.update = _DownStore().update
		run, agent, _ = self.prepare(tmp_path, store, budget=Budget(3))
		llm.replies = [Reply(content=f'noted {n}', usage=USAGE, model=MODEL) for n in range(20)]
		state = State.MODEL
		while state not in (State.WAIT, State.DONE):
			state = step(agent, state)[1]
		assert users(run) == [STEER_PREFIX + 'focus on the login form']
		assert (len(llm.calls), store.docs[0]['status']) == (1, 'pending')

	def test_store_that_cannot_be_read_has_no_steer(self, tmp_path):
		run, _, (items, state) = self.prepare(tmp_path, _DownStore())
		assert (state, items, users(run)) == (State.MODEL, [], [])

	@pytest.mark.parametrize('switch, changed, after', [
		('attack', ['scan'], ('scan', False)),      # the earlier name of scan; a mode the user asks for is pinned
		('exploit', ['exploit'], ('exploit', False)),
		('auto', ['chat'], ('chat', True)),
		('chat', [], ('chat', False)),
		('bogus', [], ('chat', False)),
		(None, [], ('chat', False)),
		({'$ne': 1}, [], ('chat', False)),
	])
	def test_mode_sent_with_a_steer_is_applied_before_the_next_model_call(self, tmp_path, switch, changed, after):
		store = FakeStore([steer_doc('Done', switch_mode=switch)])
		run, agent, (items, state) = self.prepare(tmp_path, store)
		assert state is State.MODEL
		assert [(i.ai_type, i.content) for i in items] == [('mode_changed', mode) for mode in changed]
		assert (run.mode, run.mode_is_auto) == after
		assert step(agent, State.PREPARE) == ([], State.MODEL)   # asked once, applied once


# --- SETTLE and WAIT ----------------------------------------------------------------------------------------

class TestSettle:

	@pytest.mark.parametrize('interactive, state', [(True, State.WAIT), (False, State.DONE)])
	def test_turn_is_saved_then_the_user_is_waited_for_if_there_is_one(self, tmp_path, interactive, state):
		run = make_run(tmp_path, Script(interactive=interactive))
		agent = started(run)
		run.history.add_user('hi')
		assert step(agent, State.SETTLE) == ([], state)
		assert json.loads((tmp_path / 'history.json').read_text()) == run.history.messages
		assert json.loads((tmp_path / 'session.json').read_text()) == {'session_id': 'sess'}

	def test_store_is_the_conversation_of_a_persistent_front_end(self, tmp_path):
		run = make_run(tmp_path, Script(interactive=True, persistent=True))
		assert step(started(run), State.SETTLE) == ([], State.WAIT)
		assert list(tmp_path.iterdir()) == []

	def test_message_sent_meanwhile_is_the_next_turn(self, tmp_path):
		steer, stop = Steer('one more thing', 'u1'), Ai(content='Next?', ai_type='stopped')
		frontend = Script(steers=[steer], interactive=True)
		run = make_run(tmp_path, frontend, stop=stop)
		assert step(started(run), State.SETTLE) == ([], State.PREPARE)
		assert users(run) == [STEER_PREFIX + 'one more thing']
		assert frontend.heard('withdraw') == [('withdraw', stop)]
		assert not (tmp_path / 'history.json').exists()


class TestWait:

	def agent(self, tmp_path, *answers, persistent=False, **fields):
		frontend = Script(answers=answers, interactive=True, persistent=persistent)
		run = make_run(tmp_path, frontend, announced=True, **fields)
		return started(run), run, frontend

	def test_end_of_a_text_turn_puts_its_text_back_to_the_user(self, tmp_path):
		agent, run, frontend = self.agent(tmp_path, None, None, question='Shall I go on?')
		assert step(agent, State.WAIT) == ([], State.DONE)
		run.question = ''
		step(agent, State.WAIT)
		assert [(p.kind, p.question, p.choices, p.doc) for p in frontend.asked] == [
			('stopped', 'Shall I go on?', [], None), ('stopped', "What's next?", [], None)]

	def test_stop_item_is_the_prompt(self, tmp_path):
		stop = Ai(content='Which one?', ai_type='stopped', choices=['a', 'b'], multiple=True,
		          extra_data={'prompt_uuid': 'p1'})
		agent, run, frontend = self.agent(tmp_path, None, stop=stop)
		step(agent, State.WAIT)
		[prompt] = frontend.asked
		assert (prompt.kind, prompt.question, prompt.choices, prompt.multiple, prompt.doc) == (
			'stopped', 'Which one?', ['a', 'b'], True, stop)

	def test_items_of_the_front_end_are_passed_on(self, tmp_path, monkeypatch):
		agent, run, frontend = self.agent(tmp_path)
		pending = Ai(content="What's next?", ai_type='stopped', status='pending')

		def ask(prompt):
			yield pending
			return None

		monkeypatch.setattr(frontend, 'ask', ask)
		assert step(agent, State.WAIT) == ([pending], State.DONE)

	@pytest.mark.parametrize('mode, floor, limit', [
		('scan', 100, 100),        # the config floor over the mode's own cap
		('research', 3, 12),       # the mode's cap over a lower floor
		('monitor', 50, 50),       # a mode with no cap of its own: the floor
		('scan', 0, CEILING),      # a floor of 0 is no cap
	])
	def test_iterations_reset_starts_a_fresh_batch_and_goes_on(self, tmp_path, mode, floor, limit):
		agent, run, _ = self.agent(tmp_path, Answer('', action=Action.RESET), mode=mode, budget=Budget(9, used=9))
		with mock.patch.dict(CONFIG.addons.ai, {'max_iterations': floor}):
			items, state = step(agent, State.WAIT)
			assert agent._mode_limit() == limit   # the cap a run starts with in this mode
		assert (state, run.budget.used, run.budget.limit) == (State.PREPARE, 0, limit)
		assert [i.message for i in items] == [f'Iterations reset: 0/{limit}.']
		assert run.history.messages[-1]["role"] == "user"   # the model is asked to go on

	def test_iterations_reset_ends_a_run_extended_too_often(self, tmp_path):
		agent, run, _ = self.agent(tmp_path, Answer('', action=Action.RESET), budget=Budget(9, used=9))
		run.budget.counts['extension'] = LIMITS['extension']
		items, state = step(agent, State.WAIT)
		assert (state, [i.message for i in items], run.budget.used) == (State.DONE, [EXTENSIONS_SPENT], 9)

	def test_answer_is_the_next_turn_and_buys_iterations(self, tmp_path):
		agent, run, _ = self.agent(tmp_path, Answer('look at port 80', extend=5), budget=Budget(3, used=3))
		run.budget.counts['nudge'] = 1
		[item], state = step(agent, State.WAIT)
		assert (state, run.budget.limit, run.prompt) == (State.PREPARE, 8, 'look at port 80')
		assert (item.ai_type, item.content) == ('prompt', 'look at port 80')
		assert item.message == {"role": "user", "content": run.history.messages[-1]["content"]}
		assert set(item.extra_data) == {'tokens', 'context_window', 'by_role'}
		assert users(run) == ['look at port 80'] and 'nudge' not in run.budget.counts

	@pytest.mark.parametrize('mode, auto, answer, after, changed', [
		('chat', False, Answer('scan the target'), ('chat', False), False),
		('chat', True, Answer('scan the target'), ('scan', True), True),
		('scan', True, Answer('summarize the findings'), ('scan', True), False),
		('chat', False, Answer('go', mode='exploit'), ('exploit', False), True),
		('chat', True, Answer('go', mode='chat'), ('chat', False), True),
		('chat', False, Answer('scan the target', mode='auto'), ('scan', True), True),
	])
	def test_answer_switches_the_mode_or_lets_it_follow(self, tmp_path, mode, auto, answer, after, changed):
		agent, run, frontend = self.agent(tmp_path, answer, mode=mode, mode_is_auto=auto)
		items, state = step(agent, State.WAIT)
		assert (state, (run.mode, run.mode_is_auto)) == (State.PREPARE, after)
		assert [(i.ai_type, i.content) for i in items[1:]] == ([('mode_changed', after[0])] if changed else [])
		switched = ('Info', f'Switched to {after[0]} mode')
		assert (switched in notices(frontend.said)) is changed
		assert ('run_shell' in run.tools) is (after[0] != 'chat')

	def test_a_new_user_answer_clears_the_override_back_to_the_model(self, tmp_path):
		agent, run, _ = self.agent(tmp_path, Answer('look again'), model_override='other', override_reason='refused')
		items, state = step(agent, State.WAIT)
		assert (state, run.model_override, run.override_reason) == (State.PREPARE, '', '')
		changed = [i for i in items if isinstance(i, Ai) and i.ai_type == 'model_changed']
		assert [(i.content, i.extra_data['from'], i.extra_data['reason']) for i in changed] == [(MODEL, 'other', 'cleared')]

	def test_a_message_instead_of_an_answer_keeps_the_override(self, tmp_path):
		# A steer adds to the work the fallback is already doing: the turn is not over, the override stays.
		steer = Steer('also check port 443', 'u1')
		answer = Answer('', action=Action.STEERS, steers=(steer,))
		agent, run, _ = self.agent(tmp_path, answer, model_override='other', override_reason='refused')
		assert step(agent, State.WAIT) == ([], State.PREPARE)
		assert (run.model_override, run.override_reason) == ('other', 'refused')

	def test_messages_instead_of_an_answer_are_plain_user_turns(self, tmp_path):
		steers = (Steer('new idea', 'u1'), Steer('and this', 'u2'))
		agent, run, frontend = self.agent(tmp_path, Answer('', action=Action.STEERS, steers=steers))
		assert step(agent, State.WAIT) == ([], State.PREPARE)
		assert users(run) == ['new idea', 'and this']
		assert [steer for steer, _ in frontend.consumed] == list(steers)

	def test_compaction_asked_at_the_prompt_asks_again(self, tmp_path, llm):
		agent, run, _ = self.agent(tmp_path, Answer('', action=Action.COMPACT))
		for n in range(4):
			run.history.add_user(f'question {n}')
			run.history.add_assistant(f'answer {n}')
		llm.replies = [Reply(content='so far', usage=USAGE)]
		items, state = step(agent, State.WAIT)
		assert (state, ai_types(items)) == (State.WAIT, ['chat_compacted'])

	def test_fallback_reruns_the_last_turn_and_stays_on_the_fallback_for_the_turn(self, tmp_path, llm):
		agent, run, _ = self.agent(
			tmp_path, Answer('', action=Action.FALLBACK), fallback_model='other', question='I cannot do that.')
		run.history.add_user('exploit example.com')
		run.history.messages.append({'role': 'assistant', 'tool_calls': [{
			'id': 'c1', 'type': 'function', 'function': {'name': 'run_shell', 'arguments': '{}'}}]})
		run.history.add_tool_result('run_shell', 'c1', 'out')
		run.history.add_user('continue')
		kept = copy.deepcopy(run.history.messages)
		run.history.add_assistant('I cannot do that.')
		run.history.add_user(NUDGE)
		run.history.add_assistant('I cannot do that.')
		items, state = step(agent, State.WAIT)
		assert (state, notices(items), run.history.messages) == (
			State.MODEL, [('Warning', "Retrying the last turn on 'other' for the rest of this turn.")], kept)
		assert (run.question, run.model_override, run.override_reason) == ('', 'other', 'user')
		assert 'model_changed' in ai_types(items)
		llm.replies = [Reply(content='Done.', model='other', usage=USAGE)]
		items, _ = step(agent, State.MODEL)
		assert [(i.ai_type, i.model) for i in items if isinstance(i, Ai)] == [('response', 'other')]
		sent = llm.calls[0].messages   # the whole conversation, without the declined reply
		assert ([m['role'] for m in sent], sent[-1]['content']) == ([m['role'] for m in kept], 'continue')
		assert [call.model for call in llm.calls] == ['other']
		assert run.model_override == 'other'   # still on the fallback for the rest of the turn
		assert run.context['ai_tokens'] == USAGE['tokens']

	def test_fallback_when_already_on_the_fallback_is_a_no_op(self, tmp_path):
		agent, run, _ = self.agent(
			tmp_path, Answer('', action=Action.FALLBACK), fallback_model='other', model_override='other')
		run.history.add_user('do it')
		run.history.add_assistant('I cannot do that.')
		before = copy.deepcopy(run.history.messages)
		items, state = step(agent, State.WAIT)
		assert (state, run.history.messages, run.model_override) == (State.WAIT, before, 'other')
		assert notices(items) == [('Info', "Already on 'other' for this turn; your next message goes back to 'gpt-4o-mini'.")]

	@pytest.mark.parametrize('fallback, turns, notice', [
		('', ['do it', 'I cannot do that.'],
		 'No fallback model set: use --fallback-model or `secator config set addons.ai.fallback_model <model>`.'),
		('other', [], 'Nothing to retry yet: /fallback re-runs the last turn on the fallback model.'),
	])
	def test_nothing_to_retry_asks_again(self, tmp_path, fallback, turns, notice):
		agent, run, _ = self.agent(tmp_path, Answer('', action=Action.FALLBACK), fallback_model=fallback)
		for role, content in zip(('user', 'assistant'), turns):
			run.history.messages.append({'role': role, 'content': content})
		before = copy.deepcopy(run.history.messages)
		items, state = step(agent, State.WAIT)
		assert (state, notices(items), run.history.messages, run.model_override) == (
			State.WAIT, [('Warning', notice)], before, '')

	def test_retry_after_a_flagged_refusal_keeps_the_history(self, tmp_path):
		agent, run, _ = self.agent(tmp_path, Answer('', action=Action.FALLBACK), fallback_model='other')
		run.history.add_user('first')
		run.history.add_assistant('answer')
		run.history.add_user('exploit example.com')   # declined with a flagged refusal: no reply in the history
		before = copy.deepcopy(run.history.messages)
		assert step(agent, State.WAIT)[1] == State.MODEL and run.history.messages == before

	@pytest.mark.parametrize('persistent, state', [(True, State.DONE), (False, State.WAIT)])
	def test_dismissed_prompt_is_never_a_message(self, tmp_path, persistent, state):
		stop = Ai(content='Which one?', ai_type='stopped', choices=['a'], extra_data={'prompt_uuid': 'p1'})
		agent, run, frontend = self.agent(tmp_path, Answer(DISMISS_ANSWER), None, persistent=persistent, stop=stop)
		assert step(agent, State.WAIT) == ([], state)
		assert (users(run), run.stop, run.question, run.budget.counts) == ([], None, '', {})
		if not persistent:   # a local run waits for the next message with a plain prompt
			step(agent, State.WAIT)
			assert (frontend.asked[1].question, frontend.asked[1].choices) == ("What's next?", [])

	@pytest.mark.parametrize('persistent, state', [(True, State.DONE), (False, State.WAIT)])
	def test_empty_answer_is_never_a_message(self, tmp_path, persistent, state):
		agent, run, _ = self.agent(tmp_path, Answer(''), Answer('  \n'), persistent=persistent)
		assert [step(agent, State.WAIT) for _ in range(2)] == [([], state)] * 2
		assert (users(run), run.budget.counts) == ([], {})

	def test_same_answer_three_times_without_progress_ends_the_run(self, tmp_path):
		agent, run, _ = self.agent(tmp_path, Answer('Go on'), Answer(' go ON '), Answer('go on'))
		steps = [step(agent, State.WAIT) for _ in range(3)]
		assert [state for _, state in steps] == [State.PREPARE, State.PREPARE, State.DONE]
		assert notices(steps[-1][0]) == [
			('Warning', "Stopping: the same answer was provided to repeated follow-ups; the run isn't progressing.")]
		assert users(run) == ['Go on', ' go ON ']

	@pytest.mark.parametrize('answers, progress', [
		(['go on', 'go on', 'other', 'go on', 'go on'], [0, 0, 0, 0, 0]),   # a different answer starts the count over
		(['go on'] * 6, [0, 0, 1, 1, 2, 2]),                               # so does a tool run between two answers
	])
	def test_answers_that_are_not_a_loop(self, tmp_path, answers, progress):
		agent, run, _ = self.agent(tmp_path, *[Answer(text) for text in answers])
		states = []
		for done in progress:
			run.progress = done
			states.append(step(agent, State.WAIT)[1])
		assert states == [State.PREPARE] * len(answers)

	def test_run_that_used_up_its_extensions_ends_instead_of_asking_again(self, tmp_path):
		agent, run, _ = self.agent(tmp_path, Answer('a'), Answer('b'), budget=Budget(10))
		run.budget.counts['extension'] = LIMITS['extension'] - 1
		(_, first), (items, second) = [step(agent, State.WAIT) for _ in range(2)]
		assert (first, second, run.budget.limit, users(run)) == (State.PREPARE, State.DONE, 11, ['a'])
		assert [kind for kind, _ in notices(items)] == ['Warning']

	def test_steers_do_not_extend_a_run_past_its_extensions(self, tmp_path):
		frontend = Script(steers=[Steer('one more', 'u1')])
		run = make_run(tmp_path, frontend, announced=True, budget=Budget(2, used=2))
		run.budget.counts['extension'] = LIMITS['extension']
		items, state = step(started(run), State.PREPARE)
		assert (state, run.budget.limit, users(run)) == (State.SETTLE, 2, [STEER_PREFIX + 'one more'])


# --- the driver ---------------------------------------------------------------------------------------------

class TestDriver:

	def test_each_billed_call_is_recorded_once(self, tmp_path, llm):
		run = make_run(tmp_path, mode='', mode_is_auto=True, intent_model='intent-model', prompt='please handle it')
		llm.replies = [
			Reply(content='chat', usage=USAGE, model='intent-model'), Reply(error='empty response', usage=USAGE, model=MODEL),
			Reply(content='Done.', usage=USAGE, model=MODEL)]
		items = list(Agent(run).run())
		records = [i for i in items if isinstance(i, Ai) and i.ai_type in ('response', 'usage')]
		assert [(i.ai_type, i.extra_data.get('purpose'), i.model) for i in records] == [
			('usage', 'intent detection', 'intent-model'), ('usage', 'main', MODEL), ('response', None, MODEL)]
		for key, context_key, _ in USAGE_COUNTERS:
			assert sum(i.extra_data[key] for i in records) == run.context[context_key]

	def test_records_left_by_a_run_that_ended_early_are_stored(self, tmp_path):
		run = make_run(tmp_path)
		agent = started(run)
		run.records.append(agent._usage(Reply(usage=USAGE, model=MODEL), 'intent detection'))
		agent.finish(State.ABORTED)
		assert [d['ai_type'] for d in run.get_query_engine().docs] == ['usage'] and run.records == []

	def test_each_step_is_on_disk_before_the_next_one_starts(self, tmp_path, monkeypatch):
		"""A run killed mid-turn never reaches `finish`: what it resumes from is what each step saved."""
		run, on_disk = make_run(tmp_path, mode='scan', prompt='scan the target'), []
		replies = [Reply(tool_calls=[tool_call(command='id')], stop='tools', usage=USAGE, model=MODEL),
		           Reply(stop='error', error='provider down', model=MODEL)]

		def snapshot():
			on_disk.append([m['role'] for m in json.loads((tmp_path / 'history.json').read_text())])

		def execute(calls, ctx):
			snapshot()
			yield from ()
			return Outcome(results=[result(content='uid=0')], ran=[Call('run_shell')])
		monkeypatch.setattr(agent_module, 'call_llm', lambda *args, **kwargs: snapshot() or replies.pop(0))
		monkeypatch.setattr(agent_module, 'execute', execute)
		list(Agent(run).run())
		assert on_disk == [
			['system', 'user'],                              # first model call
			['system', 'user', 'assistant'],                 # the tools run: the reply that asked for them is kept
			['system', 'user', 'assistant', 'tool', 'user']]  # next model call: the results are kept

	def test_one_turn_from_start_to_done(self, tmp_path, llm, monkeypatch):
		frontend = Script()
		run = make_run(tmp_path, frontend, mode='scan', prompt='scan the target')
		calls = [tool_call(command='id')]
		llm.replies = [
			Reply(tool_calls=calls, stop='tools', usage=USAGE, model=MODEL),
			Reply(tool_calls=[tool_call('c2', 'stop')], stop='tools', usage=USAGE, model=MODEL)]
		stopped = Ai(content='Done.', ai_type='stopped', extra_data={'prompt_uuid': 'p1'})
		outcomes = iter([
			batch(Outcome(results=[result(content='uid=0')], ran=[Call('run_shell')])),
			batch(Outcome(ran=[Call('stop')]), stopped)])
		monkeypatch.setattr(agent_module, 'execute', lambda calls, ctx: next(outcomes)(calls, ctx))
		agent = Agent(run)
		items = list(agent.run())
		assert agent.state is State.DONE
		assert [type(i).__name__ if not isinstance(i, Ai) else i.ai_type for i in items] == [
			'prompt', 'response', 'response', 'stopped']
		assert [i.extra_data['iteration'] for i in items if isinstance(i, Ai) and i.ai_type == 'response'] == [1, 2]
		assert [m['role'] for m in llm.calls[1].messages] == ['system', 'user', 'assistant', 'tool', 'user']
		assert run.context['ai_tokens'] == 2 * USAGE['tokens']
		assert json.loads((tmp_path / 'history.json').read_text()) == run.history.messages
		assert frontend.heard('park') == [('park',)]

	def test_run_that_never_started_leaves_nothing(self, tmp_path):
		frontend, out = Script(persistent=True), []
		run = make_run(tmp_path, frontend, context={'celery_id': 'd1'})
		agent = Agent(run)
		assert notices(list(agent.run())) == [('Info', 'No prompt provided. Exiting.')]
		assert (agent.state, frontend.heard('park'), out, list(tmp_path.iterdir())) == (State.DONE, [], [], [])

	def test_revoked_run_stops_at_the_next_state(self, tmp_path, llm):
		revoked, out = [], []
		frontend = Script(persistent=True)
		run = make_run(tmp_path, frontend, prompt='hi', aborted=lambda: bool(revoked), context={'celery_id': 'd1'})
		llm.replies = [Reply(tool_calls=[tool_call()], stop='tools', model=MODEL)]
		agent = Agent(run)
		items = []
		for item in agent.run():
			items.append(item)
			if isinstance(item, Ai) and item.ai_type == 'response':
				revoked.append(True)
		assert agent.state is State.ABORTED and len(llm.calls) == 1
		assert ai_types(items) == ['prompt', 'response']
		assert frontend.heard('park') == [('park',)] and out == []
		assert markers(run) == [('aborted', 'd1')]   # the turn can be delivered again

	def test_revoke_during_a_rate_limit_wait_ends_the_run(self, tmp_path, llm, monkeypatch):
		monkeypatch.setattr(interactivity, 'pause', REAL_PAUSE)  # it is what sees the revoke
		monkeypatch.setattr('time.sleep', lambda seconds: pytest.fail('slept through a revoke'))
		revoked = []
		run = make_run(tmp_path, Script(persistent=True), prompt='hi', aborted=lambda: bool(revoked),
		               context={'celery_id': 'd1'})
		llm.replies = [Reply(stop='rate_limit', model=MODEL)]
		agent = Agent(run)
		items = []
		for item in agent.run():
			items.append(item)
			if isinstance(item, Warning):
				revoked.append(True)
		assert agent.state is State.ABORTED and len(llm.calls) == 1
		assert notices(items)[-1] == ('Warning', 'Rate limit exceeded (attempt 1/4) - retrying in 15s')
		assert markers(run) == [('aborted', 'd1')]

	def test_run_revoked_before_it_started(self, tmp_path, llm):
		agent = Agent(make_run(tmp_path, prompt='hi', aborted=lambda: True))
		assert (list(agent.run()), agent.state, llm.calls) == ([], State.ABORTED, [])

	@pytest.mark.parametrize('raised, state, yielded, said, marked', [
		(Aborted(), 'ABORTED', [], [], False),
		(RuntimeError('boom'), 'FAILED', [('Error', 'RuntimeError: boom')], [], True),
		(UserInputTimeout('No answer for stopped prompt after 600s; worker exiting'), 'PARKED', [],
		 [('Warning', 'No answer for stopped prompt after 600s; worker exiting')], True),
	])
	def test_what_ends_a_run_early(self, tmp_path, llm, raised, state, yielded, said, marked):
		frontend, out = Script(persistent=True, interactive=True), []
		run = make_run(tmp_path, frontend, prompt='hi', context={'celery_id': 'd1'})
		llm.replies = [raised]
		agent = Agent(run)
		items = list(agent.run())
		assert agent.state is State[state]
		assert notices(items) == yielded and notices(frontend.said) == said
		assert frontend.heard('park') == [('park',)]
		assert markers(run) == [('completed' if marked else 'aborted', 'd1')]

	@pytest.mark.parametrize('persistent, celery_id, marked', [
		(True, 'd1', True), (True, '', False), (False, 'd1', False)])
	def test_delivery_is_marked_done_for_a_persistent_front_end(self, tmp_path, llm, persistent, celery_id, marked):
		out = []
		run = make_run(tmp_path, Script(persistent=persistent), prompt='hi', context={'celery_id': celery_id})
		llm.replies = [Reply(content='hello', model=MODEL)]
		agent = Agent(run)
		list(agent.run())
		assert agent.state is State.DONE
		assert markers(run) == ([('completed', 'd1')] if marked else [])
		assert (tmp_path / 'history.json').exists() is not persistent

	def test_failing_step_of_the_end_does_not_skip_the_others(self, tmp_path, llm, monkeypatch):
		frontend, out, torn = Script(persistent=True), [], []
		run = make_run(tmp_path, frontend, prompt='hi', context={'celery_id': 'd1'}, isolated=True)
		monkeypatch.setattr(frontend, 'park', mock.Mock(side_effect=RuntimeError('store down')))
		monkeypatch.setattr('secator.ai.tools.shell._teardown_sandbox_container', torn.append)
		llm.replies = [Reply(content='hello', model=MODEL)]
		list(Agent(run).run())
		frontend.park.assert_called_once_with()
		assert torn == [run] and markers(run) == [('completed', 'd1')]

	def test_closed_generator_still_ends_the_run(self, tmp_path, llm):
		frontend, out = Script(persistent=True), []
		run = make_run(tmp_path, frontend, prompt='hi', context={'celery_id': 'd1'})
		agent = Agent(run)
		gen = agent.run()
		assert next(gen).ai_type == 'prompt'
		gen.close()
		assert (agent.state, frontend.heard('park'), markers(run)) == (State.ABORTED, [('park',)], [('aborted', 'd1')])

	def test_interactive_run_goes_on_until_the_user_leaves(self, tmp_path, llm):
		frontend = Script(answers=[Answer('and port 80?'), None], interactive=True)
		run = make_run(tmp_path, frontend, prompt='hi')
		llm.replies = [Reply(content='hello', model=MODEL), Reply(content='closed', model=MODEL)]
		agent = Agent(run)
		items = list(agent.run())
		assert agent.state is State.DONE
		assert ai_types(items) == ['prompt', 'response', 'prompt', 'response']
		assert [p.question for p in frontend.asked] == ['hello', 'closed']
		assert [m['role'] for m in json.loads(Path(tmp_path, 'history.json').read_text())] == [
			'system', 'user', 'assistant', 'user', 'assistant']
