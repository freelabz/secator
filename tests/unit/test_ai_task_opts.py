"""The `ai` task: its options, the run it wires for the agent, and what ends it before the agent starts."""
import importlib
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

from secator.ai.agent import CEILING, State
from secator.tasks.ai import is_revoked
from secator.ai.encryption import NullEncryptor, SensitiveDataEncryptor
from secator.ai.interactivity import Cli, Frontend, ParentChannel, Remote, Subagent, Tui
from secator.ai.llm import Reply
from secator.ai.prompts import MODES
from secator.config import CONFIG
from secator.definitions import ADDONS_ENABLED
from secator.output_types import Error, Info
from secator.rich import set_tui
from secator.tasks.ai import ai, resolve_llm_credentials
from tests.unit import test_ai_agent
from tests.unit.test_ai_agent import MODEL, USAGE, notices

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')
llm, pauses = test_ai_agent.llm, test_ai_agent.pauses   # the scripted model, and no real sleep
task_module = importlib.import_module('secator.tasks.ai')   # `secator.tasks.ai` is also the task class

FLAG = {'is_flag': True, 'default': False}
INTERNAL = {'default': None, 'internal': True}
# Every option of the task, as its users know it: name, definition, help.
OPTS = [
	('name', {'type': str, 'default': '', 'short': 'n', 'internal_name': 'session_name'},
	 'Name for the AI session or subagent'),
	('prompt', {'type': str, 'default': '', 'short': 'p'}, 'Prompt'),
	('mode', {'type': str, 'default': '', 'choices': list(MODES)},
	 'Mode: scan, chat, exploit, contribute, monitor, research'),
	('model', {'type': str, 'default': CONFIG.addons.ai.default_model}, 'LLM model'),
	('api_key', {'type': str, 'default': '', 'sensitive': True}, 'API key for LLM provider (defaults to configured key)'),
	('api_base', {'type': str, 'default': ''}, 'API base URL (defaults to configured base)'),
	('sensitive', {'is_flag': True, 'default': CONFIG.addons.ai.encrypt_pii}, 'Encrypt sensitive data'),
	('max_iterations', {'type': int, 'default': CONFIG.addons.ai.max_iterations}, 'Max iterations'),
	('temperature', {'type': float, 'default': CONFIG.addons.ai.temperature}, 'LLM temperature'),
	('dry_run', FLAG, 'Show without executing'),
	('intent_model', {'type': str, 'default': CONFIG.addons.ai.intent_model}, 'Model for intent detection'),
	('fallback_model', {'type': str, 'default': CONFIG.addons.ai.fallback_model},
	 'Model a declined (safety-refused) turn is retried on once'),
	('extra_tools', {'type': 'list', 'default': None},
	 "Extra AI tools to add on top of the mode baseline: comma-separated names or globs (e.g. "
	 "'sysreptor_*,add_suggestion'); globs match external tools only"),
	('max_tokens_total', {'type': int, 'default': CONFIG.addons.ai.max_tokens_total},
	 'Hard token limit - truncate oldest messages beyond this'),
	('interactive', {'type': str, 'default': 'local'}, 'Interactivity mode: local, remote, or auto'),
	('headless', FLAG,
	 'Run in the plain console instead of the Textual TUI (local interactive runs use the TUI by default; needs '
	 '`pip install textual`)'),
	('context', {'type': dict, **INTERNAL}, 'Context to pass to AI (findings, scope, objective)'),
	('in_scope', {'type': 'list', **INTERNAL},
	 'Platform-set allow-list of targets the AI must stay within (mandate scope; same host_in_scope as '
	 'in_scope/out_of_scope run options)'),
	('out_of_scope', {'type': 'list', **INTERNAL},
	 'Platform-set deny-list of targets the AI must never touch (mandate deny scope; deny wins over in_scope)'),
	('pii_map', {'type': dict, **INTERNAL, 'sensitive': True},
	 "Placeholder map handed down by the parent of a subagent, so it resolves the parent's placeholders"),
	('subagent', {**FLAG, 'internal': True}, 'Mark as subagent (suppresses interactive prompts and progress display)'),
	('max_workers', {'type': int, 'default': 3, 'internal': True}, 'Max concurrent tasks for batch execution'),
	('resume', FLAG, 'Resume a previous AI session'),
	('setup', FLAG, 'Run the interactive AI setup wizard (provider, key, model), then exit'),
	('test', FLAG, 'Check that the configured model replies, then exit (non-zero on failure)'),
	('modes', {'type': str, 'default': '', 'is_flag': False, 'flag_value': 'all'},
	 'List the AI modes, or show one with its tools, then exit'),
	('providers', FLAG, 'List the AI providers, then exit'),
	('models', {'type': str, 'default': '', 'is_flag': False, 'flag_value': 'all'},
	 'List the models of the configured provider, or of the one given, then exit'),
	('show_map', FLAG,
	 'Print the placeholder -> real value map and exit (shows real values; never saved to a report)'),
	('context_warnings', {'is_flag': True, 'default': True}, 'Show context window usage warnings at 50%/75%'),
	('async_tasks', FLAG, 'Run tasks/workflows asynchronously (via Celery worker)'),
	('show_prompt', FLAG, 'Write the rendered system prompt to stdout, then exit'),
	('dangerous', FLAG, 'Skip all permission engine checks (dangerous!)'),
	('isolated', {'is_flag': True, 'default': CONFIG.security.shell_isolated},
	 'Run every run_shell command inside a per-runner Docker container (DinD). Drops path/command permission '
	 'prompts (the container is the boundary); target prompts remain.'),
]


class FakeTui:
	"""What a front end that draws the run itself is bound to."""

	def __init__(self):
		self.sources = []

	def set_findings_source(self, workspace_id, context, session_id):
		self.sources.append((workspace_id, session_id))

	def tui_set_model_source(self, source):
		self.model_source = source

	def tui_set_saver(self, save):
		self.save = save

	def tui_set_usage_source(self, source):
		self.usage_source = source

	def tui_set_exporter(self, exporter):
		self.exporter = exporter

	def tui_set_decrypt(self, decrypt, session_id=None):
		self.decrypt = decrypt

	def tui_set_meta(self, **meta):
		self.meta = meta


@pytest.fixture
def tui():
	app = FakeTui()
	set_tui(app)
	yield app
	set_tui(None)


@pytest.fixture
def make_task(tmp_path):
	def make(inputs=('example.com',), context=None, **run_opts):
		task = ai(list(inputs), context=context or {}, **{'print_item': False, 'print_line': False, **run_opts})
		task._reports_folder = str(tmp_path)
		return task
	return make


def wire(task):
	run, credential_error = task._wire()
	return run


class TestOptions:

	def test_the_34_options_in_order(self):
		assert list(ai.opts) == [name for name, _, _ in OPTS] and len(OPTS) == 34

	@pytest.mark.parametrize('name, definition, text', OPTS, ids=[name for name, _, _ in OPTS])
	def test_option(self, name, definition, text):
		assert ai.opts[name] == {**definition, 'help': text}

	def test_mode_help_names_every_mode(self):
		assert ai.opts['mode']['help'] == f"Mode: {', '.join(MODES)}"

	def test_configured_key_is_never_an_option_default(self):
		with mock.patch.dict(CONFIG.addons.ai, {'api_key': 'CONFIGURED'}):
			assert ai.opts['api_key']['default'] == ''

	def test_task_is_never_redelivered(self):
		assert ai.max_retries == 0


class TestCredentials:

	@pytest.mark.parametrize('caller_base, caller_key, config_base, strict, expected', [
		('', '', '', True, ('', 'CONFIGURED', None)),
		('https://custom/v1', '', 'https://configured/v1', False, ('https://custom/v1', 'CONFIGURED', None)),
		('https://configured/v1', '', 'https://configured/v1', True, ('https://configured/v1', 'CONFIGURED', None)),
		('https://custom/v1', 'OWN', '', True, ('https://custom/v1', 'OWN', None)),
		('', 'OWN', 'https://configured/v1', True, ('https://configured/v1', 'OWN', None)),
		('https://custom/v1', '', '', True,
		 ('https://custom/v1', None, 'A custom api_base requires you to provide your own api_key.')),
	])
	def test_configured_key_is_not_sent_to_a_base_the_caller_chose(
			self, caller_base, caller_key, config_base, strict, expected):
		assert resolve_llm_credentials(caller_base, caller_key, config_base, 'CONFIGURED', strict) == expected

	def test_run_gets_the_resolved_credentials(self, make_task):
		config = {'api_key': 'CONFIGURED', 'api_base': 'https://configured/v1', 'custom_disallow_config_token': True}
		with mock.patch.dict(CONFIG.addons.ai, config):
			run, error = make_task()._wire()
			assert (run.api_base, run.api_key, error) == ('https://configured/v1', 'CONFIGURED', None)
			run, error = make_task(api_base='https://custom/v1')._wire()
			assert (run.api_base, run.api_key) == ('https://custom/v1', None) and 'own api_key' in error


class TestWire:

	@pytest.mark.parametrize('opts, active_tui, frontend', [
		({}, False, Cli),
		({'interactive': 'local'}, False, Cli),
		({'interactive': True}, False, Cli),
		({'interactive': False}, False, Frontend),
		({'interactive': 'auto'}, False, Frontend),
		({'interactive': 'remote'}, False, Remote),
		({'interactive': 'unknown'}, False, Frontend),
		({'interactive': 'local', 'subagent': True}, False, Frontend),
		({'interactive': 'remote', 'subagent': True}, False, Frontend),
		({'interactive': 'local'}, True, Tui),
		({'interactive': 'auto'}, True, Tui),
		({'interactive': 'remote'}, True, Remote),
		({'interactive': 'local', 'subagent': True}, True, Frontend),
	])
	def test_front_end(self, make_task, tui, opts, active_tui, frontend):
		if not active_tui:
			set_tui(None)
		task = make_task(print_item=True, print_line=True, **opts)
		notices_printed = ('print_info', 'print_warning', 'print_error')
		before = [getattr(task, flag, None) for flag in notices_printed]
		run = wire(task)
		assert type(run.backend) is frontend and run.backend.run is run
		# The items of a subagent are its parent's to show; a front end that draws the run prints nothing.
		quiet = bool(opts.get('subagent')) or frontend is Tui
		assert [getattr(task, flag, None) for flag in notices_printed] == ([False] * 3 if quiet else before)
		assert (task.print_item, task.print_line) == ((False, False) if frontend is Tui else (True, True))
		assert [session_id for _, session_id in tui.sources] == ([run.session_id] if frontend is Tui else [])

	@pytest.mark.parametrize('interactive, frontend', [('auto', Frontend), ('local', Tui)])
	def test_run_started_by_a_workflow_in_the_tui(self, make_task, tui, interactive, frontend):
		"""An `auto` run a workflow started stays unattended under the TUI: it never waits on a prompt."""
		assert type(wire(make_task(interactive=interactive, has_parent=True)).backend) is frontend

	@pytest.mark.parametrize('subagent, session_id, frontend', [
		(True, 'sess-child', Subagent),
		(True, 'sess-other', Frontend),   # no parent in this process opened a channel to that session
		(False, 'sess-child', Cli),
	])
	def test_only_a_channel_its_parent_opened_makes_a_subagent_front_end(self, make_task, subagent, session_id,
	                                                                       frontend):
		set_tui(None)
		task = make_task(subagent=subagent, context={'session_id': session_id})
		with ParentChannel().opened('sess-child') as channel:
			run = wire(task)
		assert type(run.backend) is frontend
		assert frontend is not Subagent or run.backend.channel is channel
		assert 'sess-child' not in ParentChannel.live

	def test_front_end_waits_as_long_as_configured(self, make_task):
		with mock.patch.dict(CONFIG.addons.ai, {'user_response_timeout': 42}):
			assert wire(make_task(interactive='remote')).backend.timeout == 42

	@pytest.mark.parametrize('opt_context, context, name, expected', [
		({'session_id': 'from-the-option'}, {'session_id': 'from-the-context'}, 'named', 'from-the-option'),
		(None, {'session_id': 'from-the-context'}, 'named', 'from-the-context'),
		({}, {}, 'named', 'named'),
		(None, {}, '', None),   # the id of the runner
	])
	def test_session_id(self, make_task, opt_context, context, name, expected):
		task = make_task(context=dict(context), session_name=name)
		if opt_context is not None:
			task.run_opts['context'] = opt_context
		run = wire(task)
		assert run.session_id == (expected or str(task.id))
		# Every item of the run carries it: it is how the docs of the session are found again.
		assert task.context['session_id'] == run.session_id and run.context is task.context
		assert run.session_name == name

	@pytest.mark.parametrize('mode, expected', [
		('', ('', True)), ('auto', ('', True)), ('chat', ('chat', False)), ('attack', ('scan', False)),
		('exploit', ('exploit', False)),
	])
	def test_mode_given_by_the_user_is_pinned(self, make_task, mode, expected):
		task = make_task(mode=mode, model='some-model')
		run = wire(task)
		assert (run.mode, run.mode_is_auto) == expected
		assert (task.context['ai_model'], task.context['ai_mode_is_auto']) == ('some-model', expected[1])

	@pytest.mark.parametrize('parent_auto, expected', [(True, ('chat', True)), (False, ('chat', False))])
	def test_subagent_of_an_auto_run_starts_in_its_mode_and_stays_auto(self, make_task, parent_auto, expected):
		task = make_task(mode='chat', model='some-model', subagent=True, context={'ai_mode_is_auto': parent_auto})
		assert (lambda run: (run.mode, run.mode_is_auto))(wire(task)) == expected

	@pytest.mark.parametrize('subagent, before, after', [
		(False, {}, (0, 0, 0, 0.0)),
		(False, {'ai_tokens': 7, 'ai_cost': 0.5}, (7, 0, 0, 0.5)),   # a run started again keeps its totals
		(True, {'ai_tokens': 7, 'ai_prompt_tokens': 5, 'ai_completion_tokens': 2, 'ai_cost': 0.5}, (0, 0, 0, 0.0)),
	])
	def test_usage_counters(self, make_task, subagent, before, after):
		task = make_task(context=dict(before), subagent=subagent)
		wire(task)
		totals = tuple(task.context[key] for key in ('ai_tokens', 'ai_prompt_tokens', 'ai_completion_tokens', 'ai_cost'))
		assert totals == after and [type(value) for value in totals] == [int, int, int, float]

	def test_subagent_totals_are_only_its_own_calls(self, make_task, llm):
		parent = {'ai_tokens': 500, 'ai_prompt_tokens': 400, 'ai_completion_tokens': 100, 'ai_cost': 2.0}
		for _ in range(2):   # siblings start from the same parent context
			task = make_task(context=dict(parent), subagent=True, mode='chat', prompt='hi', model=MODEL)
			llm.replies = [Reply(content='done', model=MODEL, usage=USAGE)]
			list(task.yielder())
			assert {key: task.context[key] for key in parent} == {
				'ai_tokens': 10, 'ai_prompt_tokens': 7, 'ai_completion_tokens': 3, 'ai_cost': 0.5}

	@pytest.mark.parametrize('interactive, expanded', [('local', True), ('auto', True), ('remote', False)])
	def test_prompt_that_names_a_local_file_is_that_file(self, make_task, tmp_path, interactive, expanded):
		path = tmp_path / 'prompt.md'
		path.write_text('  scan the target\n')
		run = wire(make_task(prompt=str(path), interactive=interactive))
		assert run.prompt == ('scan the target' if expanded else str(path))

	@pytest.mark.parametrize('prompt', ['scan the target', 'x' * 5000, ''])
	def test_any_other_prompt_is_taken_as_it_is(self, make_task, prompt):
		assert wire(make_task(prompt=prompt)).prompt == prompt

	@pytest.mark.parametrize('sensitive, encryptor', [(True, SensitiveDataEncryptor), (False, NullEncryptor)])
	def test_encryptor(self, make_task, sensitive, encryptor):
		assert type(wire(make_task(sensitive=sensitive)).encryptor) is encryptor

	def test_options_of_the_run(self, make_task, tmp_path):
		task = make_task(
			model='some-model', fallback_model='other', intent_model='small', temperature=0.1, max_iterations=7,
			max_tokens_total=5000, max_workers=2, dry_run=True, dangerous=True, resume=True, context_warnings=False,
			extra_tools=['add_suggestion'], context={'ai_context_includes': ['a', 'b', 'a']})
		run = wire(task)
		assert (run.targets, run.model, run.fallback_model, run.intent_model) == (
			['example.com'], 'some-model', 'other', 'small')
		assert (run.temperature, run.budget.limit, run.window, run.max_workers) == (0.1, 7, 5000, 2)
		assert (run.dry_run, run.dangerous, run.resume, run.context_warnings, run.sync) == (True, True, True, False, True)
		assert (run.extra_tools, run.context_includes) == (['add_suggestion'], ['a', 'b'])
		assert task.context['ai_context_includes'] == ['a', 'b']
		assert (run.workspace, run.workspace_name) == (str(tmp_path), task.workspace_name)
		assert run.permission_engine.targets == ['example.com'] and run.permission_engine.workspace == str(tmp_path)
		assert run.results == [] and run.aborted() is False

	def test_no_intent_model_is_the_model(self, make_task):
		assert wire(make_task(model='some-model', intent_model='')).intent_model == 'some-model'

	@pytest.mark.parametrize('opts, expected', [
		({'max_iterations': 0}, ('limit', CEILING)),
		({'async_tasks': True}, ('sync', False)),
		({'subagent': True, 'resume': True}, ('resume', False)),
	])
	def test_options_that_do_not_map_one_to_one(self, make_task, opts, expected):
		run = wire(make_task(**opts))
		field, value = expected
		assert (run.budget.limit if field == 'limit' else getattr(run, field)) == value

	def test_run_stores_and_moves_through_the_runner(self, make_task, tmp_path):
		task = make_task()
		run = wire(task)
		marker = Info(message='kept')
		run.emit(marker)
		assert marker in task.results
		(tmp_path / 'elsewhere').mkdir()
		run.relocate(str(tmp_path / 'elsewhere'))
		assert task.reports_folder == str(tmp_path / 'elsewhere')

	@pytest.mark.parametrize('task_id, revoked, expected', [
		('t1', {'t1'}, True), ('t1', {'t2'}, False), ('', {''}, False), (None, {'t1'}, False)])
	def test_run_is_aborted_when_its_delivery_is_revoked(self, make_task, monkeypatch, task_id, revoked, expected):
		monkeypatch.setitem(sys.modules, 'celery.worker.state', SimpleNamespace(revoked=revoked))
		assert is_revoked(task_id) is expected
		assert wire(make_task(context={'celery_id': task_id})).aborted() is expected

	def test_nothing_is_revoked_outside_a_worker(self, monkeypatch):
		monkeypatch.delitem(sys.modules, 'celery.worker.state', raising=False)
		assert is_revoked('t1') is False


class TestYielder:

	@pytest.fixture(autouse=True)
	def no_agent(self, monkeypatch):
		"""These runs end before the agent: building one is a failure."""
		monkeypatch.setattr(task_module, 'Agent', mock.Mock(side_effect=AssertionError('the agent must not start')))

	def test_missing_addon(self, make_task):
		with mock.patch.dict(ADDONS_ENABLED, {'ai': False}):
			items = list(make_task(prompt='hi').yielder())
		assert notices(items) == [('Error', 'Missing ai addon: please run "secator install addons ai".')]

	@pytest.mark.parametrize('flag, value', [
		('setup', True), ('test', True), ('modes', 'all'), ('providers', True), ('models', 'anthropic')])
	def test_terminal_flags_never_start_a_run(self, make_task, flag, value):
		# The CLI runs them before any runner: a runner given one (e.g. on a worker) refuses it.
		items = list(make_task(prompt='hi', **{flag: value}).yielder())
		assert notices(items) == [('Error', (
			'--setup, --test, --modes, --providers, --models run in a terminal: use `secator ai --<flag>`.'))]

	def test_credentials_that_cannot_be_used(self, make_task):
		config = {'api_key': 'CONFIGURED', 'custom_disallow_config_token': True}
		with mock.patch.dict(CONFIG.addons.ai, config):
			items = list(make_task(prompt='hi', api_base='https://custom/v1').yielder())
		assert notices(items) == [('Error', 'A custom api_base requires you to provide your own api_key.')]

	def test_no_model(self, make_task):
		items = list(make_task(prompt='hi', model='').yielder())
		assert notices(items) == [
			('Error', 'No AI model configured. Run `secator ai --setup` or set `addons.ai.default_model`.')]

	def test_mode_name_given_as_the_model(self, make_task):
		config = {'api_key': 'CONFIGURED', 'custom_disallow_config_token': True}
		with mock.patch.dict(CONFIG.addons.ai, config):
			items = list(make_task(prompt='hi', model='Chat', api_base='https://custom/v1').yielder())
		assert notices(items)[0] == (
			'Warning', '--model "Chat" is a mode name, not an LLM model: did you mean --mode Chat?')

	@pytest.mark.parametrize('subagent, warned', [(False, True), (True, False)])
	def test_oauth2_credentials_without_a_token_url(self, make_task, subagent, warned):
		with mock.patch.dict(CONFIG.addons.ai, {'oauth2_client_id': 'id', 'oauth2_endpoint': ''}):
			items = list(make_task(prompt='hi', model='', subagent=subagent).yielder())
		assert any('addons.ai.oauth2_endpoint is empty' in message for _, message in notices(items)) is warned


class TestRun:
	"""The task around a run of the agent."""

	def test_targets_reach_the_opening_user_message(self, make_task, llm):
		"""A run with targets puts them in the first user message, not only in its scope."""
		task = make_task(inputs=['example.com', '1.2.3.4'], prompt='Scan it', mode='scan',
		                 interactive='auto', model=MODEL, max_iterations=1, sensitive=False)
		llm.replies = [Reply(content='done', model=MODEL, usage=USAGE)]
		list(task.yielder())
		first_user = next(m for m in llm.calls[0].messages if m['role'] == 'user')
		assert 'Targets:' in first_user['content']
		assert '- example.com' in first_user['content'] and '- 1.2.3.4' in first_user['content']

	def test_run_of_the_agent_is_the_output_of_the_task(self, make_task, llm):
		task = make_task(prompt='hi', mode='chat', interactive='auto', model=MODEL)
		llm.replies = [Reply(content='hello', model=MODEL, usage=USAGE)]
		items = list(task.yielder())
		assert [type(i).__name__ for i in items] == ['Ai', 'Ai']
		assert (items[1].ai_type, items[1].content) == ('response', 'hello')
		assert task.context['ai_tokens'] == USAGE['tokens'] and not task.revoked

	def test_front_end_that_reads_a_store_it_cannot_reach_is_a_warning(self, make_task, llm):
		task = make_task(interactive='remote', model=MODEL)   # no prompt, nothing stored: the run ends at once
		items = list(task.yielder())
		assert notices(items) == [
			('Warning', (
				'interactive="remote" but query engine resolved to "json" backend (expected mongodb/api). The answer '
				'channel will not work — check that the `mongodb` driver is in the runner context.')),
			('Info', 'No prompt provided. Exiting.')]

	def test_aborted_run_is_a_revoked_task(self, make_task, llm, monkeypatch):
		monkeypatch.setitem(sys.modules, 'celery.worker.state', SimpleNamespace(revoked={'t1'}))
		task = make_task(prompt='hi', mode='chat', interactive='auto', model=MODEL, context={'celery_id': 't1'})
		assert list(task.yielder()) == [] and task.revoked and llm.calls == []

	def test_items_of_a_subagent_are_stored_not_printed(self, make_task, monkeypatch):
		own, child = Info(message='own'), Info(message='of a subagent', _context={'subagent': 'recon'})

		class Scripted:
			state = State.DONE

			def __init__(self, ctx):
				pass

			def run(self):
				yield from (own, child)

		monkeypatch.setattr(task_module, 'Agent', Scripted)
		task = make_task(prompt='hi', interactive='auto', model=MODEL)
		with mock.patch.object(task, 'add_result', wraps=task.add_result) as add_result:
			assert list(task.yielder()) == [own, child]
		add_result.assert_called_once_with(child, print=False, queue=False)

	@pytest.mark.parametrize('own_call, counted', [(None, ['of the run']), ('c1', ['of the run', 'of call c1'])])
	def test_failure_of_a_tool_call_is_not_an_error_of_the_run(self, make_task, own_call, counted):
		task = make_task(context={'tool_call_id': own_call} if own_call else {})
		for message, call_id in (('of the run', None), ('of call c1', 'c1'), ('of call c2', 'c2')):
			task.add_result(Error(message=message, _context={'tool_call_id': call_id} if call_id else {}), print=False)
		assert [error.message for error in task.errors] == counted
