"""The tool pipeline: admission, permissions, running, and the shape of results."""
import copy
import json
import types
from unittest import mock

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

if ADDONS_ENABLED['ai']:
	from secator.ai.guardrails import PermissionEngine, shell
	from secator.ai.interactivity import AutoBackend, UserInputTimeout
	from secator.ai.tools import base
	from secator.ai.tools.base import ActionContext, BaseTool, Call, Denial, ToolError
	from secator.ai.tools.pipeline import dispatch, execute
	from secator.config import AiAddon
	from secator.output_types import Ai, Error, Info, Tag, Warning


def tool_call(call_id, name, args):
	arguments = args if isinstance(args, str) else json.dumps(args)
	return types.SimpleNamespace(id=call_id, function=types.SimpleNamespace(name=name, arguments=arguments))


def run(calls, ctx):
	"""Drain ``execute``: (items, outcome)."""
	items, batch = [], execute(calls, ctx)
	while True:
		try:
			items.append(next(batch))
		except StopIteration as done:
			return items, done.value


def engine(**kwargs):
	permissions = copy.deepcopy(AiAddon.model_fields['permissions'].default)
	return PermissionEngine(permissions, targets=['example.com'], workspace='/srv/ws', **kwargs)


def context(**kwargs):
	kwargs.setdefault('context', {'workspace_id': 'ws', 'task_id': 'own-task', 'ai_tokens': 5})
	return ActionContext(targets=['example.com'], model='gpt-4o-mini', results=[], session_id='sess', **kwargs)


def tool_results(items):
	return [i for i in items if isinstance(i, Ai) and i.ai_type == 'tool_result']


@pytest.fixture
def register():
	"""Register tool classes for one test."""
	added = []

	def add(cls):
		tool = cls()
		base._add(tool)
		added.append(tool)
		return tool
	yield add
	for tool in added:
		base.TOOLS.remove(tool)
		for view in (base.TOOLS_BY_NAME, base.TOOLS_BY_ACTION, base.TOOL_SCHEMAS):
			view.pop(tool.name, None)


def schema(name, properties=None, required=()):
	return {'type': 'function', 'function': {'name': name, 'parameters': {
		'type': 'object', 'properties': properties or {}, 'required': list(required)}}}


class Echo(BaseTool):
	name = 'echo_test'
	auto_allow = True
	schema = schema('echo_test', {
		'text': {'type': 'string'}, 'count': {'type': 'integer'}, 'flag': {'type': 'boolean'},
		'opts': {'type': 'object'}}, ['text'])

	def run(self, call, ctx):
		yield Tag(name='echo', value=json.dumps(dict(call), sort_keys=True), match='x', category='info')


class Quiet(BaseTool):
	name = 'quiet_test'
	auto_allow = True
	schema = schema('quiet_test')

	def run(self, call, ctx):
		yield Info(message='nothing the model reads')
		yield Ai(content='card', ai_type='quiet_test')


class Failing(BaseTool):
	name = 'failing_test'
	auto_allow = True
	schema = schema('failing_test', {'how': {'type': 'string'}})

	def preflight(self, call, ctx):
		if call.get('how') == 'preflight':
			raise ToolError('refused before running')
		if call.get('how') == 'deny':
			return Denial('not this one')
		if call.get('how') == 'done':
			yield Tag(name='pre', value='v', match='m', category='info')
			return True
		return None

	def run(self, call, ctx):
		if call.get('how') == 'warning':
			raise ToolError('careful', 'warning')
		if call.get('how') == 'crash':
			raise RuntimeError('boom')
		if call.get('how') == 'flag':
			call.failed = True
			yield Tag(name='partial', value='v', match='m', category='info')
			return
		raise ToolError('it failed')


class TestAdmission:

	def test_unknown_tool_is_answered_not_run(self):
		items, outcome = run([tool_call('c1', 'no_such_tool', {})], context())
		[result] = tool_results(items)
		assert result.content == "[no_such_tool] rejected: unknown tool 'no_such_tool'"
		assert result.extra_data == {
			'error': True, 'tool_name': 'no_such_tool', 'reason': "rejected: unknown tool 'no_such_tool'", 'blocked': False}
		assert result.message == {
			'role': 'tool', 'tool_call_id': 'c1', 'name': 'no_such_tool', 'content': outcome.results[0].content}
		assert (outcome.kind, outcome.ran, outcome.results[0].kind) == ('results', [], 'unknown')

	def test_tool_not_offered_this_turn_is_rejected(self, register):
		register(Echo)
		items, outcome = run([tool_call('c1', 'echo_test', {'text': 'a'})], context(tools={'stop'}))
		assert outcome.ran == [] and outcome.results[0].kind == 'unavailable'
		assert 'not available in the current mode' in outcome.results[0].content
		assert tool_results(items)[0].content == '[echo_test] rejected: not available in this mode'

	def test_any_registered_tool_runs_when_no_tool_set_is_given(self, register):
		register(Echo)
		_, outcome = run([tool_call('c1', 'echo_test', {'text': 'a'})], context())
		assert [call.name for call in outcome.ran] == ['echo_test']

	@pytest.mark.parametrize('arguments, reason', [
		('{"text": ', 'malformed arguments'),
		('[1, 2]', 'rejected: arguments must be a JSON object, got a JSON array'),
		('{}', 'rejected: empty arguments'),
		('null', 'rejected: empty arguments'),
	])
	def test_bad_arguments(self, register, arguments, reason):
		register(Echo)
		items, outcome = run([tool_call('c1', 'echo_test', arguments)], context())
		assert tool_results(items)[0].extra_data['reason'] == reason
		assert outcome.ran == [] and outcome.results[0].kind == 'malformed'

	def test_tool_without_required_arguments_accepts_none(self, register):
		register(Quiet)
		_, outcome = run([tool_call('c1', 'quiet_test', '{}')], context())
		assert [call.name for call in outcome.ran] == ['quiet_test']

	def test_arguments_are_coerced_to_their_declared_type(self, register):
		register(Echo)
		args = {'text': '5', 'count': '7', 'flag': 'true', 'opts': '{"a": 1}', 'uuid': 'u-1', 'action': 'x'}
		_, outcome = run([tool_call('c1', 'echo_test', args)], context())
		assert dict(outcome.ran[0]) == {'text': '5', 'count': 7, 'flag': True, 'opts': {'a': 1}, '_uuid': 'u-1'}

	def test_a_string_that_is_not_a_number_is_dropped(self, register):
		register(Echo)
		_, outcome = run([tool_call('c1', 'echo_test', {'text': 'a', 'count': 'many', 'opts': 'not json'})], context())
		assert dict(outcome.ran[0]) == {'text': 'a', 'opts': 'not json'}

	def test_unresolved_placeholder_is_rejected(self, register):
		register(Echo)
		items, outcome = run([tool_call('c1', 'echo_test', {'text': 'see [HOST:0123456789ab]'})], context())
		assert outcome.ran == [] and outcome.results[0].kind == 'placeholder'
		assert tool_results(items)[0].extra_data['reason'] == 'unresolved placeholder(s): [HOST:0123456789ab]'

	def test_description_falls_back_to_the_argument_that_names_the_call(self):
		assert Call('run_task', {'name': 'httpx', 'description': 'Probe'}).description == 'Probe'
		assert Call('run_task', {'name': 'httpx'}).description == 'httpx'
		assert Call('run_shell', {'command': 'id'}).description == 'id'
		assert Call('update_plan', {'items': []}).description == 'unknown'
		assert Call('stop').description == 'stopped'
		assert Call('list_runners').description == 'list_runners'


class TestPermissions:

	def test_denied_call_is_blocked_with_the_reason(self):
		ctx = context(permission_engine=engine(), backend=AutoBackend())
		with mock.patch('secator.rich.display_denial') as shown:
			items, outcome = run([tool_call('c1', 'run_shell', {'command': 'printenv'})], ctx)
		[result] = tool_results(items)
		assert result.extra_data['blocked'] is True
		assert result.content == '[run_shell] Action denied by guardrails: Denied by rule: shell(printenv)'
		assert json.loads(outcome.results[0].content) == {'error': result.extra_data['reason']}
		assert outcome.ran == [] and outcome.results[0].kind == 'denied'
		shown.assert_called_once()

	def test_an_ask_nobody_can_answer_is_an_unanswered_denial(self):
		ctx = context(permission_engine=engine(), backend=AutoBackend(), subagent=True)
		with mock.patch('secator.rich.display_denial'):
			_, outcome = run([tool_call('c1', 'run_shell', {'command': 'curl http://other.test/'})], ctx)
		assert outcome.ran == []
		assert ctx.unapproved_streak == 1 and list(ctx.blocked['unapproved']) == ['curl http://other.test/']
		assert ctx.blocked['denied'] == {}

	def test_subagent_is_blocked_at_its_limit_and_a_pass_resets_it(self, register):
		register(Echo)
		ctx = context(permission_engine=engine(), backend=AutoBackend(), subagent=True)
		ask = tool_call('c1', 'run_shell', {'command': 'curl http://other.test/'})
		with mock.patch('secator.rich.display_denial'), mock.patch.dict(
				'secator.config.CONFIG.addons.ai.__dict__', {'subagent_max_unapproved': 2}):
			_, first = run([ask], ctx)
			_, second = run([ask, tool_call('c2', 'echo_test', {'text': 'a'})], ctx)
			assert (first.kind, ctx.unapproved_streak) == ('results', 0)
			_, third = run([ask, ask], ctx)
		assert second.kind == 'results' and [call.name for call in second.ran] == ['echo_test']
		assert third.kind == 'blocked' and third.ran == []

	def test_dangerous_skips_the_engine_but_not_the_preflight(self):
		ctx = context(permission_engine=engine(), dangerous=True)
		items, outcome = run([tool_call('c1', 'run_shell', {'command': 'cat ~/.secator/config.yml'})], ctx)
		outputs = [i.content for i in items if isinstance(i, Ai) and i.ai_type == 'shell_output']
		assert len(outputs) == 1 and outputs[0].startswith('[denied]')
		assert outcome.ran[0].done is True

	def test_prompt_timeout_parks_the_batch(self, register):
		register(Echo)
		backend = mock.Mock(interactive=True)
		backend.ask_user.side_effect = UserInputTimeout('no answer')
		ctx = context(permission_engine=engine(), backend=backend)
		items, outcome = run([
			tool_call('c1', 'no_such_tool', {}), tool_call('c2', 'run_shell', {'command': 'curl http://other.test/'}),
			tool_call('c3', 'echo_test', {'text': 'never'})], ctx)
		assert (outcome.kind, outcome.detail, outcome.ran) == ('parked', 'no answer', [])
		assert [r.call.id for r in outcome.results] == ['c1']
		assert len(tool_results(items)) == 1


class TestRunning:

	def test_items_are_stamped_with_the_call_and_the_run_context(self, register):
		register(Echo)
		items, _ = run([tool_call('c1', 'echo_test', {'text': 'a'})], context())
		tag = next(i for i in items if isinstance(i, Tag))
		assert tag._context == {
			'workspace_id': 'ws', 'session_id': 'sess', 'tool_call_id': 'c1', 'tool_call_name': 'echo_test'}

	def test_result_is_what_the_model_reads(self, register):
		register(Echo)
		items, outcome = run([tool_call('c1', 'echo_test', {'text': 'a'})], context())
		[result] = outcome.results
		body = json.loads(result.content)
		assert (body['task'], body['status'], body['count']) == ('echo_test', 'success', 1)
		assert '_uuid' not in body['results'][0] and '_context' not in body['results'][0]
		assert tool_results(items)[0].content == '[echo_test] 1 result(s)'
		assert tool_results(items)[0].extra_data == {'runner_id': '', 'runner_type': None}

	def test_call_without_model_facing_item_is_acknowledged(self, register):
		register(Quiet)
		items, outcome = run([tool_call('c1', 'quiet_test', '{}')], context())
		assert [type(i).__name__ for i in items] == ['Ai', 'Ai']  # the card, the acknowledgement; no Info
		assert outcome.results[0].content == '{"status":"acknowledged"}'
		assert (tool_results(items)[0].content, tool_results(items)[0].extra_data) == ('[quiet_test] done', {})

	@pytest.mark.parametrize('how, item_type, text', [
		('', Error, 'it failed'),
		('warning', Warning, 'careful'),
		('preflight', Error, 'refused before running'),
		('crash', Error, 'Action failed with error: RuntimeError: boom'),
	])
	def test_a_failure_is_an_item_and_a_result(self, register, how, item_type, text):
		register(Failing)
		items, outcome = run([tool_call('c1', 'failing_test', {'how': how})], context())
		failure = next(i for i in items if isinstance(i, item_type))
		assert failure.message.startswith(text) and failure._context['tool_call_id'] == 'c1'
		assert len(outcome.results) == 1 and text in outcome.results[0].content
		assert json.loads(outcome.results[0].content)['status'] == ('error' if item_type is Error else 'success')

	def test_tool_can_flag_a_failure_without_an_error_item(self, register):
		register(Failing)
		_, outcome = run([tool_call('c1', 'failing_test', {'how': 'flag'})], context())
		assert json.loads(outcome.results[0].content)['status'] == 'error'

	def test_preflight_can_finish_or_refuse_the_call(self, register):
		register(Failing)
		with mock.patch('secator.rich.display_denial'):
			items, outcome = run([
				tool_call('c1', 'failing_test', {'how': 'done'}), tool_call('c2', 'failing_test', {'how': 'deny'})], context())
		assert [call.id for call in outcome.ran] == ['c1']
		assert {r.call.id: r.kind for r in outcome.results} == {'c1': 'ok', 'c2': 'denied'}
		assert 'pre' in outcome.results[1].content and not any(isinstance(i, Error) for i in items)

	def test_several_calls_each_get_their_result_in_call_order(self, register):
		register(Echo)
		register(Quiet)
		calls = [tool_call('c1', 'echo_test', {'text': 'one'}), tool_call('c2', 'quiet_test', '{}'),
		         tool_call('c3', 'echo_test', {'text': 'three'})]
		with mock.patch('secator.definitions.IN_WORKER', True):
			items, outcome = run(calls, context())
		assert [r.call.id for r in outcome.results] == ['c1', 'c3', 'c2']
		assert all(i._context['tool_call_id'] == json.loads(i.value)['text'].replace('one', 'c1').replace('three', 'c3')
		           for i in items if isinstance(i, Tag))

	def test_dispatch_turns_a_preflight_denial_into_a_warning(self, register):
		register(Failing)
		items = list(dispatch(Call('failing_test', {'how': 'deny'}), context()))
		assert [(type(i), i.message) for i in items] == [(Warning, 'not this one')]

	def test_retry_instruction_when_everything_was_denied(self):
		ctx = context(permission_engine=engine(), backend=AutoBackend())
		with mock.patch('secator.rich.display_denial'):
			_, outcome = run([tool_call('c1', 'run_shell', {'command': 'printenv'})], ctx)
		assert outcome.retry_instruction().startswith('Some actions were denied by guardrails.')


class TestShellResult:

	@pytest.mark.parametrize('command, status', [('echo fine', 'success'), ('echo boom; exit 3', 'error')])
	def test_status_is_the_commands_own(self, command, status):
		_, outcome = run([tool_call('c1', 'run_shell', {'command': command})], context(dangerous=True))
		body = json.loads(outcome.results[0].content.split('\n')[1])
		assert body['status'] == status and body['results'][0]['ai_type'] == 'shell_output'

	def test_stored_output_has_no_terminal_escape_codes(self):
		items, _ = run([tool_call('c1', 'run_shell', {'command': 'echo boom; exit 3'})], context(dangerous=True))
		output = next(i for i in items if isinstance(i, Ai) and i.ai_type == 'shell_output')
		assert 'Command failed with return code 3' in output.content and '\x1b' not in output.content

	def test_result_doc_names_the_command_runner_and_the_history_does_not_stub_it(self):
		items, outcome = run([tool_call('c1', 'run_shell', {'command': 'echo fine'})], context(dangerous=True))
		extra = tool_results(items)[0].extra_data
		assert extra['runner_type'] == 'task' and extra['runner_id']
		assert (outcome.results[0].runner_id, outcome.results[0].runner_type) == ('', '')

	def test_refused_secret_read_is_a_failure(self):
		_, outcome = run([tool_call('c1', 'run_shell', {'command': 'cat ~/.secator/config.yml'})], context(dangerous=True))
		assert json.loads(outcome.results[0].content.split('\n')[1])['status'] == 'error'

	def test_command_is_read_once_for_the_permission_check_and_the_secret_check(self):
		ctx = context(permission_engine=engine(), backend=AutoBackend(), dry_run=True)
		with mock.patch.object(shell, 'parse', wraps=shell.parse) as parse:
			_, outcome = run([tool_call('c1', 'run_shell', {'command': 'echo fine'})], ctx)
		assert parse.call_count == 1 and [call.name for call in outcome.ran] == ['run_shell']


def test_retry_instruction_says_what_happened_to_each_call(register):
	register(Echo)
	calls = [tool_call('c1', 'no_such_tool', {}), tool_call('c2', 'echo_test', '{"text": '),
	         tool_call('c3', 'echo_test', '{}'), tool_call('c4', 'run_shell', {'command': 'printenv'})]
	with mock.patch('secator.rich.display_denial'):
		_, outcome = run(calls, context(permission_engine=engine(), backend=AutoBackend()))
	assert outcome.retry_instruction() == (
		'No tool call ran: 2 had malformed or missing arguments; 1 named a tool that does not exist; '
		'1 were denied by guardrails. Read each tool result, fix the call and retry.')
