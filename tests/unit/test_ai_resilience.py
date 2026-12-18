"""Whatever the model sends, the run handles it within the turn: a bad tool call is that call's result."""
import json
import random
from types import SimpleNamespace
from unittest import mock

import pytest

from secator.ai.agent import Agent, State
from secator.ai.interactivity import Answer, UserInputTimeout
from secator.ai.llm import Reply
from secator.definitions import ADDONS_ENABLED
from secator.output_types import Ai, Error
from tests.unit import test_ai_agent
from tests.unit.test_ai_agent import MODEL, Script, make_run, notices, started, step, users

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')
llm, pauses = test_ai_agent.llm, test_ai_agent.pauses   # the scripted model, and no real sleep


def call(name, args, call_id='tc1'):
	"""A tool call as a provider returns it; a string is sent as it is (malformed arguments)."""
	arguments = json.dumps(args) if isinstance(args, (dict, list)) else args
	return SimpleNamespace(id=call_id, function=SimpleNamespace(name=name, arguments=arguments))


WEIRD_CALLS = [
	# objects and arrays sent as strings
	('stringified_opts', call('run_task', '{"name":"nmap","targets":["10.0.0.1"],"opts":"{\\"session_name\\":\\"x\\"}"}')),
	('stringified_query', call('query_workspace', '{"query":"{\\"_type\\":\\"url\\"}"}')),
	('stringified_targets', call('run_task', '{"name":"nmap","targets":"10.0.0.1"}')),
	('stringified_choices', call('stop', '{"reason":"pick","choices":"[\\"a\\",\\"b\\"]"}')),
	# valid JSON of the wrong shape
	('query_as_list', call('query_workspace', {'query': ['_type', 'url']})),
	('opts_as_int', call('run_task', {'name': 'nmap', 'targets': ['x'], 'opts': 5})),
	('targets_as_number', call('run_task', {'name': 'nmap', 'targets': 12345})),
	('args_top_level_int', call('run_task', '12345')),
	('args_top_level_array', call('run_task', '["nmap","10.0.0.1"]')),
	('args_top_level_string', call('run_task', '"just a string"')),
	# invalid JSON
	('broken_json_unbalanced', call('run_shell', '{"command": "curl -s x" ')),
	('broken_json_trailing', call('run_task', '{"name":"nmap",}')),
	('empty_string_args', call('run_shell', '')),
	('garbage_args', call('run_task', 'not json at all')),
	# missing or empty fields
	('empty_object_args', call('run_task', {})),
	('missing_name', call('run_task', {'targets': ['x']})),
	('shell_missing_command', call('run_shell', {})),
	('null_values', call('run_task', {'name': None, 'targets': None, 'opts': None})),
	# unknown tools
	('unknown_tool', call('delete_everything', {})),
	('unknown_tool_bad_args', call('../../etc/passwd', 'weird')),
	# findings
	('add_finding_str_data', call('add_finding', {'finding_type': 'vulnerability', 'data': 'not-a-dict'})),
	('add_finding_no_type', call('add_finding', {'data': {'name': 'x'}})),
	('deeply_nested_opts', call('run_task', {'name': 'nmap', 'targets': ['x'], 'opts': {'a': {'b': {'c': {'d': 1}}}}})),
]


def weird_arguments(rng):
	"""Arguments a model might send, broken in one of ten ways."""
	kinds = {
		'int': lambda: str(rng.randint(0, 10_000)),
		'array': lambda: json.dumps([rng.choice(['a', 1, None, True]) for _ in range(rng.randint(0, 4))]),
		'string': lambda: json.dumps(''.join(rng.choice('abc {}[]"') for _ in range(rng.randint(0, 20)))),
		'unbalanced': lambda: '{"name": "x", "opts": {' + '"k": 1' * rng.randint(0, 2),
		'trailing_comma': lambda: '{"name": "nmap", "targets": ["x"],}',
		'empty': lambda: rng.choice(['', '   ', '{}']),
		'not_json': lambda: rng.choice(['not json', '<html>', '```json\n{}\n```', '\x00\x01']),
		'stringified': lambda: json.dumps({'name': 'nmap', 'targets': '["a","b"]', 'opts': '{"x":1}'}),
		'wrong_types': lambda: json.dumps({
			'name': rng.choice([1, None, [], {}]), 'targets': rng.choice(['s', 5, {}]),
			'opts': rng.choice([5, 'str', []]), 'query': rng.choice([[], 's', 9])}),
		'nulls': lambda: json.dumps({'name': None, 'targets': None, 'opts': None, 'query': None, 'command': None}),
	}
	return kinds[rng.choice(list(kinds))]()


def run_batch(tmp_path, calls, **fields):
	"""The TOOLS state of a scan run that runs nothing for real (dry run, no permission check)."""
	fields = {'dry_run': True, 'dangerous': True, 'subagent': True, **fields}
	run = make_run(tmp_path, mode='scan', announced=True, **fields)
	agent = started(run)
	run.calls = calls
	return run, step(agent, State.TOOLS)


class TestWeirdToolCalls:

	def answered(self, run, calls, state):
		"""Every call got its result (a `stop` that ran ends the turn instead) and the run goes on."""
		results = [m['tool_call_id'] for m in run.history.messages if m['role'] == 'tool']
		assert state in (State.PREPARE, State.SETTLE)
		assert results == [c.id for c in calls] if state is State.PREPARE else run.stop is not None

	@pytest.mark.parametrize('tool_call', [c for _, c in WEIRD_CALLS], ids=[label for label, _ in WEIRD_CALLS])
	def test_weird_call_is_handled_within_the_turn(self, tmp_path, tool_call):
		run, (items, state) = run_batch(tmp_path, [tool_call])
		self.answered(run, [tool_call], state)

	def test_random_malformed_arguments_never_end_the_run(self, tmp_path):
		rng = random.Random(1337)   # seeded: a failure reproduces
		tools = ['run_task', 'run_workflow', 'run_shell', 'query_workspace', 'add_finding', 'stop']
		calls = [call(rng.choice(tools), weird_arguments(rng), f'f{n}') for n in range(200)]
		for tool_call in calls:
			run, (items, state) = run_batch(tmp_path, [tool_call])
			self.answered(run, [tool_call], state)

	def test_bad_arguments_found_by_the_permission_check_are_a_denial(self, tmp_path, monkeypatch):
		def bad_arguments(call, ctx):
			yield from ()
			raise ValueError("'HOST:xyz' does not appear to be an IPv4 or IPv6 address")

		monkeypatch.setattr('secator.ai.tools.pipeline.authorize', bad_arguments)
		run, (items, state) = run_batch(tmp_path, [call('run_shell', {'command': 'nmap x'})], dangerous=False)
		[result] = [i for i in items if isinstance(i, Ai) and i.ai_type == 'tool_result']
		assert state is State.PREPARE and 'Guardrail check failed' in result.message['content']
		assert 'Some actions were denied by guardrails. Try alternative approaches that stay within allowed' in users(run)[-1]

	def test_prompt_nobody_answers_ends_the_run_and_is_no_denial(self, tmp_path, llm, monkeypatch):
		def unanswered(call, ctx):
			yield from ()
			raise UserInputTimeout('No answer for permission prompt after 600s')

		monkeypatch.setattr('secator.ai.tools.pipeline.authorize', unanswered)
		frontend = Script(interactive=True, persistent=True)
		run = make_run(tmp_path, frontend, mode='scan', prompt='scan it')
		llm.replies = [Reply(tool_calls=[call('run_shell', {'command': 'nmap -sV x'})], stop='tools', model=MODEL)]
		agent = Agent(run)
		items = list(agent.run())
		assert agent.state is State.PARKED and len(llm.calls) == 1
		assert [m['role'] for m in run.history.messages] == ['system', 'user', 'assistant']   # nothing fed back
		assert not [i for i in items if isinstance(i, Error)]
		assert notices(frontend.said) == [('Warning', 'No answer for permission prompt after 600s')]


class TestWeirdReplies:

	def test_huge_reply_is_a_reply(self, tmp_path, llm):
		run = make_run(tmp_path, announced=True)
		agent = started(run)
		llm.replies = [Reply(content='A' * 500_000, model=MODEL)]
		[item], state = step(agent, State.MODEL)
		assert state is State.SETTLE and len(run.history.messages[-1]['content']) == 500_000
		assert item.message['content'].endswith('…[capped]')   # the stored copy is capped, the history is not

	def test_second_turn_keeps_every_result_with_its_call(self, tmp_path):
		"""A turn that ends on `stop`, an answer, and a second turn through the real model call."""
		import litellm
		replies = [
			{'role': 'assistant', 'content': None, 'tool_calls': [{'id': 'call_1', 'type': 'function', 'function': {
				'name': 'stop', 'arguments': json.dumps({'reason': 'Hello! How can I help?'})}}]},
			{'role': 'assistant', 'content': 'I can run scans.'}]
		sent = []

		def completion(**kwargs):
			sent.append([dict(m) for m in kwargs['messages']])
			return litellm.ModelResponse(
				choices=[{'index': 0, 'message': replies[len(sent) - 1], 'finish_reason': 'stop'}],
				usage={'prompt_tokens': 5, 'completion_tokens': 5, 'total_tokens': 10})

		frontend = Script(answers=[Answer('what can you do ?'), None], interactive=True)
		run = make_run(tmp_path, frontend, prompt='hello', model='openai/gpt-6.1', api_key='key')
		agent = Agent(run)
		cost = mock.patch('litellm.completion_cost', return_value=0.0)
		with mock.patch('litellm.completion', side_effect=completion), cost:
			items = list(agent.run())
		assert agent.state is State.DONE and not [i for i in items if isinstance(i, Error)]
		assert len(sent) == 2 and run.context['ai_tokens'] == 20
		turn = sent[1]
		assert turn[-1] == {'role': 'user', 'content': 'what can you do ?'}
		assert [m['tool_call_id'] for m in turn if m['role'] == 'tool'] == ['call_1']
		holder = turn[[m['role'] for m in turn].index('tool') - 1]
		assert (holder['role'], [tc['id'] for tc in holder['tool_calls']]) == ('assistant', ['call_1'])
		assert all(tc['type'] == 'function' for tc in holder['tool_calls']) and holder.get('content') is None


class TestNonStreamingSSE:
	"""Some OpenRouter routes answer a non-streaming request with an SSE stream. The call must not
	fail the run: it retries once as the stream the endpoint wants and builds the same response."""

	def test_sse_on_a_non_streaming_call_falls_back_to_streaming(self):
		import litellm
		from secator.ai.llm import _complete
		resp = litellm.ModelResponse(
			choices=[{'index': 0, 'message': {'role': 'assistant', 'content': 'ok'}, 'finish_reason': 'stop'}],
			usage={'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2})
		streamed = []

		def completion(**kwargs):
			streamed.append(bool(kwargs.get('stream')))
			if kwargs.get('stream'):   # a ModelResponse (no __next__) is returned as one piece
				return resp
			raise litellm.APIError(
				status_code=500, message='could not parse: data: {"choices":[]}', llm_provider='openrouter', model='m')

		with mock.patch('litellm.completion', side_effect=completion):
			out = _complete({'model': 'm', 'messages': []}, 'main', False, lambda *_: None, lambda *_: None)
		assert out is resp and streamed == [False, True]   # plain call, then the streaming fallback

	def test_sse_fallback_that_also_fails_raises_the_clear_error(self):
		import litellm
		from secator.ai.llm import _complete

		def completion(**kwargs):
			raise litellm.APIError(
				status_code=500, message='data: {"x":1}', llm_provider='openrouter', model='m')

		with mock.patch('litellm.completion', side_effect=completion):
			with pytest.raises(ValueError, match='is not an OpenAI chat completion'):
				_complete({'model': 'm', 'messages': []}, 'main', False, lambda *_: None, lambda *_: None)
class TestTruncatedReasoning:
	"""A reasoning model can burn its whole output budget thinking and return nothing (finish_reason=length).
	The call gives it more room once rather than counting an empty reply toward the give-up limit."""

	def _resp(self, finish_reason, content):
		import litellm
		return litellm.ModelResponse(
			choices=[{'index': 0, 'message': {'role': 'assistant', 'content': content}, 'finish_reason': finish_reason}],
			usage={'prompt_tokens': 10, 'completion_tokens': 10, 'total_tokens': 20})

	def test_empty_length_reply_retries_with_more_output_room(self):
		from secator.ai.llm import call_llm
		caps = []

		def completion(**kwargs):
			caps.append(kwargs['max_tokens'])
			return self._resp('length', '') if len(caps) == 1 else self._resp('stop', 'done thinking')

		cost = mock.patch('litellm.completion_cost', return_value=0.0)
		with mock.patch('litellm.completion', side_effect=completion), cost:
			reply = call_llm([{'role': 'user', 'content': 'hi'}], 'openrouter/z-ai/glm-5.4', 1.0, None, 'key',
			                 wait=lambda *_: None, notify=lambda *_: None)
		assert reply.content == 'done thinking' and reply.stop == 'end'
		assert len(caps) == 2 and caps[1] == caps[0] * 3   # the retry asked for three times the room

	def test_non_empty_length_reply_is_kept_not_retried(self):
		from secator.ai.llm import call_llm
		calls = []

		def completion(**kwargs):
			calls.append(1)
			return self._resp('length', 'partial answer')   # truncated but it did write content

		cost = mock.patch('litellm.completion_cost', return_value=0.0)
		with mock.patch('litellm.completion', side_effect=completion), cost:
			reply = call_llm([{'role': 'user', 'content': 'hi'}], 'm', 1.0, None, 'key',
			                 wait=lambda *_: None, notify=lambda *_: None)
		assert reply.content == 'partial answer' and reply.stop == 'length' and len(calls) == 1
