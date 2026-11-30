"""`addons.ai.openai_api: responses`: call_llm through LiteLLM's Responses bridge.

The real litellm talks to an in-process fake OpenAI-compatible server serving
`/v1/responses`, `/v1/chat/completions` and an OAuth2 token URL, so the request and
response conversions are the ones a real endpoint gets.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import pytest

from secator.config import CONFIG
from secator.ai import utils as u
from secator.ai.history import get_context_window, strip_responses_route

TOOLS = [{'type': 'function', 'function': {
	'name': 'run_task', 'description': 'Run a task',
	'parameters': {'type': 'object', 'properties': {'name': {'type': 'string'}}, 'required': ['name']}}}]


def _msg(text, phase=None, id='msg_1'):
	item = {'type': 'message', 'id': id, 'role': 'assistant', 'status': 'completed',
			'content': [{'type': 'output_text', 'text': text, 'annotations': []}]}
	if phase:
		item['phase'] = phase
	return item


def _call_item(name='run_task', args='{"name": "httpx"}', call_id='call_Xk9'):
	return {'type': 'function_call', 'id': 'fc_1', 'call_id': call_id, 'name': name,
			'arguments': args, 'status': 'completed'}


REASONING = {'type': 'reasoning', 'id': 'rs_1', 'summary': [], 'encrypted_content': 'opaque'}


def _pairing_error(items):
	calls, outputs = set(), set()
	for item in items:
		if item.get('type') == 'function_call':
			calls.add(item['call_id'])
		elif item.get('type') == 'function_call_output':
			if item['call_id'] not in calls:
				return f"No tool call found for function call output with call_id {item['call_id']}."
			outputs.add(item['call_id'])
	missing = sorted(calls - outputs)
	return f'No tool output found for function call {missing[0]}.' if missing else None


class FakeOpenAI:
	"""Scripted `/responses` outputs, recorded requests, a chat endpoint and a token URL."""

	def __init__(self):
		self.requests = []  # (path, headers, body)
		self.outputs = []
		self.fail = None  # (status, payload) answered to every request
		self.usage = {'input_tokens': 10, 'output_tokens': 5, 'total_tokens': 15}

		fake = self

		class Handler(BaseHTTPRequestHandler):
			def do_POST(self):
				raw = self.rfile.read(int(self.headers.get('Content-Length') or 0))
				if self.path.endswith('/oauth2/token'):
					return self._send({'access_token': 'oauth-tok', 'expires_in': 300})
				body = json.loads(raw)
				fake.requests.append((self.path, dict(self.headers), body))
				if fake.fail:  # a gateway that drops items and fails like its upstream
					return self._send(fake.fail[1], status=fake.fail[0])
				if self.path.endswith('/responses') and not fake.outputs:
					return self._send({'error': {'message': 'fake server: no scripted output left'}}, status=400)
				error = self.path.endswith('/responses') and _pairing_error(body.get('input') or [])
				if error:  # what OpenAI answers for an unpaired item without previous_response_id
					return self._send({'error': {'message': error, 'type': 'invalid_request_error'}}, status=400)
				if self.path.endswith('/chat/completions'):
					return self._send({
						'id': 'c1', 'object': 'chat.completion', 'created': 0, 'model': body['model'],
						'choices': [{'index': 0, 'finish_reason': 'stop',
									'message': {'role': 'assistant', 'content': 'chat reply'}}],
						'usage': {'prompt_tokens': 3, 'completion_tokens': 2, 'total_tokens': 5}})
				return self._send({
					'id': 'resp_1', 'object': 'response', 'created_at': 0, 'status': 'completed',
					'model': body['model'], 'output': fake.outputs.pop(0),
					'usage': fake.usage,
					'parallel_tool_calls': True, 'tool_choice': 'auto', 'tools': []})

			def _send(self, payload, status=200):
				data = json.dumps(payload).encode()
				self.send_response(status)
				self.send_header('Content-Type', 'application/json')
				self.send_header('Content-Length', str(len(data)))
				self.end_headers()
				self.wfile.write(data)

			def log_message(self, *args):
				pass

		self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
		self.origin = f'http://127.0.0.1:{self.server.server_port}'
		self.base = f'{self.origin}/v1'
		threading.Thread(target=self.server.serve_forever, daemon=True).start()

	@property
	def last(self):
		return self.requests[-1]


@pytest.fixture
def fake():
	server = FakeOpenAI()
	cfg = {'openai_api': 'responses', 'api_base': '', 'api_key': '', 'oauth2_endpoint': ''}
	with patch.dict(CONFIG.addons.ai, cfg):
		yield server
	server.server.shutdown()
	server.server.server_close()


def _call(fake, messages, model='openai/gpt-5', **kw):
	kw.setdefault('api_key', 'sk-test')
	return u.call_llm(messages, model, api_base=fake.base, **kw)


def test_plain_text_reply(fake):
	fake.outputs.append([REASONING, _msg('Hello.', phase='final_answer')])
	res = _call(fake, [{'role': 'system', 'content': 'sys'}, {'role': 'user', 'content': 'hi'}])
	path, headers, body = fake.last
	assert path == '/v1/responses'
	assert body['model'] == 'gpt-5'
	assert body['instructions'] == 'sys'
	assert body['input'] == [{'type': 'message', 'role': 'user', 'content': [{'type': 'input_text', 'text': 'hi'}]}]
	assert headers['Authorization'] == 'Bearer sk-test'
	assert res['content'] == 'Hello.'
	assert res['tool_calls'] == []
	assert res['finish_reason'] == 'stop'
	assert res['usage']['tokens'] == 15
	assert res['usage']['prompt_tokens'] == 10 and res['usage']['completion_tokens'] == 5
	assert res['usage']['cost'] > 0  # priced as the bare id


def test_tool_call_and_result_round_trip(fake):
	fake.outputs.append([REASONING, _call_item()])
	res = _call(fake, [{'role': 'user', 'content': 'scan'}], tools=TOOLS)
	body = fake.last[2]
	assert body['tools'][0]['type'] == 'function' and body['tools'][0]['name'] == 'run_task'
	assert body['tools'][0]['parameters'] == TOOLS[0]['function']['parameters']
	[tc] = res['tool_calls']
	assert (tc.id, tc.function.name, tc.function.arguments) == ('call_Xk9', 'run_task', '{"name": "httpx"}')
	assert res['finish_reason'] == 'tool_calls'

	# Replay as the loop stores it: assistant(tool_calls, no content) + tool result (with a name).
	fake.outputs.append([_msg('Found 2 hosts.', phase='final_answer')])
	history = [
		{'role': 'user', 'content': 'scan'},
		{'role': 'assistant', 'content': None, 'tool_calls': [
			{'id': tc.id, 'type': 'function', 'function': {'name': tc.function.name, 'arguments': tc.function.arguments}}]},
		{'role': 'tool', 'tool_call_id': tc.id, 'name': 'run_task', 'content': '{"hosts": 2}'},
	]
	res = _call(fake, history, tools=TOOLS)
	items = fake.last[2]['input']
	assert items[1] == {
		'type': 'function_call', 'call_id': 'call_Xk9', 'name': 'run_task', 'arguments': '{"name": "httpx"}'}
	assert items[2] == {'type': 'function_call_output', 'call_id': 'call_Xk9',
						'output': [{'type': 'input_text', 'text': '{"hosts": 2}'}]}
	assert res['content'] == 'Found 2 hosts.'


def test_commentary_then_tool_call_in_one_response(fake):
	"""A commentary message followed by a tool call comes back as one turn with both."""
	fake.outputs.append([REASONING, _msg('Let me scan the host.', phase='commentary'), _call_item()])
	res = _call(fake, [{'role': 'user', 'content': 'scan'}], tools=TOOLS)
	assert res['content'] == 'Let me scan the host.'
	assert [tc.function.name for tc in res['tool_calls']] == ['run_task']
	assert res['finish_reason'] == 'tool_calls'


def test_messages_around_a_tool_call_are_all_kept(fake):
	"""The bridge returns one choice per output message: none of them is dropped."""
	fake.outputs.append([_msg('Scanning.', phase='commentary'), _call_item(),
						_msg('Started.', phase='commentary', id='msg_2')])
	res = _call(fake, [{'role': 'user', 'content': 'scan'}], tools=TOOLS)
	assert res['content'] == 'Scanning.\n\nStarted.'
	assert [tc.id for tc in res['tool_calls']] == ['call_Xk9']


def test_oauth2_token_sent_as_bearer(fake):
	fake.outputs.append([_msg('ok')])
	cfg = {'api_base': fake.base, 'oauth2_endpoint': f'{fake.origin}/oauth2/token',
		'oauth2_client_id': 'cid', 'oauth2_client_secret': 'csecret', 'oauth2_scope': ''}
	with patch.dict(CONFIG.addons.ai, cfg), patch.object(u, '_oauth2_tokens', u.OAuth2TokenCache()):
		res = _call(fake, [{'role': 'user', 'content': 'hi'}], api_key=None)
	path, headers, _ = fake.last
	assert path == '/v1/responses'
	assert headers['Authorization'] == 'Bearer oauth-tok'
	assert res['content'] == 'ok'


def test_limits_resolve_the_bare_id(fake):
	fake.outputs.append([_msg('ok')])
	_call(fake, [{'role': 'user', 'content': 'hi'}], model='openai/responses/gpt-5')
	path, _, body = fake.last
	assert path == '/v1/responses' and body['model'] == 'gpt-5'
	assert body['max_output_tokens'] == u._model_info('openai/gpt-5')['max_output_tokens']
	assert get_context_window('openai/responses/gpt-5') == get_context_window('openai/gpt-5') > 100000


def test_chat_default_keeps_chat_completions(fake):
	with patch.dict(CONFIG.addons.ai, {'openai_api': 'chat'}):
		res = _call(fake, [{'role': 'user', 'content': 'hi'}])
	path, _, body = fake.last
	assert path == '/v1/chat/completions' and body['model'] == 'gpt-5'
	assert 'store' not in body
	assert res['content'] == 'chat reply'


@pytest.mark.parametrize('setting,model,expected', [
	('responses', 'openai/gpt-x', 'openai/responses/gpt-x'),
	('responses', 'openai/responses/gpt-x', 'openai/responses/gpt-x'),
	('responses', 'openai/vendor/model-x', 'openai/responses/vendor/model-x'),
	('responses', 'anthropic/claude-x', 'anthropic/claude-x'),
	('responses', 'gpt-x', 'gpt-x'),
	('chat', 'openai/gpt-x', 'openai/gpt-x'),
])
def test_openai_api_route(setting, model, expected):
	with patch.dict(CONFIG.addons.ai, {'openai_api': setting}):
		assert u._openai_api_route(model) == expected


@pytest.mark.parametrize('model,expected', [
	('openai/responses/gpt-x', 'openai/gpt-x'),
	('azure/responses/dep', 'azure/dep'),
	('openai/gpt-x', 'openai/gpt-x'),
	('gpt-x', 'gpt-x'),
])
def test_strip_responses_route(model, expected):
	assert strip_responses_route(model) == expected


def test_empty_claude_output_is_a_probable_refusal(fake):
	"""0 output tokens and an empty message on a Claude id: the refusal check runs on the merged result."""
	fake.outputs.append([_msg('')])
	fake.usage = {'input_tokens': 10, 'output_tokens': 0, 'total_tokens': 10}
	with pytest.raises(u.LLMRefusalError, match='most likely a safety refusal'):
		_call(fake, [{'role': 'user', 'content': 'hi'}], model='openai/claude-opus-4-1')


def test_known_chat_model_id_still_bridged(fake):
	"""An id LiteLLM knows as a chat model (a Claude id here) is not left on /chat/completions."""
	fake.outputs.append([_msg('ok')])
	res = _call(fake, [{'role': 'user', 'content': 'hi'}], model='openai/claude-opus-4-1')
	path, _, body = fake.last
	assert (path, body['model'], res['content']) == ('/v1/responses', 'claude-opus-4-1', 'ok')


def _tc(id, name='run_task'):
	return {'id': id, 'type': 'function', 'function': {'name': name, 'arguments': '{}'}}


def test_unpaired_history_is_sent_paired(fake):
	"""Trim / compaction / steer leftovers: every function_call_output sent has its function_call."""
	fake.outputs.append([_msg('ok')])
	history = [
		{'role': 'system', 'content': 'sys'},
		{'role': 'tool', 'tool_call_id': 'call_lead', 'content': 'parent trimmed away'},
		{'role': 'user', 'content': 'go'},
		{'role': 'assistant', 'content': 'Scanning.', 'tool_calls': [_tc('call_a'), _tc('call_b')]},
		{'role': 'user', 'content': '[User interjected]: also check b'},
		{'role': 'tool', 'tool_call_id': 'call_a', 'content': 'after a user message'},
		{'role': 'assistant', 'content': None, 'tool_calls': [_tc('call_c'), _tc('call_s', 'stop')]},
		{'role': 'tool', 'tool_call_id': 'call_c', 'content': 'ok'},
		{'role': 'tool', 'tool_call_id': 'call_old', 'content': 'id from an earlier turn'},
		{'role': 'user', 'content': 'next'},
	]
	assert _call(fake, history, tools=TOOLS)['content'] == 'ok'
	items = fake.last[2]['input']
	assert _pairing_error(items) is None
	assert [i['call_id'] for i in items if i['type'] == 'function_call_output'] == ['call_a', 'call_b', 'call_c', 'call_s']


GATEWAY_ERROR = (500, {'errors': [{'code': 'PROVIDER_BAD_REQUEST', 'message': (
	'The provider returned a bad request exception: No tool call found for function call output '
	'with call_id call_a.')}]})
PAIRED = [
	{'role': 'system', 'content': 'sys'},
	{'role': 'user', 'content': 'secret target 10.0.0.1'},
	{'role': 'assistant', 'content': 'Scanning.', 'tool_calls': [_tc('call_a')]},
	{'role': 'tool', 'tool_call_id': 'call_a', 'content': 'secret output'},
]


def test_pairing_error_carries_redacted_diagnostics(fake):
	"""Our messages are paired, the request LiteLLM sent is paired: the item was dropped downstream."""
	fake.fail = GATEWAY_ERROR
	with patch('time.sleep', lambda s: None), pytest.raises(Exception) as exc:
		_call(fake, PAIRED, tools=TOOLS)
	diag = exc.value.pairing_diagnostics
	assert diag['messages']['unpaired'] == {'results_without_call': [], 'calls_without_result': []}
	assert [m['role'] for m in diag['messages']['list']] == ['system', 'user', 'assistant', 'assistant', 'tool']
	sent = diag['sent']
	assert 'store' not in sent and 'previous_response_id' not in sent
	assert [(i['type'], i.get('call_id')) for i in sent['input']] == [
		('message', None), ('message', None), ('function_call', 'call_a'), ('function_call_output', 'call_a')]
	assert sent['unpaired'] == {'results_without_call': [], 'calls_without_result': []}
	dumped = json.dumps(diag)
	assert 'secret' not in dumped and 'Scanning' not in dumped and 'sk-test' not in dumped


def test_other_errors_carry_no_diagnostics(fake):
	fake.fail = (400, {'error': {'message': 'Invalid model name'}})
	with pytest.raises(Exception) as exc:
		_call(fake, PAIRED)
	assert not hasattr(exc.value, 'pairing_diagnostics')


def test_ai_run_reports_pairing_diagnostics_once(tmp_path):
	from types import SimpleNamespace
	from secator.tasks.ai import ai as AiTask
	runner = SimpleNamespace(reports_folder=tmp_path)
	error = RuntimeError('No tool call found for function call output with call_id call_a.')
	error.pairing_diagnostics = {'messages': {'unpaired': {}}, 'sent': {'store': False, 'input': [{}]}}
	first = list(AiTask._report_pairing_error(runner, error))
	assert len(first) == 1 and 'ai_pairing_diagnostics.json' in first[0].message
	assert json.loads((tmp_path / 'ai_pairing_diagnostics.json').read_text())['sent']['store'] is False
	assert list(AiTask._report_pairing_error(runner, error)) == []


def test_loop_shaped_history_replays_every_call(fake):
	"""Several turns as the loop stores them (text + parallel calls): each call id is replayed as is."""
	history = [{'role': 'system', 'content': 'sys'}, {'role': 'user', 'content': 'scan'}]
	ids = []
	for turn in range(4):
		turn_ids = [f'call_T{turn}x{n}abc' for n in range(1 + turn % 2)]
		ids += turn_ids
		history.append({'role': 'assistant', 'content': f'Turn {turn}.', 'tool_calls': [_tc(i) for i in turn_ids]})
		history += [{'role': 'tool', 'tool_call_id': i, 'name': 'run_task', 'content': 'ok'} for i in turn_ids]
	fake.outputs.append([_msg('done')])
	_call(fake, history, tools=TOOLS)
	items = fake.last[2]['input']
	assert _pairing_error(items) is None
	assert [i['call_id'] for i in items if i['type'] == 'function_call'] == ids
	assert [i['call_id'] for i in items if i['type'] == 'function_call_output'] == ids
	assert 'previous_response_id' not in fake.last[2]
