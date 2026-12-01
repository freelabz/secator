"""Replies split over several choices, and text + tool-call turns replayed to OpenAI-compatible bases.

The real litellm talks to an in-process fake `/v1/chat/completions` that behaves like an
endpoint converting Chat Completions to the Responses API: it answers a short text and a
tool call as two choices, and loses the tool calls of an assistant message that also has
text, so their results are rejected (once seen, such turns are sent split).
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import pytest

from secator.config import CONFIG
from secator.ai import utils as u

TOOLS = [{'type': 'function', 'function': {
	'name': 'run_task', 'description': 'Run a task',
	'parameters': {'type': 'object', 'properties': {'name': {'type': 'string'}}}}}]


def _tc(id):
	return {'id': id, 'type': 'function', 'function': {'name': 'run_task', 'arguments': '{"name": "httpx"}'}}


def _converter_error(messages):
	"""What the converting endpoint answers: calls of a message with text are lost."""
	calls = set()
	for m in messages:
		if m['role'] == 'assistant' and m.get('tool_calls') and not m.get('content'):
			calls.update(tc['id'] for tc in m['tool_calls'])
		if m['role'] == 'tool' and m['tool_call_id'] not in calls:
			return f"No tool call found for function call output with call_id {m['tool_call_id']}."


class FakeGateway:

	def __init__(self):
		self.requests = []
		self.choices = []
		self.lossy = True  # loses the tool calls of an assistant message with text
		fake = self

		class Handler(BaseHTTPRequestHandler):
			def do_POST(self):
				body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
				fake.requests.append(body)
				error = fake.lossy and _converter_error(body['messages'])
				if error:
					return self._send(400, {'error': {'message': error}})
				return self._send(200, {
					'id': 'c1', 'object': 'chat.completion', 'created': 0, 'model': body['model'],
					'choices': [dict(c, index=i) for i, c in enumerate(fake.choices.pop(0))],
					'usage': {'prompt_tokens': 3, 'completion_tokens': 2, 'total_tokens': 5}})

			def _send(self, status, payload):
				data = json.dumps(payload).encode()
				self.send_response(status)
				self.send_header('Content-Type', 'application/json')
				self.send_header('Content-Length', str(len(data)))
				self.end_headers()
				self.wfile.write(data)

			def log_message(self, *args):
				pass

		self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
		self.base = f'http://127.0.0.1:{self.server.server_port}/v1'
		threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def gateway(monkeypatch):
	monkeypatch.setattr(u, '_SPLIT_TOOL_CALL_BASES', set())
	fake = FakeGateway()
	with patch.dict(CONFIG.addons.ai, {'api_base': '', 'api_key': '', 'oauth2_endpoint': ''}):
		yield fake
	fake.server.shutdown()
	fake.server.server_close()


def _call(gateway, messages, model='openai/gpt-x'):
	return u.call_llm(messages, model, api_base=gateway.base, api_key='sk-test', tools=TOOLS)


TEXT_THEN_CALL = [
	{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'Probing the web server.'}},
	{'finish_reason': 'tool_calls', 'message': {'role': 'assistant', 'content': None, 'tool_calls': [_tc('call_Ab1')]}},
]


def test_tool_call_in_a_later_choice_is_kept(gateway):
	"""A short text and a tool call as two choices: the tool call is not dropped."""
	gateway.choices.append(TEXT_THEN_CALL)
	res = _call(gateway, [{'role': 'user', 'content': 'scan'}])
	assert res['content'] == 'Probing the web server.'
	assert [tc.id for tc in res['tool_calls']] == ['call_Ab1']
	assert res['finish_reason'] == 'tool_calls'


HISTORY = [
	{'role': 'user', 'content': 'scan'},
	{'role': 'assistant', 'content': 'Probing the web server.', 'tool_calls': [_tc('call_Ab1'), _tc('call_Cd2')]},
	{'role': 'tool', 'tool_call_id': 'call_Ab1', 'content': 'ok'},
	{'role': 'tool', 'tool_call_id': 'call_Cd2', 'content': 'ok'},
]
DONE = [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'Done.'}}]


def _shape(messages):
	return [(m['role'], bool(m.get('content')), [tc['id'] for tc in m.get('tool_calls') or []]) for m in messages]


def test_turn_with_text_and_tool_calls_sent_as_is_by_default(gateway):
	"""Endpoints that keep such turns get them unchanged (strict chat templates need alternating roles)."""
	gateway.lossy = False
	gateway.choices.append(DONE)
	assert _call(gateway, [dict(m) for m in HISTORY])['content'] == 'Done.'
	assert _shape(gateway.requests[-1]['messages']) == _shape(HISTORY)


def test_split_after_the_endpoint_loses_the_tool_calls(gateway):
	"""Rejected once, retried split; later calls to the same endpoint are split up front."""
	history = [dict(m) for m in HISTORY]
	gateway.choices += [DONE, DONE]
	assert _call(gateway, history)['content'] == 'Done.'
	assert [_shape(r['messages']) for r in gateway.requests] == [_shape(HISTORY), [
		('user', True, []), ('assistant', True, []), ('assistant', False, ['call_Ab1', 'call_Cd2']),
		('tool', True, []), ('tool', True, [])]]
	assert history[1]['content'] == 'Probing the web server.'  # the caller's history is untouched
	_call(gateway, history)
	assert len(gateway.requests) == 3  # no rejected request first


def test_multi_turn_run_through_a_converting_endpoint(gateway):
	"""Turn after turn of text + tool call: every reply keeps its call and the run goes on."""
	history = [{'role': 'user', 'content': 'scan'}]
	for turn in range(4):
		gateway.choices.append([
			{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': f'Step {turn}.'}},
			{'finish_reason': 'tool_calls', 'message': {
				'role': 'assistant', 'content': None, 'tool_calls': [_tc(f'call_T{turn}')]}}])
		res = _call(gateway, history)
		assert [tc.id for tc in res['tool_calls']] == [f'call_T{turn}']
		history.append({'role': 'assistant', 'content': res['content'], 'tool_calls': [_tc(f'call_T{turn}')]})
		history.append({'role': 'tool', 'tool_call_id': f'call_T{turn}', 'content': 'ok'})
	assert len(gateway.requests) == 5  # one rejected request (turn 2), then every replay is split


def test_two_text_choices_joined_and_repeated_call_kept_once(gateway):
	gateway.choices.append([
		{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'One.', 'tool_calls': [_tc('call_Ab1')]}},
		{'finish_reason': 'tool_calls', 'message': {'role': 'assistant', 'content': 'Two.', 'tool_calls': [_tc('call_Ab1')]}},
	])
	res = _call(gateway, [{'role': 'user', 'content': 'scan'}])
	assert (res['content'], [tc.id for tc in res['tool_calls']], res['finish_reason']) == (
		'One.\n\nTwo.', ['call_Ab1'], 'tool_calls')


def test_never_split_on_other_routes(monkeypatch):
	import litellm
	monkeypatch.setattr(u, '_SPLIT_TOOL_CALL_BASES', set())
	error = litellm.BadRequestError(
		message='No tool call found for function call output with call_id call_Ab1.', model='m', llm_provider='x')
	with patch('litellm.completion', side_effect=error) as completion:
		for model in ('anthropic/claude-x', 'gemini/gemini-x', 'openrouter/vendor/model-x'):
			with pytest.raises(litellm.BadRequestError):
				u.call_llm([dict(m) for m in HISTORY], model, api_key='k')
			assert len(completion.call_args.kwargs['messages']) == len(HISTORY)
		assert completion.call_count == 3


def _nameless(id):
	return {'id': id, 'type': 'function', 'function': {'name': None, 'arguments': '{"name": "nmap"}'}}


def test_tool_call_without_a_name_is_dropped(gateway):
	"""An endpoint returning a parallel call without a name: the named calls are kept, it is not."""
	gateway.lossy = False
	gateway.choices.append([{'finish_reason': 'tool_calls', 'message': {
		'role': 'assistant', 'content': 'Both at once.', 'tool_calls': [_tc('call_Ab1'), _nameless('call_Cd2')]}}])
	res = _call(gateway, [{'role': 'user', 'content': 'scan'}])
	assert [tc.id for tc in res['tool_calls']] == ['call_Ab1']
	assert res['nameless_tool_calls'] == 1


def test_reply_of_only_nameless_calls_says_so(gateway):
	"""Nothing left to run: the reply is empty and says why, so the error names the cause."""
	gateway.lossy = False
	gateway.choices.append([{'finish_reason': 'tool_calls', 'message': {
		'role': 'assistant', 'content': None, 'tool_calls': [_nameless('call_Ab1')]}}])
	res = _call(gateway, [{'role': 'user', 'content': 'scan'}])
	assert (res['content'], res['tool_calls'], res['nameless_tool_calls']) == ('', [], 1)


def test_stored_call_without_a_name_is_not_sent_with_its_result(gateway):
	"""A history that already holds a nameless call (and its result) recovers instead of failing every request."""
	gateway.lossy = False
	gateway.choices.append(DONE)
	history = [
		{'role': 'user', 'content': 'scan'},
		{'role': 'assistant', 'content': None, 'tool_calls': [_tc('call_Ab1'), _nameless('call_Cd2')]},
		{'role': 'tool', 'tool_call_id': 'call_Ab1', 'content': 'ok'},
		{'role': 'tool', 'tool_call_id': 'call_Cd2', 'content': 'unknown tool'},
		{'role': 'assistant', 'content': None, 'tool_calls': [_nameless('call_Ef3')]},
		{'role': 'tool', 'tool_call_id': 'call_Ef3', 'content': 'unknown tool'},
		{'role': 'user', 'content': 'recap'},
	]
	assert _call(gateway, history)['content'] == 'Done.'
	assert _shape(gateway.requests[-1]['messages']) == [
		('user', True, []), ('assistant', False, ['call_Ab1']), ('tool', True, []), ('user', True, [])]
