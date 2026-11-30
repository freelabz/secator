"""Replies split over several choices, and text + tool-call turns replayed to OpenAI-compatible bases.

The real litellm talks to an in-process fake `/v1/chat/completions` that behaves like an
endpoint converting Chat Completions to the Responses API: it answers a short text and a
tool call as two choices, and loses the tool calls of an assistant message that also has
text, so their results are rejected.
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
		fake = self

		class Handler(BaseHTTPRequestHandler):
			def do_POST(self):
				body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
				fake.requests.append(body)
				error = _converter_error(body['messages'])
				if error:
					return self._send(500, {'error': {'message': error}})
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
def gateway():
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


def test_text_and_tool_calls_turn_replayed_as_two_messages(gateway):
	gateway.choices.append([{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'Done.'}}])
	history = [
		{'role': 'user', 'content': 'scan'},
		{'role': 'assistant', 'content': 'Probing the web server.', 'tool_calls': [_tc('call_Ab1'), _tc('call_Cd2')]},
		{'role': 'tool', 'tool_call_id': 'call_Ab1', 'content': 'ok'},
		{'role': 'tool', 'tool_call_id': 'call_Cd2', 'content': 'ok'},
	]
	assert _call(gateway, history)['content'] == 'Done.'
	sent = gateway.requests[-1]['messages']
	assert [(m['role'], bool(m.get('content')), [tc['id'] for tc in m.get('tool_calls') or []]) for m in sent] == [
		('user', True, []), ('assistant', True, []), ('assistant', False, ['call_Ab1', 'call_Cd2']),
		('tool', True, []), ('tool', True, [])]
	assert history[1]['content'] == 'Probing the web server.'  # the caller's history is untouched


def test_multi_turn_run_through_a_converting_endpoint(gateway):
	"""Turn after turn of text + tool call: every reply keeps its call and every replay is accepted."""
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
	assert len(gateway.requests) == 4


def test_split_only_for_openai_compatible_routes():
	msgs = [{'role': 'assistant', 'content': 'Probing.', 'tool_calls': [_tc('call_Ab1')]},
			{'role': 'tool', 'tool_call_id': 'call_Ab1', 'content': 'ok'}]
	with patch('litellm.completion') as completion:
		completion.return_value.choices = []
		for model, count in (('openai/gpt-x', 3), ('anthropic/claude-x', 2)):
			with pytest.raises(Exception):
				u.call_llm([dict(m) for m in msgs], model, api_key='k')
			assert len(completion.call_args.kwargs['messages']) == count
