"""A conversation over several runs of the task on a document store: what each run starts from."""
import json

import pytest

from tests.integration.ai.contract import RemoteActor, steer, stored
from tests.integration.ai.scripted import call, say, tools


@pytest.fixture
def respawn(run_ai, mongo, remote):
	"""Run the task on the session of ``name``; ``respawn.answer`` answers its pending prompt between two runs."""
	remote.set_timeout(2)

	def run(name, turns, steps=(), **opts):
		context = {'drivers': ['mongodb'], 'workspace_id': f'ws-{name}', 'workspace_name': f'ws-{name}',
		           'session_id': f'sess-{name}', **opts.pop('context', {})}
		with RemoteActor(mongo, context, steps):
			return run_ai(name, turns, interactive='remote', context=context, **opts)

	def answer(name, value):
		result = mongo.main.findings.update_one(
			{'_type': 'ai', '_context.session_id': f'sess-{name}', 'status': 'pending'},
			{'$set': {'status': 'answered', 'answer': value}})
		assert result.modified_count == 1

	run.answer, run.docs = answer, lambda name, **match: list(mongo.main.findings.find(
		{'_type': 'ai', '_context.session_id': f'sess-{name}', **match}))
	return run


def turns(request):
	"""(role, text) of the messages of a request; the harness tags each prompt with its scenario."""
	return [(m['role'], (m.get('content') or '').split('] ', 1)[-1]) for m in request.messages if m['role'] != 'system']


def test_answer_given_after_the_run_ended_stays_in_the_conversation(respawn):
	name = 'respawn_answer'
	respawn(name, [say('Shall I probe the login page?')], mode='chat')
	respawn.answer(name, 'yes, probe the login page')
	second = respawn(name, [say('Probed. Anything else?')], prompt=None, mode='chat')
	third = respawn(name, [say('ok')], prompt='and now the admin page', mode='chat')
	assert turns(second.requests[0])[-1] == ('user', 'yes, probe the login page')
	assert [text for role, text in turns(third.requests[0]) if role == 'user'][-2:] == [
		'yes, probe the login page', 'and now the admin page']


def test_message_sent_again_is_a_turn(respawn):
	name = 'respawn_repeat'
	respawn(name, [say('Status: 2 hosts up.')], prompt='status?', mode='chat')
	respawn(name, [say('Scanned.')], prompt='scan more', mode='chat')
	third = respawn(name, [say('Status again.')], prompt='status?', mode='chat')
	assert turns(third.requests[0])[-1] == ('user', 'status?')
	# Only the opening message of the conversation carries the run targets; later turns stay as written.
	assert [d['content'].split('] ', 1)[-1] for d in respawn.docs(name, ai_type='prompt')] == [
		'status?\n\nTargets:\n- 127.0.0.1', 'scan more', 'status?']


def test_run_without_a_message_and_nothing_to_answer_calls_no_model(respawn, model):
	name = 'respawn_idle'
	respawn(name, [say('Shall I go on?')], prompt='hello', mode='chat')
	respawn(name, [say('never asked')], prompt=None, mode='chat')
	assert len(model.for_tag(name)) == 1
	assert [d['status'] for d in respawn.docs(name, ai_type='stopped')] == ['timed_out', 'pending']


def test_long_tool_arguments_are_stored_as_json(respawn):
	name = 'respawn_long_arguments'
	respawn(name, [tools(call('add_note', id='big', _type='target', name='127.0.0.1', note='A' * 13000)), say('Next?')])
	second = respawn(name, [say('ok')], prompt='go on')
	[arguments] = [tc['function']['arguments'] for m in second.requests[0].messages for tc in m.get('tool_calls') or []]
	assert set(json.loads(arguments)) == {'_type', 'name', 'note'} and len(arguments) < 12200


def test_steer_the_store_cannot_mark_as_read_is_read_once(respawn, monkeypatch, model):
	from secator.ai import interactivity
	update = interactivity.Remote._update

	def read_only(self, match, values):
		return None if match.get('ai_type') == 'steer' else update(self, match, values)

	monkeypatch.setattr(interactivity.Remote, '_update', read_only)
	name = 'respawn_steer'
	respawn(name, [say('Noted.')] * 8, [steer('Focus on the login page', after=stored(ai_type='prompt'))],
	        mode='chat', max_iterations=3, check_log=False)
	requests = model.for_tag(name)
	assert len(requests) <= 3
	assert sum('Focus on the login page' in str(m.get('content')) for m in requests[-1].messages) == 1
