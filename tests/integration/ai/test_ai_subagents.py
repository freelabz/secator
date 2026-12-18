"""F. Subagents: their own tool calls and the handback.

A subagent is a nested ai run on the same scripted model: its objective carries its own
``[scenario:<tag>]`` marker, so it gets its own script. It always runs as a background job: the
parent ends its turn, gets one once the job ended and reads the handback with check_background_jobs.
"""
import uuid
from types import SimpleNamespace

import pytest

from secator.ai.tools import subagent as subagent_tool
from tests.integration.ai.conftest import driver_context
from tests.integration.ai.scripted import call, say, tools


def _parent(child_tag):
	"""The parent spawns the subagent, waits for its job, then reads the handback."""
	return [
		tools(call('run_subagent', id='sub', objective=f'[scenario:{child_tag}] Check the lab home page.',
		           description='Subagent')),
		say('Waiting for the subagent.'),
		tools(call('check_background_jobs', id='chk')),
		say('done'),
	]


def test_subagent_handback(run_ai, model):
	model.script([
		tools(call('run_shell', id='child_sh', command='echo child-work', description='Child work')),
		say('Lab home checked: nothing to report.'),
	], tag='sub_fg.child')
	run = run_ai('sub_fg', _parent('sub_fg.child'))
	assert 'Started background job bg-1' in run.tool_result('sub')
	handback = run.tool_result('chk')
	assert 'Lab home checked: nothing to report.' in handback
	assert '[subagent handback]' in handback and 'Persisted: NOTHING' in handback
	child = model.for_tag('sub_fg.child')
	assert len(child) == 2
	assert 'child-work' in child[1].tool_result('child_sh')
	assert 'sub_fg.child' not in model.overruns
	# the child's turns ended before the parent's turn that reads the handback
	assert child[-1].t < run.requests[2].t


def test_handback_usage_counts_every_model_call_of_the_subagent(run_ai, model):
	"""A reply without text leaves no response item: the handback still counts its tokens."""
	model.script([say(''), say('Lab home checked.')], tag='sub_usage.child')
	run = run_ai('sub_usage', _parent('sub_usage.child'), check_log=False)
	child = model.for_tag('sub_usage.child')
	[handback] = [i for i in run.items if getattr(i, 'ai_type', '') == 'response'
	              and 'subagent_session_id' in (i.extra_data or {})]
	assert len(child) == 2
	assert handback.extra_data['usage']['tokens'] == 2 * 1050   # each scripted reply bills 1000 + 50 tokens


@pytest.fixture
def subagent_id(monkeypatch, request):
	"""The next subagent spawned gets a known session, so a script can message it by its `sa-` id. One per test:
	the json store of the package is shared."""
	session = uuid.uuid5(uuid.NAMESPACE_URL, request.node.nodeid)
	monkeypatch.setattr(subagent_tool, 'uuid', SimpleNamespace(uuid4=lambda: session))
	return f'sa-{str(session)[:8]}'


def _resumed_turns(model, tag):
	"""(role, content) of the request the resumed subagent made: the turns it was given back."""
	requests = model.for_tag(tag)
	assert len(requests) == 2, f'{len(requests)} request(s) of the subagent'
	return [(m['role'], m.get('content') or '') for m in requests[1].messages if m['role'] != 'system']


def _message_and_read(subagent_id, call_id='msg'):
	return [
		tools(call('message_subagent', id=call_id, subagent_id=subagent_id, text='Now check the login page.')),
		say('Waiting for the subagent again.'),
		tools(call('check_background_jobs', id='chk2')),
		say('done'),
	]


def _assert_resumed(run, model, tag):
	assert 'Login page checked.' in run.tool_result('chk2')
	turns = _resumed_turns(model, tag)
	assert [role for role, _ in turns] == ['user', 'assistant', 'user']   # each stored turn once
	assert 'Check the lab home page.' in turns[0][1] and turns[1][1] == 'Lab home checked.'
	assert turns[2][1] == '[Message from your parent agent]: Now check the login page.'


def test_a_finished_subagent_resumes_its_own_conversation(run_ai, model, driver, subagent_id):
	"""A message to a finished subagent resumes it on its stored conversation: its first turns, then the message."""
	model.script([say('Lab home checked.'), say('Login page checked.')], tag='sub_resume.child')
	run = run_ai('sub_resume', [
		tools(call('run_subagent', id='sub', objective='[scenario:sub_resume.child] Check the lab home page.',
		           description='Subagent')),
		say('Waiting for the subagent.'),
		tools(call('check_background_jobs', id='chk')),
		*_message_and_read(subagent_id),
	], context=driver_context(driver))
	assert 'Started background job bg-2: subagent ' + subagent_id in run.tool_result('msg')
	_assert_resumed(run, model, 'sub_resume.child')


def test_a_subagent_resumes_after_its_parent_restarted(run_ai, model, driver, subagent_id):
	"""A later run of the parent's session, in a new process (nothing in memory), still resumes the subagent: it is
	found from its card in the store, with what the user approved for it."""
	tag, context = 'sub_restart.child', driver_context(driver, session_id='sess-sub-restart')
	model.script([say('Lab home checked.'), say('Login page checked.')], tag=tag)
	run_ai('sub_restart', [
		tools(call('run_subagent', id='sub', objective=f'[scenario:{tag}] Check the lab home page.',
		           description='Subagent')),
		say('Waiting for the subagent.'),
		tools(call('check_background_jobs', id='chk')),
		say('done'),
	], context=context)
	run = run_ai('sub_restart', _message_and_read(subagent_id), prompt='go on', context=context)
	_assert_resumed(run, model, tag)


def test_an_unknown_subagent_is_refused(run_ai, model, driver):
	run = run_ai('sub_unknown', [
		tools(call('message_subagent', id='msg', subagent_id='sa-00000000', text='hello')),
		say('done'),
	], context=driver_context(driver, session_id='sess-sub-unknown'))
	assert "'sa-00000000' is not one of your subagents" in run.tool_result('msg')
