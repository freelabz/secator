"""F. Subagents: their own tool calls and the handback.

A subagent is a nested ai run on the same scripted model: its objective carries its own
``[scenario:<tag>]`` marker, so it gets its own script. It always runs as a background job: the
parent ends its turn, gets one once the job ended and reads the handback with check_background_jobs.
"""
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
