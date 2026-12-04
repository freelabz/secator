"""F. Subagents (foreground): their own tool calls and the handback.

A subagent is a nested ai run on the same scripted model: its objective carries its own
``[scenario:<tag>]`` marker, so it gets its own script.
"""
from tests.integration.ai.scripted import call, say, tools


def _spawn(child_tag, call_id='sub', **kw):
	"""A foreground subagent: the parent waits for its handback."""
	return call('run_subagent', id=call_id, objective=f'[scenario:{child_tag}] Check the lab home page.',
	            description='Subagent', **{'background': False, **kw})


def test_foreground_subagent(run_ai, model):
	model.script([
		tools(call('run_shell', id='child_sh', command='echo child-work', description='Child work')),
		say('Lab home checked: nothing to report.'),
	], tag='sub_fg.child')
	run = run_ai('sub_fg', [
		tools(_spawn('sub_fg.child', background=False)),
		say('done'),
	])
	handback = run.tool_result('sub')
	assert 'Lab home checked: nothing to report.' in handback
	assert '[subagent handback]' in handback and 'Persisted: NOTHING' in handback
	child = model.for_tag('sub_fg.child')
	assert len(child) == 2
	assert 'child-work' in child[1].tool_result('child_sh')
	assert 'sub_fg.child' not in model.overruns
	# the child's turns ended before the parent's next request
	assert child[-1].t < run.requests[1].t


def test_handback_usage_counts_every_model_call_of_the_subagent(run_ai, model):
	"""A reply without text leaves no response item: the handback still counts its tokens."""
	model.script([say(''), say('Lab home checked.')], tag='sub_usage.child')
	run = run_ai('sub_usage', [tools(_spawn('sub_usage.child')), say('done')], check_log=False)
	child = model.for_tag('sub_usage.child')
	[handback] = [i for i in run.items if getattr(i, 'ai_type', '') == 'response'
	              and 'subagent_session_id' in (i.extra_data or {})]
	assert len(child) == 2
	assert handback.extra_data['usage']['tokens'] == 2 * 1050   # each scripted reply bills 1000 + 50 tokens
