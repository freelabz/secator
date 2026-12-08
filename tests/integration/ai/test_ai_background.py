"""E. Background jobs: started at once, read with check_background_jobs, cancelled, ended with the run;
background subagents; a model that polls in a loop.

Runs in-process (sync). The same jobs run in a real Celery worker in test_ai_worker_background.py.
"""
import uuid
from unittest import mock

import pytest

from secator.ai.tools import pipeline
from tests.integration.ai.conftest import FINAL_STATUSES, install_workflow
from tests.integration.ai.scripted import Turn, call, say, tools

# What a tool result says when our code, not the tool's target, failed.
_OUR_ERRORS = ('has no attribute', 'Action failed with error', 'Traceback')
PROBE = """type: workflow
name: ai_e2e_probe
description: Probe local URLs
input_types:
  - url
tasks:
  httpx:
    description: Probe URLs
"""


def _records(run, status=None):
	"""The background_job records the run stored."""
	return [r for r in run.stored('ai') if r.get('ai_type') == 'background_job'
	        and (status is None or (r.get('extra_data') or {}).get('status') == status)]


# The status line run_shell ends a short output with.
_DONE = '\n[exit 0 | 1 line]'


def _outputs(run, *call_ids):
	return [r['content'] for c in call_ids for r in run.tool_json(c)['results'] if r.get('ai_type') == 'shell_output']


def test_background_task_while_the_model_keeps_working(run_ai):
	run = run_ai('bg_one', [
		tools(call('run_shell', id='bg', command='sleep 4; echo bg-finished', description='Long', background=True)),
		tools(call('run_shell', id='fg', command='echo meanwhile', description='Foreground work')),
		say('Waiting for the job.'),  # ends the turn: the run waits for the job, then gives a turn
		tools(call('check_background_jobs', id='chk', job_ids=['bg-1'])),
		say('done'),
	])
	r0, r1, r2 = run.requests[:3]
	assert r1.t - r0.t < 3, 'a background call must not block the turn'
	assert 'Started background job bg-1' in r1.tool_result('bg')
	assert 'meanwhile' in r2.tool_result('fg')
	assert '<background_jobs>' in r2.text() and 'bg-1 [running' in r2.text()  # the status block of each turn
	result = run.tool_result('chk')
	assert 'bg-finished' in result
	assert '"status":"done"' in result.replace(' ', '')
	cmd = run.children('command')
	assert len(cmd) == 2 and all(c['status'] == 'SUCCESS' for c in cmd), cmd
	assert _records(run, 'done'), _records(run)


def test_heavy_run_is_a_background_job_by_default(run_ai, lab):
	"""A workflow called without `background` starts as a job next to a light task that runs in the foreground; the
	run waits for the job, the model reads its results with a check, and the run ends cleanly."""
	install_workflow('ai_e2e_probe', PROBE)
	run = run_ai('bg_heavy_default', [
		tools(call('run_workflow', id='wf', name='ai_e2e_probe', targets=[f'{lab.url2}/slow?s=3'], description='Probe'),
		      call('run_task', id='t', name='httpx', targets=[lab.url], description='Quick probe')),
		say('Waiting for the workflow.'),  # ends the turn: the run waits for the job, then gives a turn
		tools(call('check_background_jobs', id='chk', job_ids=['bg-1'])),
		say('done'),
	])
	r1 = run.requests[1]
	assert 'Started background job bg-1' in r1.tool_result('wf')
	assert 'Started background job' not in r1.tool_result('t') and 'Lab home' in r1.tool_result('t')
	assert 'ENDED since you last read them: bg-1' in run.requests[2].text()
	result = run.tool_result('chk')
	assert 'Slow 3.0' in result and '"status":"done"' in result.replace(' ', ''), result
	assert run.status == 'SUCCESS'
	assert {c['status'] for c in run.children('ai_e2e_probe')} <= set(FINAL_STATUSES)
	assert _records(run, 'done'), _records(run)


@pytest.mark.parametrize('order', ['check_first', 'query_first'])
def test_check_and_query_in_one_turn_on_the_json_driver(run_ai, order):
	"""A query next to a job check reads this run's unsaved items, objects until the batch ends (json store)."""
	check = call('check_background_jobs', id='chk', job_ids=['bg-1'])
	query = call('query_workspace', id='q', query={})
	run = run_ai(f'bg_check_and_query_{order}', [
		tools(call('run_shell', id='bg', command='echo bg-finished', description='Short', background=True)),
		Turn(calls=[check, query] if order == 'check_first' else [query, check], delay=2),
		say('done'),
	], context={'drivers': ['json']})
	assert 'bg-finished' in run.tool_result('chk')
	assert 'has no attribute' not in run.tool_result('q'), run.tool_result('q')


@pytest.mark.parametrize('first', [[], ['check']], ids=['mode_change', 'check_and_mode_change'])
def test_a_query_after_a_mode_change_in_one_turn_on_the_json_driver(run_ai, first):
	"""A mode change ends a segment: the query after it reads the items before it (json store)."""
	before = [call('check_background_jobs', id='chk', job_ids=['bg-1'])] if first else []
	job = [tools(call('run_shell', id='bg', command='echo bg-finished', description='Short', background=True))]
	run = run_ai(f'bg_query_after_mode_change_{len(first)}', [
		*(job if first else []),
		Turn(calls=[*before, call('change_mode', id='mode', mode='exploit'), call('query_workspace', id='q', query={
			'_type': 'ai', 'ai_type': 'mode_changed'})], delay=2),
		say('done'),
	], context={'drivers': ['json']})
	assert '"status":"success"' in run.tool_result('q').replace(' ', ''), run.tool_result('q')
	assert 'exploit' in run.tool_result('q')


def test_a_job_read_before_it_is_passed_on_is_queried_once(run_ai):
	"""A check that reads an item before the run passed it on gives the model a copy; a query lists the item once."""
	marker = f'read-early-{uuid.uuid4().hex[:8]}'
	run = run_ai('bg_read_before_drain', [
		tools(call('run_shell', id='bg', command=f'sleep 2; echo {marker}', description='Short', background=True)),
		Turn(calls=[call('check_background_jobs', id='chk', job_ids=['bg-1'])], delay=4),  # the job ends meanwhile
		tools(call('query_workspace', id='q', query={'_type': 'ai', 'ai_type': 'shell_output',
		                                                     'content': {'$regex': marker}})),
		say('done'),
	], context={'drivers': ['json']})
	assert marker in run.tool_result('chk')
	assert [r['content'] for r in run.tool_json('q')['results']] == [marker + _DONE]


@pytest.mark.slow
def test_mixed_jobs_checks_and_queries_over_many_turns_on_the_json_driver(run_ai, model, lab):
	"""Rounds of background shells, tasks, workflows and subagents, checked and queried while they run."""
	install_workflow('ai_e2e_probe', PROBE)
	marker, rounds, dirty = uuid.uuid4().hex[:8], 3, []

	def execute(tool_calls, ctx):
		outcome = yield from pipeline.execute(tool_calls, ctx)
		dirty.extend(type(r).__name__ for r in ctx.results if not isinstance(r, dict))
		return outcome

	turns, shells, urls = [], [], []
	for k in range(rounds):
		url = f'{lab.url2}/slow?s=1&id={marker}-{k}'
		urls.append(url)
		shells += [f'{marker}-bg-{k}', f'{marker}-fg-{k}']
		if k % 2:
			urls.append(f'{lab.url}/slow?s=1&id={marker}-wf-{k}')
			third = call('run_workflow', id=f'wf{k}', name='ai_e2e_probe', targets=[urls[-1]], description='Probe',
			             background=True)
		else:
			shells.append(f'{marker}-child-{k}')
			model.script([tools(call('run_shell', command=f'echo {marker}-child-{k}', description='Child work')),
			              say(f'child {k} done')], tag=f'bg_stress.child{k}')
			third = call('run_subagent', id=f'sub{k}', objective=f'[scenario:bg_stress.child{k}] go',
			             targets=['127.0.0.1'], description='Subagent')
		query = call('query_workspace', id=f'q{k}a', query={'_type': {'$in': ['url', 'ai']}})
		turns += [
			tools(call('run_shell', id=f'sh{k}', command=f'sleep 1; echo {marker}-bg-{k}', description='Bg', background=True),
			      call('run_task', id=f'task{k}', name='httpx', targets=[url], description='Probe', background=True),
			      third, query),
			Turn(calls=[call('check_background_jobs', id=f'chk{k}a'), call('query_workspace', id=f'q{k}b', query={}),
			            call('run_shell', id=f'fg{k}', command=f'echo {marker}-fg-{k}', description='Fg')], delay=1),
			Turn(calls=[call('check_background_jobs', id=f'chk{k}b'), call('change_mode', id=f'mode{k}', mode='exploit'),
			            call('query_workspace', id=f'q{k}c', query={'_type': 'ai'})], delay=2),
			Turn(calls=[call('check_background_jobs', id=f'chk{k}c'), call('query_workspace', id=f'q{k}d', query={
				'_type': 'url'})], delay=4),
		]
	turns += [
		tools(call('query_workspace', id='urls', query={'_type': 'url', 'url': {'$regex': marker}}),
		      call('query_workspace', id='shells', query={'_type': 'ai', 'ai_type': 'shell_output',
		                                                   'content': {'$regex': marker}})),
		say('done'),
	]
	with mock.patch('secator.ai.agent.execute', execute):
		run = run_ai('bg_stress', turns, context={'drivers': ['json']}, max_iterations=40)
	for request in run.requests:
		for message in request.messages:
			if message.get('role') == 'tool':
				assert not any(e in str(message.get('content')) for e in _OUR_ERRORS), message
	assert not dirty, dirty
	assert sorted(r['url'] for r in run.tool_json('urls')['results']) == sorted(urls)
	assert sorted(r['content'].strip() for r in run.tool_json('shells')['results']) == sorted(s + _DONE for s in shells)


def test_two_background_and_one_foreground_in_one_turn(run_ai):
	"""The turn waits for the foreground call only; both background jobs run on."""
	run = run_ai('bg_two_plus_sync', [
		tools(
			call('run_shell', id='bg1', command='sleep 6; echo one', description='Bg 1', background=True),
			call('run_shell', id='bg2', command='sleep 6; echo two', description='Bg 2', background=True),
			call('run_shell', id='fg', command='sleep 2; echo sync-done', description='Sync'),
		),
		# a check never blocks: check once both jobs are surely done (6 s jobs, 10 s later)
		Turn(calls=[call('check_background_jobs', id='chk')], delay=10),
		tools(call('check_background_jobs', id='chk2')),
		say('done'),
	])
	r0, r1 = run.requests[:2]
	gap = r1.t - r0.t
	assert 2 <= gap < 5, f'turn took {gap:.1f}s: it should wait for the 2s foreground call only'
	assert 'sync-done' in r1.tool_result('fg')
	assert 'bg-1' in r1.tool_result('bg1') and 'bg-2' in r1.tool_result('bg2')
	assert sorted(_outputs(run, 'chk', 'chk2')) == ['one' + _DONE, 'two' + _DONE]  # each once


def test_cancel_background_job(run_ai):
	run = run_ai('bg_cancel', [
		tools(call('run_shell', id='bg', command='sleep 60; echo never', description='Server', background=True)),
		Turn(calls=[call('cancel_background_job', id='cancel', job_id='bg-1')], delay=1),
		tools(call('check_background_jobs', id='chk', job_ids=['bg-1'])),
		say('done'),
	])
	assert run.elapsed < 30, 'the cancelled command kept running'
	assert '"status":"cancelled"' in run.tool_result('cancel').replace(' ', '')
	assert all('never' not in o for o in _outputs(run, 'chk'))
	cmd = run.children('command')
	assert cmd and all(c['status'] in FINAL_STATUSES for c in cmd), cmd


@pytest.mark.parametrize('ending', ['max_iterations', 'llm_error'])
def test_job_still_running_when_the_run_ends(run_ai, ending):
	"""Jobs have no timeout, but a run that ends otherwise cancels them, with their final status recorded.
	max_iterations: the iteration cap ends the run. llm_error: the run fails on a model error."""
	def boom(req):
		raise RuntimeError('provider exploded')

	cap = 6
	turns = [tools(call('run_shell', id='bg', command='sleep 60', description='Long', background=True))]
	if ending == 'max_iterations':
		turns += [tools(call('run_shell', id=f'w{i}', command='echo working', description='Work')) for i in range(cap)]
	else:
		turns += [boom]
	run = run_ai(f'bg_run_end_{ending}', turns, max_iterations=cap)
	assert run.elapsed < 30, 'the run waited for the job'
	if ending == 'max_iterations':
		assert len(run.requests) == cap
	else:
		assert any('provider exploded' in e for e in run.errors())
	assert _records(run, 'cancelled'), _records(run)
	cmd = run.children('command')
	assert cmd and all(c['status'] in FINAL_STATUSES for c in cmd), cmd


@pytest.mark.parametrize('tool,args,expected', [
	('check_background_jobs', {'job_ids': ['bg-99']}, "Unknown background job(s): ['bg-99']"),
	('cancel_background_job', {'job_id': 'bg-99'}, "Unknown background job 'bg-99'"),
	('check_background_jobs', {}, 'No background jobs.'),
], ids=['check_unknown', 'cancel_unknown', 'check_none'])
def test_unknown_background_job(run_ai, tool, args, expected):
	run = run_ai(f'bg_unknown_{tool}_{len(args)}', [
		tools(call(tool, id='c', **args)),
		say('done'),
	])
	assert expected in run.tool_result('c')


def test_background_job_limit(run_ai, monkeypatch):
	from secator.config import CONFIG
	monkeypatch.setattr(CONFIG.addons.ai, 'background_max_jobs', 2)
	# The calls of one turn are submitted from parallel threads, in no set order: the third call comes in a turn of its
	# own so that it is the one over the cap.
	run = run_ai('bg_limit', [
		tools(*[call('run_shell', id=f'bg{i}', command='sleep 30', description=f'Bg {i}', background=True)
		        for i in range(2)]),
		tools(call('run_shell', id='bg2', command='sleep 30', description='Bg 2', background=True)),
		tools(call('cancel_background_job', id='c1', job_id='bg-1'), call('cancel_background_job', id='c2', job_id='bg-2')),
		say('done'),
	])
	assert all('Started background job' in run.tool_result(f'bg{i}') for i in range(2))
	assert 'Too many background jobs running (2/2)' in run.tool_result('bg2')
	assert run.elapsed < 25


def test_finished_job_results_are_reported_once(run_ai):
	"""An ended job's output comes back on the first check only, without execution items."""
	run = run_ai('bg_report_once', [
		tools(call('run_shell', id='bg', command='sleep 2; echo once', description='Bg', background=True)),
		say('Waiting for the job.'),
		tools(call('check_background_jobs', id='chk1')),
		tools(call('check_background_jobs', id='chk2')),
		say('done'),
	])
	first = run.tool_json('chk1')['results']
	second = run.tool_json('chk2')['results']
	assert _outputs(run, 'chk1') == ['once' + _DONE]
	assert not [r for r in first + second if r.get('_type') == 'stat']
	assert not _outputs(run, 'chk2'), second


@pytest.mark.parametrize('kind', ['shell', 'subagent'])
def test_cancelled_job_runner_is_revoked(run_ai, model, kind):
	"""A cancelled job's runner (the killed command / the stopped subagent) ends REVOKED."""
	tag = f'bg_revoked_{kind}'
	if kind == 'shell':
		spawn = call('run_shell', id='bg', command='sleep 60', description='Server', background=True)
		name = 'command'
	else:
		model.script([tools(call('run_shell', command='sleep 60', description='x')), say('x')], tag=f'{tag}.child')
		spawn = call('run_subagent', id='bg', objective=f'[scenario:{tag}.child] go', targets=['127.0.0.1'],
		             description='Sub')
		name = 'ai'
	run = run_ai(tag, [
		tools(spawn),
		Turn(calls=[call('cancel_background_job', id='cancel', job_id='bg-1')], delay=2),
		say('done'),
	])
	assert '"status":"cancelled"' in run.tool_result('cancel').replace(' ', '')
	statuses = [c['status'] for c in run.children(name)]
	assert statuses == ['REVOKED'], statuses


# ---------------------------------------------------------------------------
# Background subagents
# ---------------------------------------------------------------------------

def _spawn(child_tag, call_id='sub', **kw):
	return call('run_subagent', id=call_id, objective=f'[scenario:{child_tag}] Check the lab home page.',
	            targets=['127.0.0.1'], description='Subagent', **kw)


def test_background_subagent_handback(run_ai, model):
	"""The parent keeps working while the subagent runs; the handback arrives through the job."""
	model.script([
		Turn(calls=[call('run_shell', id='child_sh', command='sleep 3; echo child-slept', description='Work')]),
		say('Background verdict: inconclusive.'),
	], tag='sub_bg.child')
	run = run_ai('sub_bg', [
		tools(_spawn('sub_bg.child')),  # background by default
		tools(call('run_shell', id='parent_work', command='echo parent-busy', description='Parent work')),
		say('Waiting for the subagent.'),
		tools(call('check_background_jobs', id='chk')),
		say('done'),
	])
	r0, r1 = run.requests[:2]
	assert r1.t - r0.t < 3, 'a background subagent must not block the parent turn'
	assert 'Started background job bg-1' in r1.tool_result('sub')
	assert 'parent-busy' in run.tool_result('parent_work')
	assert 'Background verdict: inconclusive.' in run.tool_result('chk')
	assert '[subagent handback]' in run.tool_result('chk')


def test_tool_calls_inside_a_background_subagent_run_in_the_foreground(run_ai, model):
	"""The subagent's own calls are foreground for it: its next request carries their output."""
	model.script([
		tools(call('run_shell', id='c_sh', command='sleep 1; echo child-own-result', description='Own call'),
		      call('run_task', id='c_task', name='httpx', targets=['http://127.0.0.1:1'], description='Own task')),
		say('child done'),
	], tag='sub_bg_fg.child')
	run = run_ai('sub_bg_fg', [
		tools(_spawn('sub_bg_fg.child')),
		say('Waiting for the subagent.'),
		tools(call('check_background_jobs', id='chk')),
		say('done'),
	])
	child = model.for_tag('sub_bg_fg.child')
	assert len(child) == 2
	assert 'child-own-result' in child[1].tool_result('c_sh')
	assert 'Started background job' not in child[1].tool_result('c_task')
	assert 'child done' in run.tool_result('chk')


def test_cancel_background_subagent(run_ai, model):
	model.script([
		tools(call('run_shell', id='c_sh', command='sleep 60; echo never', description='Long child work')),
		say('child should never get here'),
	], tag='sub_cancel.child')
	run = run_ai('sub_cancel', [
		tools(_spawn('sub_cancel.child')),
		Turn(calls=[call('cancel_background_job', id='cancel', job_id='bg-1')], delay=2),
		say('done'),
	])
	assert '"status":"cancelled"' in run.tool_result('cancel').replace(' ', '')
	assert run.elapsed < 30, f'cancelled subagent kept the run alive ({run.elapsed:.0f}s)'
	assert len(model.for_tag('sub_cancel.child')) == 1  # it never got another turn
	subs = run.children('ai')
	assert subs and all(c['status'] in FINAL_STATUSES for c in subs), subs


# ---------------------------------------------------------------------------
# A model that polls in a loop
# ---------------------------------------------------------------------------

POLL_JOB_S = 120  # a ~2 min background job
POLL_CAP = 300  # model-side cap on poll turns: bounds the run while there is no poll backoff


def _poll_loop(run_ai, tag):
	"""The model starts a ~2 min background job, then calls check_background_jobs() again and again, until the job
	is reported done (or POLL_CAP polls). Returns (run, poll_count, poll_timestamps relative to the first poll)."""
	done_marker = 'poll-job-42'  # the output only: the command (echoed in tool results) formats it

	def poll(req):
		last = (req.tool_messages() or [{}])[-1]
		if (last.get('tool_call_id') or '').startswith('poll') and done_marker in (last.get('content') or ''):
			return say('The background job finished.')
		return tools(call('check_background_jobs', id=f'poll{req.index}'))

	run = run_ai(tag, [
		tools(call('run_shell', id='bg', command=f"sleep {POLL_JOB_S}; printf 'poll-job-%s\\n' 42",
		           timeout=POLL_JOB_S + 60, description='Long background job', background=True)),
		*[poll] * POLL_CAP,
		tools(call('cancel_background_job', id='cancel', job_id='bg-1')),
		say('Stopped polling.'),
	], max_iterations=POLL_CAP + 10)
	polls = [r for r in run.requests[1:] if r.tool_messages() and
	         (r.tool_messages()[-1].get('tool_call_id') or '').startswith('poll')]
	t0 = polls[0].t if polls else 0
	return run, len(polls), [round(r.t - t0, 1) for r in polls]


@pytest.fixture(scope='module')
def poll_loop_result():
	return {}


@pytest.fixture
def poll_loop(run_ai, poll_loop_result, record_property):
	"""One poll-loop run shared by the tests below (it lasts up to ~2 min)."""
	if 'run' not in poll_loop_result:
		run, count, stamps = _poll_loop(run_ai, 'bg_poll_loop')
		poll_loop_result.update(run=run, count=count, stamps=stamps)
		print(f'\n[poll loop] {count} check_background_jobs() turns, at t+{stamps[:8]}...{stamps[-3:]}s')
	record_property('poll_turns', poll_loop_result['count'])
	record_property('poll_timestamps', poll_loop_result['stamps'])
	return poll_loop_result


@pytest.mark.slow
def test_model_polling_in_a_loop_current_behaviour(poll_loop):
	"""Current behaviour: a check never blocks, so the model spends a turn per poll until the ~2 min job ends or it
	reaches POLL_CAP (each turn is a model call and its tokens)."""
	assert poll_loop['count'] >= 50, poll_loop['count']
	assert poll_loop['count'] == POLL_CAP or 'poll-job-42' in poll_loop['run'].requests[-1].text()


# The poll-loop job emits these events the model can be woken for: started, finished.
POLL_JOB_EVENTS = 2


@pytest.mark.slow
@pytest.mark.xfail(strict=True, reason='event-driven wake, 1.0')
@pytest.mark.parametrize('job_events', [POLL_JOB_EVENTS])
def test_model_polling_in_a_loop_costs_a_turn_per_job_event(poll_loop, job_events):
	"""Event-driven background jobs: a check with nothing new blocks until a job event (a job ending, or a user
	message), so a polling loop over a ~2 min job costs at most one turn per job event."""
	run = poll_loop['run']
	assert poll_loop['count'] <= job_events, (poll_loop['count'], poll_loop['stamps'])
	assert 'poll-job-42' in run.requests[-1].text()
