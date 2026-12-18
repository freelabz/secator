"""E'. Background jobs and the end of a turn.

A background job never blocks the turn, and the status of the jobs is given at the start of every turn. While jobs
run the run is not stopped (the idle timeout is frozen); a run with nobody to answer waits for its jobs, then gives
the model one turn; an explicit stop cancels the jobs. A job that ends while the run waits for its user wakes the
model once (a stored `wake` turn); jobs ending together make one wake.

Remote channel on the mongodb driver where a user is involved (an ended turn is a pending prompt the user can
answer).
"""
import time

from tests.integration.ai.conftest import Answerer, driver_context, store_for
from tests.integration.ai.scripted import call, say, stop, tools


def _ctx(tag):
	return driver_context('mongodb', session_id=f'sess-{tag}')


def _pending(context):
	return [d for d in store_for(context).search({'_type': 'ai', '_context.session_id': context['session_id']})
	        if d.get('ai_type') == 'stopped' and d.get('status') == 'pending']


def _records(run, status):
	"""The background_job records the run produced (stored by the driver of the run)."""
	return [r for r in run.ai('background_job') if r.extra_data['status'] == status]


def _bg(job_id, seconds, out):
	"""A background shell job: sleeps, then prints ``out`` (formatted, so the command text that tool results echo
	back never contains it)."""
	a, b = out.rsplit('-', 1)
	return call('run_shell', id=job_id, command=f"sleep {seconds}; printf '{a}-%s\\n' {b}",
	            description=f'Job {job_id}', background=True)


# ---------------------------------------------------------------------------
# Minimal design
# ---------------------------------------------------------------------------

def test_non_interactive_run_waits_for_jobs_then_gets_one_turn(run_ai):
	"""The model ends its turn with a job running: the run waits for the job, then gives the model one more turn,
	told the job ended; it reads the results with a check."""
	run = run_ai('end_wait_jobs', [
		tools(_bg('bg', 5, 'wait-out-66')),
		say('Waiting for the job.'),
		tools(call('check_background_jobs', id='chk')),
		say('The job is done.'),
	])
	assert len(run.requests) == 4, [r.last_user()[:80] for r in run.requests]
	turn = run.requests[2]
	assert turn.t - run.requests[1].t >= 3, 'the turn came before the job ended'
	text = turn.text()   # the wake tells the end once: no ENDED instruction beside it
	assert '<background_wake>' in text and 'bg-1 [done' in text and 'ENDED since' not in text
	assert 'wait-out-66' in run.tool_result('chk')


def test_explicit_stop_cancels_running_jobs(run_ai):
	"""The model stops the run while a job runs: the job is cancelled, the run ends at once."""
	run = run_ai('end_stop_cancels', [
		tools(_bg('bg', 20, 'stop-out-77')),
		stop('Nothing more to do.'),
		say('(an extra turn: the stop did not end the run)'),
	])
	assert len(run.requests) == 2, 'the model got another turn after its stop'
	assert run.elapsed < 15, 'the run waited for the job'
	assert _records(run, 'cancelled')


def test_user_message_while_a_job_runs(run_ai, mongo, remote):
	"""The user writes while a job runs: the model gets a turn with the message, the job still running (status
	block); the job is not cancelled by the new turn."""
	tag = 'end_user_message'
	ctx = _ctx(tag)
	remote.set_timeout(3)
	answers = iter(['what about the login page?'])
	with Answerer(ctx, lambda doc: next(answers, None)):
		run = run_ai(tag, [
			tools(_bg('bg', 8, 'msg-out-22')),
			say('Waiting for the job.'),
			say('Looking at the login page while the job runs.'),
			say('The job is done.'),
		], interactive='remote', context=ctx)
	by_message = run.requests[2]
	assert 'what about the login page?' in by_message.last_user()
	assert 'bg-1 [running' in by_message.text(), 'the job did not keep running'
	assert 'msg-out-22' not in by_message.text()
	assert _records(run, 'done')


def test_idle_timeout_is_frozen_while_jobs_run(run_ai, mongo, remote):
	"""Nobody answers: the idle timeout does not end the run while a job runs; the job's end wakes the model once,
	then the timeout applies again and the run ends, its prompt left pending (run_ended)."""
	tag = 'end_frozen_idle'
	ctx = _ctx(tag)
	remote.set_timeout(2)
	start = time.monotonic()
	run = run_ai(tag, [
		tools(_bg('bg', 6, 'idle-out-55')),
		say('Waiting for the job.'),
		say('The job is done.'),
	], interactive='remote', context=ctx)
	elapsed = time.monotonic() - start
	assert 6 <= elapsed < 6 + 2 + 15, f'the run ended after {elapsed:.0f}s'
	assert len(run.requests) == 3
	assert _records(run, 'done')
	pending = _pending(ctx)
	assert [d['content'] for d in pending] == ['The job is done.'], pending
	assert (pending[0].get('extra_data') or {}).get('run_ended') is True


def test_jobs_lost_with_their_run_are_reported_once(run_ai, mongo, remote):
	"""A run ends without recording the end of its job (its process died): the next run of the chat records the
	job as lost and tells the model once, with the key that finds what the job stored."""
	tag = 'lost_jobs'
	ctx = _ctx(tag)
	remote.set_timeout(1)
	run_ai(tag, [say('first turn')], interactive='remote', context=ctx)
	mongo.main.findings.insert_one({
		'_type': 'ai', 'ai_type': 'background_job', 'content': 'Started background job bg-1', '_timestamp': time.time(),
		'extra_data': {'job_id': 'bg-1', 'status': 'running', 'tool': 'run_shell', 'description': 'Long scan'},
		'_context': {**ctx, 'tool_call_id': 'call_lost', 'tool_call_name': 'run_shell'}})
	run = run_ai(tag, [say('second turn'), say('third turn')], interactive='remote', context=ctx,
	             prompt='second message')
	assert '<lost_background_jobs>' in run.requests[0].text() and 'call_lost' in run.requests[0].text()
	lost = [d for d in store_for(ctx).search({'_type': 'ai', '_context.session_id': ctx['session_id']})
	        if d.get('ai_type') == 'background_job' and (d.get('extra_data') or {}).get('status') == 'lost']
	assert len(lost) == 1


# ---------------------------------------------------------------------------
# Wake
# ---------------------------------------------------------------------------

def _wakes(ctx):
	return [d for d in store_for(ctx).search({'_type': 'ai', '_context.session_id': ctx['session_id']})
	        if d.get('ai_type') == 'wake']


def test_ended_turn_is_woken_once_when_the_job_finishes(run_ai, mongo, remote):
	"""The model ends its turn with a job running: it is woken exactly once, when the job ends; it reads the results
	with a check, then the run idles out as usual. The wake is stored, and read back by the next run of the chat."""
	tag = 'wake_on_finish'
	ctx = _ctx(tag)
	remote.set_timeout(2)
	run = run_ai(tag, [
		tools(_bg('bg', 5, 'wake-out-11')),
		say('Waiting for the job.'),
		tools(call('check_background_jobs', id='chk')),
		say('The job is done.'),
	], interactive='remote', context=ctx)
	assert len(run.requests) == 4, [r.last_user()[:80] for r in run.requests]
	woken = run.requests[2]
	assert woken.last_user().startswith('<background_wake>') and 'bg-1 run_shell' in woken.last_user()
	assert woken.t - run.requests[1].t >= 3, 'woken before the job ended'
	assert 'wake-out-11' in run.tool_result('chk')
	wakes = _wakes(ctx)
	assert [[job['job_id'] for job in d['extra_data']['jobs']] for d in wakes] == [['bg-1']]
	again = run_ai(tag, [say('Reported above.')], interactive='remote', context=ctx, prompt='what did it find?')
	assert '<background_wake>' in again.requests[0].text(), 'the wake is not in the rebuilt conversation'


def test_woken_by_a_message_then_again_when_the_job_finishes(run_ai, mongo, remote):
	"""Woken by the user's message while the job runs, then woken again by the job ending."""
	tag = 'wake_message_then_job'
	ctx = _ctx(tag)
	remote.set_timeout(3)
	answers = iter(['what about the login page?'])
	with Answerer(ctx, lambda doc: next(answers, None)):
		run = run_ai(tag, [
			tools(_bg('bg', 8, 'again-out-23')),
			say('Waiting for the job.'),
			say('Looking at the login page while the job runs.'),
			say('The job is done.'),
		], interactive='remote', context=ctx)
	assert len(run.requests) == 4, [r.last_user()[:80] for r in run.requests]
	assert run.requests[3].last_user().startswith('<background_wake>')


def test_two_jobs_finishing_together_wake_once(run_ai, mongo, remote):
	"""Two jobs ending at the same time wake the model once, for both."""
	tag = 'wake_two_jobs'
	ctx = _ctx(tag)
	remote.set_timeout(2)
	run = run_ai(tag, [
		tools(_bg('bg_a', 4, 'two-a-33'), _bg('bg_b', 4, 'two-b-44')),
		say('Waiting for both jobs.'),
		say('Both done.'),
	], interactive='remote', context=ctx)
	assert len(run.requests) == 3, [r.last_user()[:80] for r in run.requests]
	text = run.requests[2].last_user()
	assert 'bg-1 run_shell' in text and 'bg-2 run_shell' in text
	assert len(_wakes(ctx)) == 1
