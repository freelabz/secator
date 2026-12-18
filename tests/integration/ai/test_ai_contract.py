"""Document-stream goldens of the ai task: what a client observes for a scripted conversation.

Each scenario scripts the model, runs the task in-process and records, per run: the items it
yielded (type, ai_type, status, extra_data, context keys, message role / tool calls, normalised
content), how each was stored, the docs stored without being yielded, what every model request
added to the conversation, and the usage totals. See ``contract.py`` for the normalisation.

Record: ``SECATOR_TEST_UPDATE_GOLDENS=1 pytest tests/integration/ai/test_ai_contract.py``.
"""
import threading
import time
from unittest import mock

import pytest

from tests.integration.ai.conftest import install_workflow
from tests.integration.ai.contract import (
	COMPLETION_TOKENS, PROMPT_TOKENS, TOKENS, Golden, RemoteActor, answer, mode_tools, snapshot, steer, stored)
from tests.integration.ai.contract_tools import FakeWeb, LabProbe, stored_ai, tool_rows, unregister_ai_tool
from tests.integration.ai import scripted
from tests.integration.ai.scripted import Turn, call, raw_call, say, tools


class Scenario:
	"""One golden: a workspace of its own, a session id derived from its name."""

	def __init__(self, name, run_ai, model, lab):
		self.name, self.run_ai, self.model, self.lab = name, run_ai, model, lab
		self.golden = Golden(name)
		self.tag = name

	def context(self, driver='json', **extra):
		return {'drivers': [driver], 'workspace_id': f'ws-{self.name}', 'workspace_name': f'ws-{self.name}',
		        'session_id': f'sess-{self.name}', **extra}

	def run(self, turns, label='run', unbilled=0, uncosted=0, unused=0, child_tags=(), context=None, **opts):
		"""Run the task on ``turns`` and record it under ``label`` (see ``snapshot`` for the counts).
		``unused`` is the number of scripted turns the run is expected to end before."""
		start = time.monotonic()
		run = self.run_ai(self.tag, turns, context=context or self.context(), **opts)
		assert self.model.remaining(self.tag) == unused, f'{self.model.remaining(self.tag)} scripted turn(s) left'
		self.golden.add(label, snapshot(
			run, self.model, self.lab, start, unbilled=unbilled, uncosted=uncosted, child_tags=child_tags))
		return run

	def check(self):
		self.golden.check()


@pytest.fixture
def scenario(request, run_ai, model, lab):
	# no dot in the name: a subagent encrypts host-like words of its objective, tag included
	name = request.node.name[len('test_'):].replace('[', '-').replace(']', '')
	tag_of = scripted._scenario_tag

	def tag_or_scenario(messages):
		"""A request whose first user turn was trimmed or compacted away is still this scenario's."""
		tag = tag_of(messages)
		return name if tag == scripted.DEFAULT_TAG else tag

	with mock.patch.object(scripted, '_scenario_tag', tag_or_scenario):
		yield Scenario(name, run_ai, model, lab)


_ACTION_TOOLS = [
	'add_finding', 'add_note', 'cancel_background_job', 'change_mode', 'check_background_jobs', 'fetch_url', 'get_runner',
	'list_runners', 'mark_vuln_exploit_failed', 'mark_vuln_exploit_in_progress', 'mark_vuln_exploited',
	'mark_vuln_false_positive', 'mark_vuln_fixed', 'message_subagent', 'query_workspace', 'run_shell', 'run_subagent',
	'run_task', 'run_workflow', 'stop_runner', 'update_finding', 'update_plan', 'web_search']


def test_mode_tools():
	"""The tools each mode offers a top-level run. The goldens record a request's tools against these, so a new
	tool changes this list only."""
	assert mode_tools() == {
		'scan': _ACTION_TOOLS,
		'chat': [
			'cancel_background_job', 'change_mode', 'check_background_jobs', 'fetch_url', 'get_runner', 'list_runners',
			'message_subagent', 'query_workspace', 'run_subagent', 'update_plan', 'web_search'],
		'exploit': _ACTION_TOOLS,
		'contribute': [
			'cancel_background_job', 'check_background_jobs', 'fetch_url', 'get_runner', 'list_runners',
			'message_subagent', 'query_workspace', 'run_shell', 'run_subagent', 'run_task', 'run_workflow',
			'stop_runner', 'update_plan', 'web_search'],
		'monitor': [
			'add_note', 'cancel_background_job', 'check_background_jobs', 'mark_vuln_false_positive', 'mark_vuln_fixed',
			'query_workspace', 'run_shell', 'update_finding'],
		'research': [t for t in _ACTION_TOOLS if t != 'change_mode'],
	}
	spawning = {'run_subagent', 'message_subagent', 'change_mode'}
	assert mode_tools(subagent=True)['scan'] == [t for t in _ACTION_TOOLS if t not in spawning]


# ---------------------------------------------------------------------------
# Replies and tools
# ---------------------------------------------------------------------------

def test_chat_answer(scenario):
	scenario.run([say('The lab has two ports.')], mode='chat')
	scenario.check()


def test_task_with_findings(scenario, lab):
	scenario.run([
		tools(call('run_task', id='t1', name='httpx', targets=[lab.url], description='Probe the lab')),
		say('The lab answers 200.'),
	])
	scenario.check()


def test_task_without_findings(scenario):
	scenario.run([
		tools(call('run_task', id='t1', name='httpx', targets=['http://127.0.0.1:1'], description='Probe a closed port')),
		say('Nothing answers there.'),
	])
	scenario.check()


DENIED = '10.255.0.1'


def _stop(reason):
	"""A stop call with a fixed id (the harness numbers unnamed calls across the session)."""
	return tools(call('stop', id='stop', reason=reason))


def _shell(call_id, command):
	return tools(call('run_shell', id=call_id, command=command, description=f'Shell {call_id}'))


def test_shell_verdicts(scenario, lab):
	"""run_shell in a non-interactive run: allowed, denied by a rule, by the scope, and each kind
	of approval nobody can give (command, target, read path), then a denied write."""
	scenario.run([
		_shell('allowed', 'echo hello'),
		_shell('deny_rule', 'printenv'),
		_shell('deny_scope', f'curl -s http://{DENIED}/'),
		_shell('ask_command', 'python3 -c "print(1)"'),
		_shell('ask_target', f'curl -s http://localhost:{lab.port}/'),
		_shell('ask_read', 'cat /etc/hostname'),
		_shell('deny_write', 'echo x > /etc/secator-golden'),
		_shell('failed', 'echo boom; exit 3'),
		say('done'),
	], out_of_scope=[DENIED])
	scenario.check()


def test_long_output_is_capped(scenario):
	"""A long output: the stored tool message is capped, the model-facing one truncated."""
	scenario.run([_shell('long', 'seq 1 6000'), say('done')])
	scenario.check()


def _add_vuln(name, url, call_id='add'):
	return tools(call('add_finding', id=call_id, _type='vulnerability',
	                  fields={'name': name, 'matched_at': url, 'severity': 'medium'}))


def _query_vuln(name, call_id='q'):
	return tools(call('query_workspace', id=call_id, description='Find it',
	                  query={'_type': 'vulnerability', 'name': name}))


def _vuln_uuid(req):
	"""The vulnerability _uuid in the last query_workspace result the model received."""
	for m in reversed(req.tool_messages()):
		data = req.tool_json(m['tool_call_id'])
		if isinstance(data, dict) and data.get('task') == 'query_workspace':
			for r in data.get('results', []):
				if r.get('_type') == 'vulnerability':
					return r['_uuid']
	raise AssertionError('no vulnerability in the query result')


def test_query_workspace(scenario, lab):
	scenario.run([
		_add_vuln('Golden vuln', f'{lab.url}/admin'),
		_query_vuln('Golden vuln', call_id='q_hit'),
		_query_vuln('No such vuln', call_id='q_miss'),
		say('done'),
	])
	scenario.check()


MARKS = {
	'exploited': dict(poc='curl /admin -> 200 with bypass', impact='admin access', remediation='fix the acl'),
	'exploit_failed': dict(verdict='failed', reason='bypass did not work'),
	'false_positive': dict(reason='Not reproducible'),
	'fixed': dict(reason='Patched in 1.2'),
}


@pytest.mark.parametrize('mark', list(MARKS))
def test_finding_lifecycle(scenario, lab, mark):
	"""add_finding, update_finding, then one mark_vuln_* on the same finding."""
	scenario.run([
		_add_vuln('Golden vuln', f'{lab.url}/admin'),
		_query_vuln('Golden vuln'),
		lambda req: tools(call('update_finding', id='upd', _uuid=_vuln_uuid(req), fields={'severity': 'high'},
		                       extra_data={'checked': True})),
		lambda req: tools(call(f'mark_vuln_{mark}', id='mark', _uuid=_vuln_uuid(req), **MARKS[mark])),
		say('done'),
	])
	scenario.check()


def test_add_note(scenario, lab):
	scenario.run([
		_add_vuln('Golden vuln', f'{lab.url}/admin'),
		_query_vuln('Golden vuln'),
		lambda req: tools(call('add_note', id='note', _uuid=_vuln_uuid(req), body='Checked by hand.')),
		say('done'),
	])
	scenario.check()


def test_update_plan(scenario):
	scenario.run([
		tools(call('update_plan', id='plan1', items=[
			{'text': 'Probe the lab', 'status': 'in_progress'}, {'text': 'Report', 'status': 'pending'}])),
		tools(call('update_plan', id='plan2', items=[
			{'text': 'Probe the lab', 'status': 'done'}, {'text': 'Report', 'status': 'bogus'}])),
		tools(call('update_plan', id='plan_bad', items=[])),
		say('done'),
	])
	scenario.check()


def test_change_mode(scenario):
	scenario.run([
		tools(call('change_mode', id='mode', mode='exploit', reason='A vulnerability to confirm')),
		_shell('after', 'echo in-exploit-mode'),
		say('done'),
	])
	scenario.check()


def test_stop_without_choices(scenario):
	scenario.run([_stop('All done here.')])
	scenario.check()


def test_stop_with_choices(scenario):
	scenario.run([tools(call('stop', id='stop', reason='First pass done.', choices=['Scan more', 'Stop here'],
	                         multiple=True))])
	scenario.check()


def test_batch_of_three(scenario):
	scenario.run([
		tools(call('run_shell', id='b1', command='echo one', description='One'),
		      call('run_shell', id='b2', command='echo two', description='Two'),
		      call('run_shell', id='b3', command='echo three', description='Three')),
		say('done'),
	])
	scenario.check()


def test_batch_with_rejected_calls(scenario):
	"""One turn: malformed JSON, an unknown tool, a denied call and a good one."""
	scenario.run([
		tools(raw_call('run_shell', '{"command": ', id='bad_json'),
		      call('frobnicate', id='bad_tool', x=1),
		      call('run_shell', id='denied', command='printenv', description='Denied'),
		      call('run_shell', id='good', command='echo fine', description='Good')),
		say('done'),
	])
	scenario.check()


@pytest.mark.parametrize('bad', ['malformed_json', 'unknown_tool', 'empty_arguments', 'array_arguments'])
def test_rejected_call(scenario, bad):
	bad_call = {
		'malformed_json': lambda: raw_call('run_shell', '{"command": "echo hi"', id='bad'),
		'unknown_tool': lambda: call('frobnicate', id='bad', x=1),
		'empty_arguments': lambda: raw_call('run_task', '{}', id='bad'),
		'array_arguments': lambda: raw_call('run_shell', '["echo", "hi"]', id='bad'),
	}[bad]()
	scenario.run([tools(bad_call), say('done')])
	scenario.check()


def test_sensitive_placeholders(scenario, lab):
	"""sensitive on: secrets in a tool output reach the model as placeholders, a placeholder the
	model reuses is resolved, one it invents is rejected."""
	def reuse(req):
		placeholder = req.find(r'\[SECRET:[0-9a-f]{12}\]')
		assert placeholder, req.text()
		return _shell('reuse', f'echo {placeholder}')

	scenario.run([
		_shell('leak', f'curl -s {lab.url}/leak'),
		reuse,
		_shell('invented', 'echo [HOST:0123456789ab]'),
		say('done'),
	], sensitive=True)
	scenario.check()


# ---------------------------------------------------------------------------
# Subagents
# ---------------------------------------------------------------------------

def _spawn(child_tag, call_id='sub', **kw):
	"""A subagent always runs as a background job: the parent reads its handback with check_background_jobs."""
	return tools(call('run_subagent', id=call_id, objective=f'[scenario:{child_tag}] Check the lab home page.',
	                  targets=['127.0.0.1'], description='Subagent', **kw))


@pytest.fixture
def after_jobs():
	"""``after_jobs(turn)``: the parent's next turn, given once its background jobs ran start to end while it
	waited on the model. Threads would interleave the docs of the parent and of its jobs: one order is recorded."""
	from secator.ai.tools.jobs import Jobs
	go, registries, submit, work = threading.Event(), [], Jobs.submit, Jobs._work

	def submitting(self, call, ctx):  # called in the turn that starts the job
		registries.append(self)
		return submit(self, call, ctx)

	def held(self, job, ctx):
		go.wait(60)
		return work(self, job, ctx)

	def after(turn):
		def wait(req):
			go.set()
			deadline = time.monotonic() + 60
			while time.monotonic() < deadline and any(jobs.running() for jobs in registries):
				time.sleep(0.02)
			assert not any(jobs.running() for jobs in registries), 'background jobs still running after 60s'
			return turn
		return wait

	with mock.patch.object(Jobs, 'submit', submitting), mock.patch.object(Jobs, '_work', held):
		yield after


def _check(after_jobs):
	return after_jobs(tools(call('check_background_jobs', id='chk')))


@pytest.mark.parametrize('persisted', ['nothing', 'finding'])
def test_subagent_handback(scenario, model, lab, after_jobs, persisted):
	child = f'{scenario.tag}-child'
	work = (_shell('child_sh', 'echo child-work') if persisted == 'nothing'
	        else _add_vuln('Child vuln', f'{lab.url}/admin', call_id='child_add'))
	model.script([work, say('Lab home checked.')], tag=child)
	scenario.run([_spawn(child), _check(after_jobs), say('done')], child_tags=[child])
	assert model.remaining(child) == 0
	scenario.check()


def test_subagent_blocked_on_approvals(scenario, model, after_jobs):
	"""A subagent whose calls all need an approval nobody can give stops early and hands back."""
	child = f'{scenario.tag}-child'
	model.script([_shell(f'ask{i}', f'python3 -c "print({i})"') for i in range(3)], tag=child)
	scenario.run([_spawn(child), _check(after_jobs), say('done')], child_tags=[child])
	assert model.remaining(child) == 0
	scenario.check()


def test_subagent_declared_grants(scenario, model, after_jobs):
	"""Commands declared at the spawn need an approval too: nobody can give it in this run."""
	child = f'{scenario.tag}-child'
	model.script([_shell('declared', 'python3 -c "print(1)"'), say('Nothing to report.')], tag=child)
	scenario.run([_spawn(child, commands=['python3']), _check(after_jobs), say('done')], child_tags=[child])
	assert model.remaining(child) == 0
	scenario.check()


# ---------------------------------------------------------------------------
# Limits and provider errors
# ---------------------------------------------------------------------------

@pytest.fixture
def fast_backoff():
	"""Retry backoffs (2s and more) return at once; shorter pauses (polling) are real."""
	from secator.ai import interactivity
	real = interactivity.pause

	def pause(seconds, aborted):
		real(seconds if seconds < 2 else 0.01, aborted)

	with mock.patch.object(interactivity, 'pause', pause):
		yield


@pytest.fixture
def nudge(monkeypatch):
	from secator.config import CONFIG
	monkeypatch.setattr(CONFIG.addons.ai, 'text_only_nudges', 1)


def test_text_only_reply_is_nudged(scenario, nudge):
	scenario.run([say('I will now probe the lab.'), say('Still only talking.')])
	scenario.check()


def test_text_only_reply_then_stop(scenario, nudge):
	scenario.run([say('I will now probe the lab.'), _stop('Nothing to probe.')])
	scenario.check()


def test_max_iterations_reached(scenario):
	cap = 6  # above the scan-mode floor
	scenario.run([_shell(f'it{i}', f'echo it{i}') for i in range(cap)], max_iterations=cap)
	scenario.check()


def _raises(make_error):
	def turn(req):
		raise make_error()
	return turn


def test_rate_limit_then_success(scenario, fast_backoff):
	import litellm
	limited = _raises(lambda: litellm.RateLimitError('rate limited', llm_provider='openai', model='scripted'))
	scenario.run([limited] * 3 + [say('Back in business.')], unbilled=3, check_log=False)
	scenario.check()


def test_rate_limit_gives_up(scenario, fast_backoff):
	import litellm
	limited = _raises(lambda: litellm.RateLimitError('rate limited', llm_provider='openai', model='scripted'))
	scenario.run([limited] * 12, unbilled=12, check_log=False)
	scenario.check()


def test_empty_replies_then_answer(scenario, fast_backoff):
	scenario.run([Turn(), Turn(finish_reason='length'), say('Here I am.')])
	scenario.check()


def test_empty_replies_give_up(scenario, fast_backoff):
	scenario.run([Turn()] * 5)
	scenario.check()


@pytest.fixture
def refusals(model):
	"""An empty scripted reply with finish_reason refusal / content_filter is a full provider
	response (``model_dump``), which is how a declined call is recognised."""
	build = model._response

	def response(name, turn):
		resp = build(name, turn)
		if not turn.content and not turn.calls and turn.finish_reason in ('refusal', 'content_filter'):
			resp.model_dump = lambda: {
				'choices': [{'finish_reason': turn.finish_reason}],
				'usage': {'total_tokens': TOKENS, 'prompt_tokens': PROMPT_TOKENS, 'completion_tokens': COMPLETION_TOKENS},
			}
		return resp
	model._response = response


def test_refusal_without_fallback(scenario, refusals):
	scenario.run([Turn(finish_reason='refusal')], check_log=False)
	scenario.check()


def test_refusal_with_fallback(scenario, refusals):
	scenario.run([Turn(finish_reason='refusal'), say('The fallback answers.')], fallback_model='gpt-4o',
	             check_log=False)
	scenario.check()


def test_refusal_declined_by_fallback_too(scenario, refusals):
	scenario.run([Turn(finish_reason='refusal'), Turn(finish_reason='content_filter')], fallback_model='gpt-4o',
	             check_log=False)
	scenario.check()


def test_content_filter_finish_reason(scenario):
	"""A filtered reply the provider layer did not raise on (no full response to inspect)."""
	scenario.run([Turn(finish_reason='content_filter')])
	scenario.check()


@pytest.fixture
def short_system_prompt():
	"""A system prompt of a few tokens. The real one lists the tasks and tools of the machine and is larger
	than the window of an overflow retry: what the trim then keeps turns on its exact size."""
	with mock.patch('secator.ai.agent.system_prompt', return_value='You are a security assistant.'):
		yield


def test_context_overflow(scenario, short_system_prompt):
	import litellm
	overflow = _raises(lambda: litellm.ContextWindowExceededError(
		'prompt is too long', model='scripted', llm_provider='openai'))
	scenario.run([_shell('long', 'seq 1 4000'), _shell('short', 'echo ok'), overflow, say('Fits now.')],
	             unbilled=1, check_log=False)
	scenario.check()


def test_context_overflow_gives_up(scenario):
	import litellm
	overflow = _raises(lambda: litellm.ContextWindowExceededError(
		'prompt is too long', model='scripted', llm_provider='openai'))
	scenario.run([overflow] * 4, unbilled=4, check_log=False)
	scenario.check()


def test_auto_compaction(scenario, monkeypatch):
	"""A long history is summarised by a side call once it nears the context window."""
	from secator.ai.history import COMPACTION_THRESHOLD_PCT, output_token_reservation
	from secator.config import CONFIG

	def shrink_window(req):
		import litellm
		used = litellm.token_counter(model='gpt-4o-mini', messages=req.messages)
		monkeypatch.setattr(CONFIG.addons.ai, 'context_window',
		                    output_token_reservation() + int((used + 3000) * 100 / COMPACTION_THRESHOLD_PCT))
		return _shell('big0', 'seq 1 1500')

	turns = [shrink_window] + [_shell(f'big{i}', 'seq 1 1500') for i in range(1, 6)] + [say('done')]
	scenario.run(turns, model='openai/scripted-e2e-model')
	scenario.check()


WORKFLOW = """type: workflow
name: ai_contract_probe
description: Probe local URLs
input_types:
  - url
tasks:
  httpx:
    description: Probe URLs
"""


def test_workflow(scenario, lab, after_jobs):
	install_workflow('ai_contract_probe', WORKFLOW)
	scenario.run([
		tools(call('run_workflow', id='wf', name='ai_contract_probe', targets=[lab.url], description='Probe')),
		_check(after_jobs),  # a workflow always runs as a background job
		say('done'),
	])
	scenario.check()


# ---------------------------------------------------------------------------
# Stores
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('driver', ['json', 'sqlite', 'mongodb'])
def test_store_driver(scenario, request, lab, driver):
	"""The same conversation on each store: a shell command, a finding, a query that reads it back."""
	if driver != 'json':
		request.getfixturevalue('mongo' if driver == 'mongodb' else driver)
	scenario.run([
		_shell('sh', 'echo stored'),
		_add_vuln('Golden vuln', f'{lab.url}/admin'),
		_query_vuln('Golden vuln'),
		say('done'),
	], context=scenario.context(driver))
	scenario.check()


# ---------------------------------------------------------------------------
# Remote-interactive runs: a scripted client answers prompts and steers through the store
# ---------------------------------------------------------------------------

@pytest.fixture
def remote_run(scenario, mongo, remote):
	"""``remote_run(turns, steps, **opts)``: a remote-interactive run with a scripted client.
	A prompt nobody answers is given up on after 2 seconds."""
	remote.set_timeout(2)
	context = scenario.context('mongodb')

	def run(turns, steps=(), label='run', context=context, **opts):
		with RemoteActor(mongo, context, steps) as actor:
			result = scenario.run(turns, label=label, interactive='remote', context=context, **opts)
		assert not actor.steps, f'{len(actor.steps)} client step(s) never ran'
		return result
	run.context = context
	yield run
	scenario.check()


def test_remote_stopped_prompt_answered(remote_run):
	"""A stop with choices is answered; the final pause is left to time out and stays pending."""
	remote_run([
		tools(call('stop', id='stop', reason='First pass done.', choices=['Scan more', 'Stop here'])),
		_shell('after', 'echo after-answer'),
		say('Nothing else to do.'),
	], [answer('stopped', 'Scan more')])


def test_remote_multi_pick_answer(remote_run):
	remote_run([
		tools(call('stop', id='stop', reason='Pick the next steps.', choices=['Scan more', 'Report'], multiple=True)),
		say('On it.'),
	], [answer('stopped', 'Do all of the following: 1) Scan more, 2) Report')])


def test_remote_stop_without_choices(remote_run):
	"""A choiceless stop waits a while for a follow-up message, then the run ends."""
	remote_run([_stop('All done here.')])


def test_remote_stop_then_follow_up(remote_run):
	# half a second after the stop: the run is then waiting for a follow-up, past its steer check
	remote_run([_stop('All done here.'), say('Here is more.')],
	           [steer('One more thing', after=stored(ai_type='stopped', settle=0.5))])


@pytest.mark.parametrize('reply', ['allow', 'allow_all', 'deny'])
def test_remote_permission_prompt(remote_run, lab, reply):
	"""A target outside the run's targets asks the user. The first prompt gets ``reply``; the
	second call (same host, another path) shows what that answer granted: if it asks again,
	nobody answers and the run ends with the prompt pending."""
	remote_run([
		_shell('first', f'curl -s http://localhost:{lab.port}/ >/dev/null && echo reached'),
		_shell('second', f'curl -s http://localhost:{lab.port}/login >/dev/null && echo reached-again'),
		say('done'),
	], [answer('permission', reply)], unused=0 if reply == 'allow_all' else 1)


@pytest.mark.parametrize('reply', ['allow', 'deny'])
def test_remote_subagent_grants(scenario, remote_run, model, after_jobs, reply):
	"""The commands a subagent declares are asked once, before the spawn; the grant is the child's."""
	child = f'{scenario.tag}-child'
	model.script([_shell('declared', 'python3 -c "print(1)"'), say('Nothing to report.')], tag=child)
	remote_run([_spawn(child, commands=['python3']), after_jobs(_shell('own', 'python3 -c "print(2)"')), say('done')],
	           [answer('permission', reply)], child_tags=[child], unused=1)
	if reply == 'deny':
		model.script([], tag=child)  # never spawned


def test_remote_steer_mid_run(remote_run):
	remote_run([
		_shell('slow', 'sleep 1; echo slow-done'),
		_shell('after', 'echo after-steer'),
		say('done'),
	], [steer('Focus on the login page', after=stored(ai_type='shell'))])


def test_remote_steer_switches_mode(remote_run):
	remote_run([
		_shell('slow', 'sleep 1; echo slow-done'),
		say('done'),
	], [steer('Exploit it now', after=stored(ai_type='shell'), switch_mode='exploit')])


def test_remote_answer_switches_mode(remote_run):
	remote_run([say('What next?'), say('Exploiting.')],
	           [answer('stopped', 'exploit the login page', switch_mode='exploit')])


def test_remote_dismiss(remote_run):
	remote_run([say('Shall I go on?')], [answer('stopped', '__dismiss__')])


def test_remote_steer_during_stopped_prompt(remote_run):
	remote_run([say('What next?'), say('Looking at the API.')],
	           [steer('Look at the API instead', after=stored(ai_type='stopped', status='pending'))])


def test_remote_steer_during_permission_prompt(remote_run, lab):
	remote_run([
		_shell('ask', f'curl -s http://localhost:{lab.port}/ >/dev/null && echo reached'),
		say('done'),
	], [steer('Leave that host alone', after=stored(ai_type='permission', status='pending'))])


def _answer_in_store(mongo, context, value):
	"""A client answers the session's pending prompt while no run is live."""
	result = mongo.main.findings.update_one(
		{'_type': 'ai', '_context.session_id': context['session_id'], 'status': 'pending'},
		{'$set': {'status': 'answered', 'answer': value}})
	assert result.modified_count == 1


def test_remote_respawn_after_answer(remote_run, mongo):
	"""The prompt of an ended run is answered later; a run with an empty prompt goes on from it."""
	remote_run([say('Shall I probe the login page?')], label='run_1')
	_answer_in_store(mongo, remote_run.context, 'yes, probe it')
	remote_run([_shell('resumed', 'echo resumed-work'), say('done')], label='run_2_empty_prompt', prompt=None)


def test_remote_respawn_with_new_message(remote_run):
	"""A new message to an ended run supersedes its pending prompt."""
	remote_run([say('Shall I probe the login page?')], label='run_1')
	remote_run([say('Sure.')], label='run_2_new_message', prompt='look at the admin page instead')


def test_remote_respawn_after_permission_answer(remote_run, mongo, lab):
	"""A permission prompt answered after the run ended: what the respawned run does with it."""
	remote_run([_shell('ask', f'curl -s http://localhost:{lab.port}/ >/dev/null && echo reached')], label='run_1')
	_answer_in_store(mongo, remote_run.context, 'allow')
	remote_run([_shell('again', f'curl -s http://localhost:{lab.port}/ >/dev/null && echo reached'), say('done')],
	           label='run_2_empty_prompt', prompt=None)


def test_remote_respawn_of_completed_turn(scenario, remote_run):
	"""The same delivery (celery_id) run twice: the second finds the turn completed and does nothing."""
	context = {**remote_run.context, 'celery_id': 'delivery-1'}
	remote_run([say('All good.')], label='run_1', context=context)
	remote_run([], label='run_2_redelivery', context=context)


# ---------------------------------------------------------------------------
# Local resume (--resume): the session picker and the end-of-turn menu are scripted
# ---------------------------------------------------------------------------

@pytest.fixture
def local_frontend():
	"""Script the two terminal menus of a local --resume run: the session picker (picks the
	session of ``folder``) and the end-of-turn prompt (returns ``answers`` in turn, then exits)."""
	def install(folder, answers):
		answers = list(answers)

		def pick(sessions):
			[session] = [s for s in sessions if s['folder'] == str(folder)]
			return session

		def prompt_user(history, **kwargs):
			return {'answer': answers.pop(0)} if answers else None

		return mock.patch('secator.ai.interactivity.show_session_picker', lambda sessions: pick(sessions)), \
			mock.patch('secator.ai.interactivity.prompt_user', prompt_user)
	return install


@pytest.mark.parametrize('source', ['store', 'history_file'])
def test_local_resume(scenario, local_frontend, source):
	"""--resume of a finished local session: from the store docs, or from history.json alone
	(a session without report files)."""
	first = scenario.run([_shell('first', 'echo first-run-output'), say('First run finished.')], label='run_1')
	if source == 'history_file':
		for path in first.folder.glob('report*.json'):
			path.unlink()
	picker, menu = local_frontend(first.folder, ['and now the follow-up question'])
	with picker, menu:
		scenario.run([_shell('second', 'echo second-run-output'), say('Second run finished.')], label='run_2_resume',
		             resume=True, interactive='local', prompt='ignored on resume')
	scenario.check()


# ---------------------------------------------------------------------------
# Web pages, runner history and plugin tools
# ---------------------------------------------------------------------------

WEB = 'http://docs.lab.example'
GUIDE = (b'<html><head><title>Lab  guide</title><script>var hidden = 1;</script></head>'
         b'<body><h1>Guide</h1><p>Step one.</p><p>Step two.</p></body></html>')


@pytest.fixture
def web(monkeypatch):
	"""The pages fetch_url can reach: a redirect to an HTML page, and an image."""
	from secator.config import CONFIG
	monkeypatch.setattr(CONFIG.addons.ai, 'fetch_url_ssrf_protection', False)
	monkeypatch.setattr(CONFIG.addons.ai, 'web_proxy_url', '')
	fake = FakeWeb({
		f'{WEB}/start': (302, {'Location': '/guide'}, b''),
		f'{WEB}/guide': (200, {'Content-Type': 'text/html; charset=utf-8'}, GUIDE),
		f'{WEB}/logo.png': (200, {'Content-Type': 'image/png'}, b'\x89PNG'),
	})
	with fake.installed():
		yield fake


def test_fetch_url(scenario, lab, web):
	"""fetch_url: a page behind one redirect, a body that is not text, a scheme that is not http(s)."""
	run = scenario.run([
		tools(call('fetch_url', id='page', url=f'{WEB}/start')),
		tools(call('fetch_url', id='image', url=f'{WEB}/logo.png')),
		tools(call('fetch_url', id='file', url='file:///etc/hostname')),
		say('done'),
	])
	scenario.golden.add('tool_results', tool_rows(run, lab, 'page', 'image', 'file'))
	scenario.golden.add('web_requests', web.requested)
	scenario.check()


def _probe(lab):
	return tools(call('run_task', id='t1', name='httpx', targets=[lab.url], description='Probe the lab'))


def _task_runner_id(scenario):
	"""The runner id on the card of the task the run started."""
	[card] = stored_ai(scenario.context(), 'task')
	return card['extra_data']['runner_id']


def test_list_runners(scenario, lab):
	"""list_runners after one task: every type, tasks only, tasks with children, an unparseable window."""
	run = scenario.run([
		_probe(lab),
		tools(call('list_runners', id='all')),
		tools(call('list_runners', id='tasks', runner_type='task')),
		tools(call('list_runners', id='children', runner_type='task', include_children=True)),
		tools(call('list_runners', id='bad_since', since='a while ago')),
		say('done'),
	])
	scenario.golden.add('tool_results', tool_rows(run, lab, 'all', 'tasks', 'children', 'bad_since'))
	scenario.check()


def test_get_runner(scenario, lab):
	"""get_runner on the task the run started (by id, then with its type), and on an unknown id."""
	run = scenario.run([
		_probe(lab),
		lambda req: tools(call('get_runner', id='get', runner_id=_task_runner_id(scenario))),
		lambda req: tools(call('get_runner', id='get_typed', runner_id=_task_runner_id(scenario), runner_type='task')),
		tools(call('get_runner', id='unknown', runner_id='no-such-runner')),
		say('done'),
	])
	scenario.golden.add('tool_results', tool_rows(run, lab, 'get', 'get_typed', 'unknown'))
	scenario.check()


def test_stop_runner(scenario, lab):
	"""stop_runner in a run nobody can answer: an unknown id, the ai run itself, a finished task."""
	def own_id(req):
		[prompt] = stored_ai(scenario.context(), 'prompt')
		return tools(call('stop_runner', id='own', runner_id=prompt['_context']['task_id'], reason='Stop everything'))

	run = scenario.run([
		_probe(lab),
		tools(call('stop_runner', id='unknown', runner_id='no-such-runner', reason='Not needed')),
		own_id,
		lambda req: tools(call('stop_runner', id='finished', runner_id=_task_runner_id(scenario), reason='Too slow')),
		say('done'),
	])
	scenario.golden.add('tool_results', tool_rows(run, lab, 'unknown', 'own', 'finished'))
	scenario.check()


@pytest.fixture
def plugin_tool():
	"""A tool registered the way a plugin does it, taken out of the registry afterwards."""
	from secator.ai.tools import register_ai_tool
	tool = register_ai_tool(LabProbe)
	assert tool is not None
	yield tool
	unregister_ai_tool(tool)


def test_plugin_tool(scenario, lab, plugin_tool):
	"""A plugin tool enabled with extra_tools: its own items, and a task it runs through run_task_from_tool."""
	run = scenario.run([
		tools(call('lab_probe', id='probe', target=lab.url, note='first look')),
		say('done'),
	], extra_tools=[plugin_tool.name])
	scenario.golden.add('tool_results', tool_rows(run, lab, 'probe'))
	scenario.check()


# ---------------------------------------------------------------------------
# Mode, repeated answers, placeholders across runs, provider errors
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('how', ['cue', 'intent_model'])
def test_mode_follows_the_prompt(scenario, model, how):
	"""No mode given: a plain request is settled by its words, a vague one by the intent model (a billed side call)."""
	model.side_reply = lambda request: 'scan'
	scenario.run([say('On it.')], mode='', prompt='scan the lab' if how == 'cue' else 'take care of the lab')
	scenario.check()


def test_mode_alias(scenario):
	"""``attack`` is the earlier name of the scan mode."""
	scenario.run([say('On it.')], mode='attack')
	scenario.check()


def test_remote_same_answer_three_times(remote_run):
	"""The same answer to three prompts in a row, with no tool run between: the run ends."""
	remote_run([say('What next?')] * 3, [answer('stopped', 'go on')] * 3)


def test_remote_respawn_keeps_placeholders(remote_run, mongo, lab):
	"""A placeholder made in one run still stands for its value in the next run of the session."""
	def reuse(req):
		placeholder = req.find(r'\[SECRET:[0-9a-f]{12}\]')
		assert placeholder, req.text()
		return _shell('reuse', f'echo {placeholder}')

	remote_run([_shell('leak', f'curl -s {lab.url}/leak'), say('Found a key. Shall I use it?')], label='run_1',
	           sensitive=True)
	_answer_in_store(mongo, remote_run.context, 'yes, print it')
	remote_run([reuse, say('done')], label='run_2_empty_prompt', prompt=None, sensitive=True)


def test_provider_rejects_the_key(scenario):
	import litellm
	rejected = _raises(lambda: litellm.AuthenticationError('invalid api key', llm_provider='openai', model='scripted'))
	scenario.run([rejected], unbilled=1, check_log=False)
	scenario.check()
