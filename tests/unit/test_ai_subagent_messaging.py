"""A parent agent messages its running subagents: the channel, the subagent's front end, the tool, the wake."""
import threading
import time
from unittest import mock

import pytest

from secator.definitions import ADDONS_ENABLED

if not ADDONS_ENABLED['ai']:
	pytest.skip('ai addon not installed', allow_module_level=True)

from secator.ai.agent import State
from secator.ai.interactivity import ParentChannel, Subagent
from secator.ai.mode import build_tool_schemas
from secator.ai.tools import base, subagent
from secator.ai.tools.base import ActionContext, Call
from secator.ai.tools.jobs import Jobs
from secator.ai.tools.pipeline import dispatch
from secator.output_types import Ai, Error
from tests.unit.test_ai_actions import _children
from tests.unit.test_ai_agent import make_run, pauses, started, step  # noqa: F401
from tests.unit.test_ai_jobs import Slow, slow  # noqa: F401
from tests.unit.test_ai_pipeline import register, run, tool_call  # noqa: F401


def _message(ctx, **args):
	"""The items of one message_subagent call and its model-facing result."""
	call = Call('message_subagent', args, id='m1')
	items = list(dispatch(call, ctx))
	return items, base.lookup('message_subagent').empty_result(call)


def _child(channel, tmp_path):
	"""A subagent run listening to ``channel``."""
	return make_run(tmp_path, frontend=Subagent(channel), subagent=True, mode='scan')


class TestMessageSubagent:

	def test_delivers_to_a_running_subagent(self):
		channel = ParentChannel()
		ctx = ActionContext(targets=['t'], model='m', subagents={'sa-1a2b3c4d': channel})
		items, result = _message(ctx, subagent_id='sa-1a2b3c4d', text='Focus on /admin')
		assert channel.inbox == ['Focus on /admin']
		assert not items
		assert result == 'Delivered to sa-1a2b3c4d: it reads it at its next turn.'

	@pytest.mark.parametrize('subagents, args, error', [
		({}, {'subagent_id': 'sa-00000000', 'text': 'x'}, 'is not one of your subagents'),
		({'sa-1': ParentChannel()}, {'subagent_id': 'sa-1', 'text': '  '}, 'Empty message'),
	])
	def test_refused(self, subagents, args, error):
		ctx = ActionContext(targets=['t'], model='m', subagents=subagents)
		items, _ = _message(ctx, **args)
		assert isinstance(items[0], Error) and error in items[0].message
		assert all(not channel.inbox for channel in subagents.values())

	def test_resumes_a_finished_subagent(self):
		"""A message to a finished subagent wakes it: a run_subagent resume job on its saved session."""
		ctx = ActionContext(targets=['t'], model='m', subagents={'sa-1a2b3c4d': ParentChannel(ended=True)})
		ctx.subagent_session_ids = {'sa-1a2b3c4d': 'full-session-id'}
		submitted = []
		ctx.jobs = mock.MagicMock()
		ctx.jobs.submit = lambda call, c: (submitted.append(call), iter([]))[1]
		_message(ctx, subagent_id='sa-1a2b3c4d', text='now check /admin')
		assert len(submitted) == 1 and submitted[0].name == 'run_subagent'
		state = submitted[0].state
		assert state['session'] == 'full-session-id' and state['id'] == 'sa-1a2b3c4d'
		assert state['resume_prompt'] == '[Message from your parent agent]: now check /admin'

	def test_resume_keeps_what_was_approved_at_spawn(self):
		"""A resumed subagent keeps the rules the user approved when it was spawned; new asks go to its parent."""
		from secator.ai.guardrails import Rule
		ctx = ActionContext(targets=['t'], model='m', subagents={'sa-1a2b3c4d': ParentChannel(ended=True)})
		ctx.subagent_session_ids = {'sa-1a2b3c4d': 'full-session-id'}
		ctx.subagent_grants = {'sa-1a2b3c4d': [Rule('target', 'app.example.com')]}
		submitted = []
		ctx.jobs = mock.MagicMock()
		ctx.jobs.submit = lambda call, c: (submitted.append(call), iter([]))[1]
		_message(ctx, subagent_id='sa-1a2b3c4d', text='now check the new host')
		assert submitted[0].state['granted'] == [Rule('target', 'app.example.com')]

	def test_a_subagent_has_no_tool_to_message(self):
		names = {s['function']['name'] for s in build_tool_schemas('scan', backend=Subagent(ParentChannel()))}
		assert 'message_subagent' in names
		names = {s['function']['name'] for s in build_tool_schemas(
			'scan', is_subagent=True, backend=Subagent(ParentChannel()))}
		assert not names & {'message_subagent', 'run_subagent'}


class TestSpawnRegisters:

	def test_the_child_gets_a_channel_its_parent_keeps_under_its_id(self):
		ctx = ActionContext(targets=['t'], model='m', session_id='p', context={'session_id': 'p'},
		                    budget=mock.MagicMock(limit=5))
		call = Call('run_subagent', {'objective': 'o', 'targets': ['t'], 'description': 'Check t'}, id='c1')
		with _children() as task_cls:
			items = list(dispatch(call, ctx))
		run_opts = task_cls.call_args.kwargs['run_opts']
		[(subagent_id, channel)] = ctx.subagents.items()
		assert subagent_id == f"sa-{call.state['session'][:8]}" and run_opts['parent_channel'] is channel
		assert channel.ended  # the child ran to its end
		assert run_opts['sync'] is True   # in process, whatever the parent's own dispatch: the channel is live
		card = next(i for i in items if isinstance(i, Ai) and i.ai_type == 'task')
		assert card.extra_data['subagent_id'] == subagent_id and 'parent_channel' not in card.extra_data['opts']
		assert subagent.RunSubagent().label(call) == f'subagent {subagent_id}'

	def test_handback_counts_the_messages_it_never_read(self):
		channel = ParentChannel(inbox=['a', 'b', 'c'], read=1)
		*_, handback = subagent.RunSubagent()._handback(iter([]), 's', {}, channel)
		assert handback.content.endswith('2 message(s) from you arrived after it finished and were not read.')
		*_, handback = subagent.RunSubagent()._handback(iter([]), 's', {}, ParentChannel(inbox=['a'], read=1))
		assert 'not read' not in handback.content

	def test_resume_resolves_the_session_from_the_store_after_a_restart(self):
		"""With the in-memory map gone (e.g. an AI pod restart), the saved session is found in the store by the
		sa- id's hex prefix, so a message still resumes the subagent."""
		ctx = ActionContext(targets=['t'], model='m', subagents={})   # no live channel: restarted
		engine = mock.MagicMock()
		engine.search.return_value = [{'_context': {'session_id': '1a2b3c4d-full-uuid'}}]
		ctx.get_query_engine = lambda: engine
		submitted = []
		ctx.jobs = mock.MagicMock()
		ctx.jobs.submit = lambda call, c: (submitted.append(call), iter([]))[1]
		_message(ctx, subagent_id='sa-1a2b3c4d', text='continue')
		assert engine.search.call_args[0][0]['_context.session_id'] == {'$regex': '^1a2b3c4d'}
		assert len(submitted) == 1 and submitted[0].state['session'] == '1a2b3c4d-full-uuid'

	def test_the_handback_closes_the_channel(self):
		channel = ParentChannel()
		handback = subagent.RunSubagent()._handback(iter([]), 's', {}, channel)
		next(handback)   # the handback marks the channel ended: a later message resumes, not delivers unread
		assert channel.ended is True


class TestSubagentReads:

	def test_messages_are_read_at_the_next_turn_as_from_the_parent(self, tmp_path):
		channel = ParentChannel()
		ctx = _child(channel, tmp_path)
		agent = started(ctx)
		channel.inbox.append('Skip port 8080')
		assert ctx.backend.steers()[0].text == 'Skip port 8080'
		assert ctx.backend.steers()   # reading does not take it: only a turn that adds it does
		step(agent, State.PREPARE)
		assert ctx.history.messages[-1]['content'] == '[Message from your parent agent]: Skip port 8080'
		assert channel.read == 1 and ctx.backend.steers() == []
		[doc] = [d for d in ctx.get_query_engine().docs if d['ai_type'] == 'steer']
		assert (doc['status'], doc['content'], doc['extra_data']) == ('consumed', 'Skip port 8080', {'from': 'parent'})

	def test_a_message_is_shown_with_its_sensitive_values(self, tmp_path):
		channel = ParentChannel()
		ctx = _child(channel, tmp_path)
		ctx.encryptor = mock.MagicMock(decrypt=lambda text: text.replace('[HOST:ab]', 'db.lan'), encrypt=lambda text: text)
		agent = started(ctx)
		channel.inbox.append('Skip [HOST:ab]')
		step(agent, State.PREPARE)
		[doc] = [d for d in ctx.get_query_engine().docs if d['ai_type'] == 'steer']
		assert doc['content'] == 'Skip db.lan' and ctx.history.messages[-1]['content'].endswith('Skip [HOST:ab]')

	def test_a_subagent_waiting_on_its_jobs_wakes_for_a_message(self, tmp_path, slow):  # noqa: F811
		channel = ParentChannel()
		ctx = _child(channel, tmp_path)
		agent = started(ctx)
		ctx.tools = set(base.TOOLS_BY_NAME)
		run([tool_call('c1', 'slow_test', {'background': True})], ctx)
		assert step(agent, State.SETTLE)[1] is State.WAIT
		before = len(ctx.history.messages)
		threading.Timer(0.1, channel.inbox.append, ['new context']).start()
		with mock.patch('secator.ai.interactivity.pause', lambda seconds, aborted: time.sleep(0.05)):
			assert step(agent, State.WAIT)[1] is State.PREPARE
		assert len(ctx.history.messages) == before   # no job ended: no "job ended" message
		assert ctx.jobs.jobs['bg-1'].running
		step(agent, State.PREPARE)
		assert ctx.history.messages[-1]['content'].endswith('new context')


class TestWait:

	def test_wakes_on_its_predicate_and_says_whether_a_job_ended(self):
		jobs = Jobs()
		running = mock.MagicMock(running=True, seen=False, announced=False)
		jobs.jobs = {'bg-1': running}
		assert jobs.wait(lambda seconds: pytest.fail('no wait: woken'), wake=lambda: True) is False
		running.running = False
		# wait() reports that ended jobs are due for a wake; announce() then marks them so they
		# stop taking the turn (the wake and the marking are two steps on the combined branch).
		assert jobs.wait(lambda seconds: None) is True
		jobs.announce()
		assert running.announced
