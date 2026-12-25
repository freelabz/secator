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


SA = 'sa-1a2b3c4d'


def _message(ctx, **args):
	"""The items of one message_subagent call, and its model-facing result when it has none."""
	call = Call('message_subagent', args, id='m1')
	items = list(dispatch(call, ctx))
	return items, None if items else base.lookup('message_subagent').empty_result(call)


def _handle(channel=None, granted=()):
	return subagent.SubagentHandle(SA, '1a2b3c4d-full-uuid', 'scan', list(granted), channel)


def _child(channel, tmp_path):
	"""A subagent run listening to ``channel``."""
	return make_run(tmp_path, frontend=Subagent(channel), subagent=True, mode='scan')


class _Store:
	"""A store holding ``docs``; records the queries it is asked."""

	def __init__(self, docs=()):
		self.docs, self.queries = list(docs), []

	def search(self, query, limit=None):
		self.queries.append(query)
		return self.docs[:limit]


def _resume(ctx, text):
	"""Run one message_subagent call through a batch, as the agent does, and wait for the job it starts."""
	ctx.jobs, ctx.tools = Jobs(), set(base.TOOLS_BY_NAME)
	ctx.budget = mock.MagicMock(limit=5)
	with _children() as task_cls:
		items, _ = run([tool_call('m1', 'message_subagent', {'subagent_id': SA, 'text': text})], ctx)
		for job in ctx.jobs.jobs.values():
			job.thread.join(5)
	return items, task_cls


class TestMessageSubagent:

	def test_delivers_to_a_running_subagent(self):
		channel = ParentChannel()
		ctx = ActionContext(targets=['t'], model='m', subagents={SA: _handle(channel)})
		items, result = _message(ctx, subagent_id=SA, text='Focus on /admin')
		assert channel.inbox == ['Focus on /admin']
		assert not items
		assert result == f'Delivered to {SA}: it reads it at its next turn.'

	@pytest.mark.parametrize('running, args, error', [
		(False, {'subagent_id': 'sa-00000000', 'text': 'x'}, "'sa-00000000' is not one of your subagents"),
		(True, {'subagent_id': SA, 'text': '  '}, 'Empty message'),
		(False, {'subagent_id': SA, 'request_id': 'r-1', 'decision': 'allow'}, f'{SA} finished: it no longer waits'),
		(True, {'subagent_id': SA, 'request_id': 'r-9', 'decision': 'allow'}, 'has no pending permission request'),
	])
	def test_refused(self, running, args, error):
		channel = ParentChannel(ended=not running)
		ctx = ActionContext(targets=['t'], model='m', subagents={SA: _handle(channel)})
		ctx.get_query_engine = lambda: _Store()
		items, _ = _message(ctx, **args)
		assert isinstance(items[0], Error) and error in items[0].message
		assert not channel.inbox

	def test_a_message_that_comes_after_the_end_is_refused_not_lost(self):
		"""The subagent ends between the admission of the message and its delivery: it is told, not dropped."""
		channel = ParentChannel()
		ctx = ActionContext(targets=['t'], model='m', subagents={SA: _handle(channel)})
		call = Call('message_subagent', {'subagent_id': SA, 'text': 'late'}, id='m1')
		tool = base.lookup('message_subagent')
		assert list(tool.preflight(call, ctx)) == []
		channel.close()
		with pytest.raises(base.ToolError, match='finished before your message reached it'):
			list(tool.run(call, ctx))
		assert channel.inbox == []

	def test_resumes_a_finished_subagent_on_its_session_with_what_was_approved_at_spawn(self):
		"""A message to a finished subagent wakes it as a background job: its session, the message as its next turn
		from its parent, and the rules the user approved at its spawn."""
		from secator.ai.guardrails import Rule
		handle = _handle(ParentChannel(ended=True), granted=[Rule('target', 'app.example.com')])
		ctx = ActionContext(targets=['t'], model='m', session_id='p', context={'session_id': 'p'}, subagents={SA: handle})
		items, task_cls = _resume(ctx, 'now check /admin')
		[started] = [i for i in items if isinstance(i, Ai) and i.ai_type == 'background_job']
		assert started.extra_data['tool'] == 'message_subagent' and f'subagent {SA}' in started.content
		kwargs = task_cls.call_args.kwargs
		assert kwargs['run_opts']['prompt'] == f'{Subagent.steer_prefix}now check /admin'
		assert kwargs['context']['session_id'] == handle.session
		assert kwargs['context']['ai_subagent_granted_allow'] == [Rule('target', 'app.example.com')]
		assert handle.channel.ended and ctx.subagents == {SA: handle}

	def test_resumes_a_subagent_spawned_before_a_restart_from_its_card(self):
		"""With nothing in memory (a new process), the subagent is found from its card in the parent's session."""
		card = {'_type': 'ai', 'ai_type': 'task', 'extra_data': {
			'subagent_id': SA, 'subagent_session_id': '1a2b3c4d-full-uuid', 'opts': {'mode': 'exploit'},
			'subagent_granted': [['shell', 'curl']]}}
		store = _Store([card])
		ctx = ActionContext(targets=['t'], model='m', session_id='p', context={'session_id': 'p'})
		ctx.get_query_engine = lambda: store
		_, task_cls = _resume(ctx, 'continue')
		assert store.queries[0] == {'_type': 'ai', '_context.session_id': 'p', 'extra_data.subagent_id': SA}
		handle = ctx.subagents[SA]
		assert (handle.session, handle.mode, handle.granted) == ('1a2b3c4d-full-uuid', 'exploit', [('shell', 'curl')])
		assert task_cls.call_args.kwargs['run_opts']['mode'] == 'exploit'

	def test_a_finished_subagent_cannot_be_resumed_without_background_jobs(self):
		ctx = ActionContext(targets=['t'], model='m', subagents={SA: _handle(ParentChannel(ended=True))})
		items, _ = _message(ctx, subagent_id=SA, text='more')
		assert 'cannot be resumed here' in items[0].message

	def test_a_subagent_has_no_tool_to_message(self):
		names = {s['function']['name'] for s in build_tool_schemas('scan', backend=Subagent(ParentChannel()))}
		assert 'message_subagent' in names
		names = {s['function']['name'] for s in build_tool_schemas(
			'scan', is_subagent=True, backend=Subagent(ParentChannel()))}
		assert not names & {'message_subagent', 'run_subagent'}


class TestSpawnRegisters:

	def test_the_child_hears_on_a_channel_its_parent_keeps_under_its_id(self):
		ctx = ActionContext(targets=['t'], model='m', api_key='k', session_id='p', context={'session_id': 'p'},
		                    budget=mock.MagicMock(limit=5))
		call = Call('run_subagent', {'objective': 'o', 'targets': ['t'], 'description': 'Check t'}, id='c1')
		live = []
		with _children() as task_cls:
			task_cls.return_value.__iter__.side_effect = lambda: (live.append(dict(ParentChannel.live)), iter([]))[1]
			items = list(dispatch(call, ctx))
		run_opts = task_cls.call_args.kwargs['run_opts']
		[(subagent_id, handle)] = ctx.subagents.items()
		assert handle is call.state and subagent_id == f'sa-{handle.session[:8]}'
		assert live == [{handle.session: handle.channel}]   # open while the child ran, by its session
		assert handle.channel.ended and handle.session not in ParentChannel.live
		assert run_opts['sync'] is True   # in process, whatever the parent's own dispatch: the channel is live
		card = next(i for i in items if isinstance(i, Ai) and i.ai_type == 'task')
		assert card.extra_data['subagent_id'] == subagent_id
		assert run_opts['api_key'] == 'k' and not {'api_key', 'sync'} & set(card.extra_data['opts'])
		assert subagent.RunSubagent().label(call) == f'subagent {subagent_id}'

	def test_handback_counts_the_messages_it_never_read(self):
		channel = ParentChannel(inbox=['a', 'b', 'c'], read=1)
		*_, handback = subagent._handback(iter([]), 's', {}, channel)
		assert handback.content.endswith('2 message(s) from you arrived after it finished and were not read.')
		*_, handback = subagent._handback(iter([]), 's', {}, ParentChannel(inbox=['a'], read=1))
		assert 'not read' not in handback.content

	def test_the_handback_closes_the_channel(self):
		channel = ParentChannel()
		handback = subagent._handback(iter([]), 's', {}, channel)
		next(handback)   # the handback marks the channel ended: a later message resumes, not delivers unread
		assert channel.ended is True and channel.post('late') is False and channel.inbox == []


class TestParentChannel:

	def test_requests_filed_from_many_threads_get_distinct_ids(self):
		channel = ParentChannel()
		threads = [threading.Thread(target=lambda: [channel.request(mock.MagicMock()) for _ in range(50)])
		           for _ in range(8)]
		for thread in threads:
			thread.start()
		for thread in threads:
			thread.join()
		assert len({request.id for request in channel.requests}) == 400

	def test_a_message_and_its_answer_go_together(self):
		from secator.ai.interactivity import Answer
		channel = ParentChannel()
		request = channel.request(mock.MagicMock())
		assert channel.pending() == [request]
		assert channel.post('use port 8443', request, Answer('allow'))
		assert channel.unread() == ['use port 8443'] and request.answer.text == 'allow' and channel.pending() == []
		channel.mark_read()
		assert channel.unread() == [] and channel.close() == 0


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
