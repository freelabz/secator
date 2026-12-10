"""A parent agent messages its running subagents through the store: the message is a pending ``steer`` doc of the
subagent's session, which the subagent's front end reads like a remote client's."""
import threading
import time
from unittest import mock

import pytest

from secator.definitions import ADDONS_ENABLED

if not ADDONS_ENABLED['ai']:
	pytest.skip('ai addon not installed', allow_module_level=True)

from secator.ai.agent import State
from secator.ai.interactivity import Subagent
from secator.ai.mode import build_tool_schemas
from secator.ai.tools import base, subagent
from secator.ai.tools.base import ActionContext, Call
from secator.ai.tools.jobs import Jobs
from secator.ai.tools.pipeline import dispatch
from secator.ai.tools.runners import _is_heavy_runner
from secator.output_types import Ai, Error
from tests.unit.test_ai_actions import _children
from tests.unit.test_ai_agent import make_run, pauses, started, step  # noqa: F401
from tests.unit.test_ai_jobs import Slow, slow  # noqa: F401
from tests.unit.test_ai_pipeline import register, run, tool_call  # noqa: F401
from tests.unit.test_ai_session import FakeStore

SA, CHILD = 'sa-1a2b3c4d', '1a2b3c4d-child'


def _message(ctx, **args):
	"""The items of one message_subagent call and its model-facing result."""
	call = Call('message_subagent', args, id='m1')
	items = list(dispatch(call, ctx))
	return items, base.lookup('message_subagent').empty_result(call)


def _steer(text, session=CHILD, status='pending', uuid=None, **extra):
	return {'_type': 'ai', 'ai_type': 'steer', 'status': status, 'content': text, '_uuid': uuid or f'u-{text}',
	        '_timestamp': time.time(), '_context': {'session_id': session}, 'extra_data': extra}


def _child(tmp_path, store):
	"""A subagent run of session CHILD over ``store``, reading it at every call."""
	frontend = Subagent()
	frontend.poll_interval = 0
	return make_run(tmp_path, frontend=frontend, subagent=True, mode='scan', session_id=CHILD, _query_engine=store)


class TestMessageSubagent:

	def test_writes_a_pending_steer_of_the_subagent_session(self):
		ctx = ActionContext(targets=['t'], model='m', session_id='p', context={'session_id': 'p'},
		                    subagents={SA: {'session': CHILD, 'ended': False}})
		items, result = _message(ctx, subagent_id=SA, text='Focus on /admin')
		[doc] = [i for i in items if isinstance(i, Ai)]
		assert (doc.ai_type, doc.status, doc.content) == ('steer', 'pending', 'Focus on /admin')
		assert doc.extra_data == {'from': 'parent', 'subagent_id': SA}
		assert doc._context['session_id'] == CHILD and doc._context['subagent']   # stored, shown in its view
		assert result == f'Delivered to {SA}: it reads it at its next turn.'

	@pytest.mark.parametrize('subagents, args, error', [
		({}, {'subagent_id': 'sa-00000000', 'text': 'x'}, 'is not one of your subagents'),
		({'sa-1': {'session': 's', 'ended': True}}, {'subagent_id': 'sa-1', 'text': 'x'}, 'finished: it reads no more'),
		({'sa-1': {'session': 's', 'ended': False}}, {'subagent_id': 'sa-1', 'text': '  '}, 'Empty message'),
	])
	def test_refused(self, subagents, args, error):
		ctx = ActionContext(targets=['t'], model='m', subagents=subagents)
		items, _ = _message(ctx, **args)
		assert isinstance(items[0], Error) and error in items[0].message
		assert not [i for i in items if isinstance(i, Ai)]

	def test_a_subagent_has_no_tool_to_message(self):
		names = {s['function']['name'] for s in build_tool_schemas('scan', backend=Subagent())}
		assert 'message_subagent' in names
		names = {s['function']['name'] for s in build_tool_schemas('scan', is_subagent=True, backend=Subagent())}
		assert not names & {'message_subagent', 'run_subagent'}


class TestSpawn:

	def test_a_subagent_is_dispatched_like_heavy_work(self):
		assert _is_heavy_runner('task', 'ai') is True

	def test_its_parent_keeps_its_session_under_its_id(self):
		ctx = ActionContext(targets=['t'], model='m', session_id='p', context={'session_id': 'p'},
		                    budget=mock.MagicMock(limit=5), _query_engine=FakeStore())
		call = Call('run_subagent', {'objective': 'o', 'targets': ['t'], 'description': 'Check t'}, id='c1')
		with _children() as task_cls:
			items = list(dispatch(call, ctx))
		run_opts = task_cls.call_args.kwargs['run_opts']
		[(subagent_id, entry)] = ctx.subagents.items()
		assert subagent_id == f"sa-{call.state['session'][:8]}" and entry == {'session': call.state['session'], 'ended': True}
		assert 'parent_channel' not in run_opts and run_opts['subagent'] is True
		card = next(i for i in items if isinstance(i, Ai) and i.ai_type == 'task')
		assert card.extra_data['subagent_id'] == subagent_id
		assert subagent.RunSubagent().label(call) == f'subagent {subagent_id}'

	def test_handback_counts_the_messages_it_never_read(self):
		parent = {'from': 'parent'}
		store = FakeStore([_steer('a', **parent), _steer('b', **parent), _steer('c', status='consumed', **parent),
		                   _steer('d', session='other', **parent)])
		ctx = ActionContext(targets=['t'], model='m', _query_engine=store)
		entry = {'session': CHILD, 'ended': False}
		*_, handback = subagent.RunSubagent()._handback(iter([]), 's', {}, unread=lambda: subagent._close(ctx, entry))
		assert handback.content.endswith('2 message(s) from you arrived after it finished and were not read.')
		assert entry['ended'] and [d['status'] for d in store.docs] == ['unread', 'unread', 'consumed', 'pending']
		*_, handback = subagent.RunSubagent()._handback(iter([]), 's', {})
		assert 'not read' not in handback.content


class TestSubagentReads:

	def test_only_its_parent_messages_of_its_session_are_read(self, tmp_path):
		store = FakeStore([_steer('mine', **{'from': 'parent'}), _steer('user', uuid='u2'),
		                   _steer('theirs', session='other', **{'from': 'parent'})])
		ctx = _child(tmp_path, store)
		assert [s.text for s in ctx.backend.steers()] == ['mine']

	def test_read_at_the_next_turn_as_from_the_parent(self, tmp_path):
		store = FakeStore()
		ctx = _child(tmp_path, store)
		agent = started(ctx)
		store.docs.append(_steer('Skip port 8080', **{'from': 'parent'}))
		assert ctx.backend.steers()[0].text == 'Skip port 8080'
		step(agent, State.PREPARE)
		assert ctx.history.messages[-1]['content'] == '[Message from your parent agent]: Skip port 8080'
		assert ctx.backend.steers() == []
		[doc] = [d for d in store.docs if d['_uuid'] == 'u-Skip port 8080']
		assert doc['status'] == 'consumed' and doc['message']['content'].endswith('Skip port 8080')

	def test_the_store_is_read_at_most_every_poll_interval(self, tmp_path):
		store = FakeStore()
		ctx = _child(tmp_path, store)
		ctx.backend.poll_interval = 60
		assert ctx.backend.steers() == []
		store.docs.append(_steer('later', **{'from': 'parent'}))
		assert ctx.backend.steers() == [] and len([op for op in store.ops if op[0] == 'search']) == 1

	def test_a_subagent_waiting_on_its_jobs_wakes_for_a_message(self, tmp_path, slow):  # noqa: F811
		store = FakeStore()
		ctx = _child(tmp_path, store)
		agent = started(ctx)
		ctx.tools = set(base.TOOLS_BY_NAME)
		run([tool_call('c1', 'slow_test', {'background': True})], ctx)
		assert step(agent, State.SETTLE)[1] is State.WAIT
		before = len(ctx.history.messages)
		threading.Timer(0.1, store.docs.append, [_steer('new context', **{'from': 'parent'})]).start()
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
		assert jobs.wait(lambda seconds: None) is True and running.announced
