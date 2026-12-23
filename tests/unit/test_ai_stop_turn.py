"""Stopping a turn from the front end: the agent stops at its next step, the tool calls still running are answered."""
import json
import time
from unittest import mock

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

if ADDONS_ENABLED['ai']:
	from secator.ai import agent as agent_module
	from secator.ai.agent import State
	from secator.ai.interactivity import Frontend
	from secator.ai.llm import Reply, call_llm
	from secator.config import CONFIG
	from secator.ai.tools.base import Call
	from secator.ai.tools.pipeline import STOPPED_BY_USER, Outcome
	from secator.output_types import Warning
	from tests.unit.test_ai_agent import (  # noqa: F401 - llm and pauses are fixtures
		MODEL, USAGE, Script, batch, llm, make_run, notices, pauses, result, started, step, tool_call)
	from tests.unit.test_ai_pipeline import Echo, Silent, context, register, run, tool_call as pipeline_call  # noqa: F401

	class Stoppable(Frontend):
		"""A front end the user stops the turn from once ``when()`` is true."""
		interruptible = True

		def __init__(self, when=lambda: True):
			self.when, self.taken = when, 0

		def interrupted(self, clear=False):
			stopped = self.taken == 0 and self.when()
			if stopped and clear:
				self.taken += 1
			return stopped

	class StoppingScript(Script):
		def __init__(self, **kwargs):
			super().__init__(**kwargs)
			self.stop = True

		def interrupted(self, clear=False):
			stopped = self.stop
			if clear:
				self.stop = False
			return stopped


class TestAgent:

	def test_a_stop_before_the_model_call_ends_the_turn(self, tmp_path):
		frontend = StoppingScript()
		run = make_run(tmp_path, frontend, announced=True)
		run.history.add_user('scan it')
		items, state = step(started(run), State.PREPARE)
		assert (state, notices(items), run.budget.used) == (State.SETTLE, [('Info', STOPPED_BY_USER)], 0)
		assert frontend.stop is False   # the request was taken

	def test_a_stop_during_the_tools_keeps_their_results_and_does_not_call_the_model_again(self, tmp_path, monkeypatch):
		frontend = StoppingScript()
		run = make_run(tmp_path, frontend, mode='scan', announced=True)
		agent = started(run)
		run.budget.used, run.calls = 1, [tool_call()]
		outcome = Outcome(results=[result(content='partial')], ran=[Call('run_shell')])
		monkeypatch.setattr(agent_module, 'execute', batch(outcome))
		items, state = step(agent, State.TOOLS)
		assert (state, notices(items)) == (State.SETTLE, [('Info', STOPPED_BY_USER)])
		last = run.history.messages[-1]   # the result is kept, and no message tells the model to go on
		assert (last['role'], last['content']) == ('tool', 'partial')

	def test_without_a_stop_the_turn_goes_on(self, tmp_path):
		run = make_run(tmp_path, Script(), announced=True)
		run.history.add_user('scan it')
		_, state = step(started(run), State.PREPARE)
		assert state is State.MODEL


class TestPipeline:

	def test_calls_after_the_stop_are_not_run(self, register):  # noqa: F811
		echo = register(Echo)
		with mock.patch.object(type(echo), 'run', side_effect=AssertionError('ran')):
			items, outcome = run([pipeline_call('c1', 'echo_test', {'text': 'hi'})], context(backend=Stoppable()))
		assert [(r.call.id, json.loads(r.content)) for r in outcome.results] == [('c1', {'error': STOPPED_BY_USER})]

	def test_a_running_call_is_answered_and_its_children_stopped(self, register, monkeypatch):  # noqa: F811
		monkeypatch.setattr('secator.ai.tools.pipeline._POLL', 0.01)
		silent = register(Silent)
		child = mock.Mock(done=False, sync=True, context={'tool_call_id': 'c1'})
		child.stop_process.side_effect = lambda **kwargs: silent.release.set()
		backend = Stoppable(when=lambda: silent.started.is_set())
		started_at = time.monotonic()
		ctx = context(backend=backend, spawned_runners={'r1': child})
		items, outcome = run([pipeline_call('c1', 'silent_test', '{}')], ctx)
		assert time.monotonic() - started_at < 3   # a single call runs in the pool under a front end that can stop it
		assert [(type(i).__name__, i.message) for i in items if isinstance(i, Warning)] == [
			('Warning', f'silent_test: {STOPPED_BY_USER}')]
		assert STOPPED_BY_USER in outcome.results[0].content
		child.stop_process.assert_called_once()


class TestModelCall:

	def test_a_stop_is_read_before_any_model_call(self, tmp_path, llm):  # noqa: F811
		"""A fallback or an overflow calls the model again without going through prepare: the stop is read there too."""
		frontend = StoppingScript()
		run = make_run(tmp_path, frontend, announced=True)
		run.history.add_user('scan it')
		items, state = step(started(run), State.MODEL)
		assert (state, notices(items), llm.calls) == (State.SETTLE, [('Info', STOPPED_BY_USER)], [])

	@pytest.mark.parametrize('streams, enabled, expected', [
		(True, True, True), (True, False, False), (False, True, False)])
	def test_the_reply_is_streamed_to_a_front_end_that_shows_it(
			self, tmp_path, llm, monkeypatch, streams, enabled, expected):  # noqa: F811
		frontend = Script()
		frontend.streams, written = streams, []
		frontend.partial = written.append
		monkeypatch.setattr(CONFIG.addons.ai, 'stream', enabled)
		run = make_run(tmp_path, frontend, announced=True)
		run.history.add_user('hi')
		llm.replies = [Reply(content='hello', model=MODEL, usage=USAGE, stop='end')]
		step(started(run), State.MODEL)
		on_text = llm.calls[0].on_text
		assert (on_text is not None) is expected
		if expected:
			on_text('hel')
			assert written == ['hel']


MOCK = "a streamed reply from the mock model"


class TestStreaming:

	@pytest.fixture(autouse=True)
	def mock_model(self, monkeypatch):
		"""litellm answers every call with MOCK, streamed or not, without a network call."""
		import litellm
		real = litellm.completion
		monkeypatch.setattr(litellm, 'completion', lambda **kwargs: real(**kwargs, mock_response=MOCK))

	def test_a_streamed_reply_is_the_same_reply(self):
		"""``on_text`` sees the reply grow; the chunks are built into the reply a plain call returns."""
		seen = []
		reply = call_llm([{'role': 'user', 'content': 'hi'}], 'gpt-4o-mini', on_text=seen.append,
		                 api_key='sk-test', wait=lambda s: None)
		plain = call_llm([{'role': 'user', 'content': 'hi'}], 'gpt-4o-mini', api_key='sk-test', wait=lambda s: None)
		assert seen[0] == '' and seen[-1] == reply.content == plain.content == MOCK
		assert all(len(a) <= len(b) for a, b in zip(seen, seen[1:])) and len(seen) > 2
		assert reply.stop == 'end' and reply.usage['tokens'] > 0


class TestQueuedCalls:

	def test_a_call_waiting_for_a_worker_never_starts_once_the_turn_is_stopped(self, register, monkeypatch):  # noqa: F811
		monkeypatch.setattr('secator.ai.tools.pipeline._POLL', 0.01)
		silent = register(Silent)
		started_calls = []
		real_run = Silent.run

		def run_and_record(self, call, ctx):
			started_calls.append(call.id)
			yield from real_run(self, call, ctx)
		monkeypatch.setattr(Silent, 'run', run_and_record)
		backend = Stoppable(when=lambda: silent.started.is_set())
		ctx = context(backend=backend, max_workers=1)   # c2 waits for c1's worker
		items, outcome = run([pipeline_call('c1', 'silent_test', '{}'), pipeline_call('c2', 'silent_test', '{}')], ctx)
		silent.release.set()
		time.sleep(0.2)
		assert started_calls == ['c1']
		assert [STOPPED_BY_USER in r.content for r in outcome.results] == [True, True]


class TestStreamDeadline:

	def test_a_stream_that_keeps_sending_past_the_timeout_fails_like_a_hung_call(self, monkeypatch):
		import litellm
		from secator.ai import llm as llm_module
		monkeypatch.setattr(CONFIG.addons.ai, 'request_timeout', 5)
		clock = iter(range(0, 100, 2))   # each read is two seconds after the one before
		monkeypatch.setattr(llm_module.time, 'monotonic', lambda: next(clock))

		def endless(**kwargs):
			chunk = litellm.ModelResponseStream(choices=[{'index': 0, 'delta': {'content': 'a'}}])
			return iter([chunk] * 50)
		monkeypatch.setattr(litellm, 'completion', endless)
		with pytest.raises(litellm.Timeout):
			llm_module._completion({'model': 'gpt-4o-mini', 'messages': []}, lambda text: None)


class TestResultOrder:

	def test_a_call_skipped_by_a_stop_keeps_its_place(self, register, monkeypatch):  # noqa: F811
		echo = register(Echo)  # noqa: F841
		backend = Stoppable(when=lambda: calls_admitted[0] >= 1)
		calls_admitted = [0]
		from secator.ai.tools import pipeline as pipeline_module
		real_admit = pipeline_module._admit

		def admit(tool_call, ctx, out):
			calls_admitted[0] += 1
			return (yield from real_admit(tool_call, ctx, out))
		monkeypatch.setattr(pipeline_module, '_admit', admit)
		items, outcome = run([pipeline_call('c1', 'echo_test', {'text': 'hi'}),
		                      pipeline_call('c2', 'echo_test', {'text': 'there'})], context(backend=backend))
		assert [r.call.id for r in outcome.results] == ['c1', 'c2']
		assert STOPPED_BY_USER in outcome.results[1].content
