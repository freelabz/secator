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
	from secator.ai.tools.base import Call
	from secator.ai.tools.pipeline import STOPPED_BY_USER, Outcome
	from secator.output_types import Warning
	from tests.unit.test_ai_agent import Script, batch, make_run, notices, result, started, step, tool_call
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
