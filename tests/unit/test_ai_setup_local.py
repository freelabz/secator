# tests/unit/test_ai_setup_local.py

"""Tests ensuring `secator x ai --setup` always runs locally, never on a worker."""

import unittest
from contextlib import ExitStack
from unittest import mock

from click.testing import CliRunner


class TestRequiresLocalExecution(unittest.TestCase):
	"""Unit tests for the requires_local_execution hook."""

	def test_base_runner_returns_false(self):
		from secator.runners._base import Runner
		self.assertFalse(Runner.requires_local_execution('setup', {}))
		self.assertFalse(Runner.requires_local_execution(['setup'], {}))


class TestAiSetupForcesSync(unittest.TestCase):
	"""End-to-end: `x ai --setup` runs the wizard in this process even when a worker is alive."""

	def _run_with_worker_alive(self, inputs):
		"""Invoke `secator x <inputs>` with a worker mocked alive, capturing the runner's sync opt.

		CLI subcommands are generated at import time, so `runner_cls` is already bound to the
		real Task class. We patch methods on that class object (not the module name) so the
		already-bound reference picks up the stub.
		"""
		import secator.cli_helper as cli_helper
		from secator.cli import cli

		captured = {}

		def fake_init(self, config, inputs, run_opts=None, hooks=None, context=None):
			captured['sync'] = (run_opts or {}).get('sync')
			captured['in_scope'] = (run_opts or {}).get('in_scope')
			captured['out_of_scope'] = (run_opts or {}).get('out_of_scope')
			captured['inputs'] = inputs

		with ExitStack() as stack:
			stack.enter_context(mock.patch('secator.celery.is_celery_worker_alive', return_value=True))
			stack.enter_context(mock.patch.object(cli_helper.Task, '__init__', fake_init))
			stack.enter_context(mock.patch.object(cli_helper.Task, '__iter__', lambda self: iter([])))
			result = CliRunner().invoke(cli, ['x'] + inputs)
		return result, captured

	def test_ai_setup_runs_locally_despite_worker(self):
		with mock.patch('secator.ai.setup.setup_ai') as wizard:
			result, captured = self._run_with_worker_alive(['ai', '--setup'])
		self.assertIsNone(result.exception, str(result.exception))
		wizard.assert_called_once_with()
		self.assertEqual(captured, {}, 'ai --setup must never build a runner')

	def test_deprecated_positional_setup_still_runs_the_wizard(self):
		with mock.patch('secator.ai.setup.setup_ai') as wizard:
			result, captured = self._run_with_worker_alive(['ai', 'setup'])
		self.assertIsNone(result.exception, str(result.exception))
		wizard.assert_called_once_with()
		self.assertEqual(captured, {})
		self.assertIn('deprecated', result.output)

	def test_ai_with_target_dispatches_to_worker(self):
		"""Sanity check: a normal ai invocation is still dispatched to the worker (sync=False)."""
		result, captured = self._run_with_worker_alive(['ai', 'example.com'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertIn('sync', captured)
		self.assertFalse(captured.get('sync'), 'normal ai run should dispatch to worker when alive')

	def test_ai_in_scope_comma_split_to_hosts(self):
		"""`--in-scope a.com,b.com` must parse to a LIST OF HOSTS, not single characters.

		Regression: in_scope/out_of_scope declared `type: list` (builtin) instead of the
		string `"list"`, so the CLI type map skipped them and click did `list("a.com,...")`
		-> ['a', '.', 'c', ...], making every target out-of-scope.
		"""
		result, captured = self._run_with_worker_alive(
			['ai', '--in-scope', 'secator.cloud,app.secator.cloud', '--out-of-scope', 'evil.com', 'test'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(captured.get('in_scope'), ['secator.cloud', 'app.secator.cloud'])
		self.assertEqual(captured.get('out_of_scope'), ['evil.com'])


if __name__ == '__main__':
	unittest.main()
