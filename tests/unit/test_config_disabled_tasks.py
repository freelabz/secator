"""tasks.disabled refuses a task (skipped inside a workflow); workflows.overrides pins workflow options."""
import json
import os
import unittest
from unittest import mock

from secator.config import Config
from secator.output_types import Error
from secator.utils_test import FIXTURES_TASKS, META_OPTS, mock_command


class TestConfigEnv(unittest.TestCase):

	def test_env_values(self):
		pinned = {'host_recon': {'scanners': ['naabu']}}
		env = {'SECATOR_TASKS_DISABLED': 'nmap,masscan', 'SECATOR_WORKFLOWS_OVERRIDES': json.dumps(pinned)}
		with mock.patch.dict(os.environ, env):
			config = Config.parse(print_errors=False)
		self.assertEqual(list(config.tasks.disabled), ['nmap', 'masscan'])
		self.assertEqual(config.workflows.overrides.toDict(), pinned)


class TestDisabledTask(unittest.TestCase):

	def test_disabled_task_errors_without_running(self):
		from secator.tasks.naabu import naabu
		with mock.patch.dict('secator.config.CONFIG.tasks', {'disabled': ['naabu']}):
			with mock_command(naabu, ['192.0.2.10'], META_OPTS, FIXTURES_TASKS[naabu]) as runner:
				results = runner.run()
		errors = [r for r in results if isinstance(r, Error)]
		self.assertEqual([e.message for e in errors], ['Task naabu is disabled (tasks.disabled).'])
		self.assertFalse([r for r in results if r._type == 'port'])


class TestWorkflowOverrides(unittest.TestCase):

	def _skipped(self, run_opts):
		from secator.runners.workflow import Workflow
		from secator.template import TemplateLoader
		wf = Workflow(TemplateLoader(name='workflow/host_recon'), inputs=['192.0.2.10'], run_opts=run_opts)
		wf.build_celery_workflow()
		return [r.message for r in wf.results if r._type == 'info' and r.message.startswith('Skipped task')]

	def test_pinned_option_wins_over_run_opts(self):
		run_opts = {'scanners': ['nmap'], 'host_recon_scanners': ['nmap']}
		with mock.patch.dict('secator.config.CONFIG.workflows', {'overrides': {'host_recon': {'scanners': ['naabu']}}}):
			skipped = self._skipped(run_opts)
		self.assertTrue(any('nmap/light' in m for m in skipped))
		self.assertFalse(any('naabu' in m for m in skipped))

	def test_disabled_task_skipped_in_workflow(self):
		with mock.patch.dict('secator.config.CONFIG.tasks', {'disabled': ['nmap']}):
			skipped = self._skipped({'scanners': ['naabu', 'nmap']})
		self.assertIn('Skipped task [bold gold3]nmap/light[/] because it is disabled (tasks.disabled)', skipped)
		self.assertFalse(any('naabu' in m for m in skipped))

	def test_no_override_keeps_run_opts(self):
		skipped = self._skipped({'scanners': ['nmap']})
		self.assertTrue(any('naabu' in m for m in skipped))
