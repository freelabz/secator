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


class TestScans(unittest.TestCase):
	"""host, domain and network scans run host_recon: the pin and the ban apply inside them too."""

	PINNED = {'host_recon': {'scanners': ['naabu'], 'fingerprinters': ['fingerprintx']}}

	def _tasks(self, scan, run_opts, disabled=('nmap',), pinned=PINNED):
		from secator.runners.scan import Scan
		from secator.template import TemplateLoader
		with mock.patch.dict('secator.config.CONFIG.tasks', {'disabled': list(disabled)}):
			with mock.patch.dict('secator.config.CONFIG.workflows', {'overrides': pinned}):
				runner = Scan(TemplateLoader(name=f'scan/{scan}'), inputs=['example.com'], run_opts=run_opts)
				runner.build_celery_workflow()
		return [info['name'] for info in runner.celery_ids_map.values()]

	def test_scans_pick_nmap_without_the_settings(self):
		for scan in ('host', 'domain', 'network'):
			with self.subTest(scan=scan):
				tasks = self._tasks(scan, {}, disabled=(), pinned={})
				self.assertIn('nmap', tasks)
				self.assertIn('nmap/light', tasks)

	def test_scans_run_naabu_and_fingerprintx_never_nmap(self):
		asked = {'scanners': ['nmap'], 'fingerprinters': ['nmap'],
				 'host_recon_scanners': ['nmap'], 'host_recon_fingerprinters': ['nmap']}
		for scan in ('host', 'domain', 'network'):
			for run_opts in ({}, asked):
				with self.subTest(scan=scan, run_opts=run_opts):
					tasks = self._tasks(scan, dict(run_opts))
					self.assertIn('naabu', tasks)
					self.assertIn('fingerprintx', tasks)
					self.assertFalse([t for t in tasks if t.split('/')[0] == 'nmap'])
