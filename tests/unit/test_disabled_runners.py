"""`<tasks|workflows|scans>.overrides.<name>.disabled`: a disabled runner does not start, a workflow or scan
skips it, and the ai task can neither see it nor run it."""
import os
import unittest
from unittest import mock

from secator.config import Config
from secator.definitions import ADDONS_ENABLED
from secator.output_types import Error, Warning
from secator.runners._helpers import is_disabled
from secator.template import TemplateLoader
from secator.utils_test import FIXTURES_TASKS, META_OPTS, mock_command


REASON = 'Not available here: ask an operator.'


def disable(section, *names, reason=None):
	"""Disable runners in the live config for the duration of a test, with an optional reason."""
	opts = {'disabled': True, **({'disabled_reason': reason} if reason else {})}
	return mock.patch.dict(f'secator.config.CONFIG.{section}', {'overrides': {n: dict(opts) for n in names}})


class TestConfig(unittest.TestCase):

	def test_env_vars(self):
		env = {
			'SECATOR_TASKS_OVERRIDES_SEARCH_VULNS_DISABLED': '1',
			'SECATOR_WORKFLOWS_OVERRIDES_HOST_RECON_DISABLED': 'true',
			'SECATOR_SCANS_OVERRIDES_HOST_DISABLED': '0',
		}
		with mock.patch.dict(os.environ, env):
			config = Config.parse(print_errors=False)
		self.assertEqual(config.tasks.overrides['search_vulns']['disabled'], 1)
		self.assertEqual(config.workflows.overrides['host_recon']['disabled'], True)
		self.assertEqual(config.scans.overrides['host']['disabled'], 0)

	def test_env_var_nested_workflow(self):
		with mock.patch.dict(os.environ, {'SECATOR_WORKFLOWS_OVERRIDES_RDP_DISABLED': '1'}):
			config = Config.parse(print_errors=False)
		self.assertEqual(config.workflows.overrides['rdp']['disabled'], 1)

	def test_env_var_reason(self):
		env = {
			'SECATOR_TASKS_OVERRIDES_NMAP_DISABLED': '1',
			'SECATOR_TASKS_OVERRIDES_NMAP_DISABLED_REASON': 'Not available here, ask an operator.',
			'SECATOR_WORKFLOWS_OVERRIDES_CIDR_RECON_DISABLED_REASON': 'On request only.',
		}
		with mock.patch.dict(os.environ, env):
			config = Config.parse(print_errors=False)
		self.assertEqual(config.workflows.overrides['cidr_recon']['disabled_reason'], 'On request only.')
		with mock.patch('secator.runners._helpers.CONFIG', config):
			from secator.runners._helpers import disabled_message, disabled_reason
			self.assertEqual(disabled_reason('nmap'), 'Not available here, ask an operator.')  # a comma: parsed as a list
			self.assertEqual(disabled_message('task', 'nmap/light'), 'Not available here, ask an operator.')
			self.assertEqual(disabled_message('task', 'naabu'), 'This task was disabled for security or license reasons.')

	def test_unknown_name_ignored(self):
		with mock.patch.dict(os.environ, {'SECATOR_WORKFLOWS_OVERRIDES_NOPE_DISABLED': '1'}):
			config = Config.parse(print_errors=False)
		self.assertFalse(config.workflows.overrides)

	def test_is_disabled(self):
		self.assertFalse(is_disabled('nmap'))
		with disable('tasks', 'nmap'), disable('workflows', 'host_recon'):
			self.assertTrue(is_disabled('nmap'))
			self.assertTrue(is_disabled('nmap/light'))
			self.assertTrue(is_disabled('host_recon', 'workflow'))
			self.assertFalse(is_disabled('naabu'))
			self.assertFalse(is_disabled('host', 'scan'))


class TestDisabledTask(unittest.TestCase):

	def test_errors_without_running(self):
		from secator.tasks.naabu import naabu
		with disable('tasks', 'naabu'):
			with mock_command(naabu, ['192.0.2.10'], META_OPTS, FIXTURES_TASKS[naabu]) as runner:
				results = runner.run()
				self.assertFalse(runner.needs_chunking(sync=False))
		self.assertEqual(
			[r.message for r in results if isinstance(r, Warning)],
			['This task was disabled for security or license reasons.'])
		self.assertFalse([r for r in results if isinstance(r, Error)])
		self.assertFalse([r for r in results if r._type == 'port'])
		self.assertIsNone(runner.process)

	def test_python_task_errors_without_running(self):
		from secator.tasks.cidr_split import cidr_split
		with disable('tasks', 'cidr_split'):
			results = cidr_split(['192.0.2.0/30'], print_item=False).run()
		self.assertEqual(
			[r.message for r in results if isinstance(r, Warning)],
			['This task was disabled for security or license reasons.'])
		self.assertFalse([r for r in results if r._type == 'tag'])


class TestWorkflowAndScan(unittest.TestCase):

	def _workflow(self, name='host_recon', run_opts=None):
		from secator.runners import Workflow
		runner = Workflow(TemplateLoader(name=f'workflow/{name}'), inputs=['192.0.2.10'], run_opts=run_opts or {})
		runner.build_celery_workflow()
		return runner

	def _scan(self, name='host'):
		from secator.runners import Scan
		runner = Scan(TemplateLoader(name=f'scan/{name}'), inputs=['example.com'], run_opts={})
		runner.build_celery_workflow()
		return runner

	def test_disabled_task_step_skipped(self):
		with disable('tasks', 'nmap'):
			runner = self._workflow(run_opts={'scanners': ['naabu', 'nmap']})
		tasks = [info['name'] for info in runner.celery_ids_map.values()]
		self.assertIn('naabu', tasks)
		self.assertFalse([t for t in tasks if t.startswith('nmap')])
		self.assertIn(
			'Skipped task nmap/light: This task was disabled for security or license reasons.',
			[r.message for r in runner.results if isinstance(r, Warning)])

	def test_skips_give_the_reason(self):
		with disable('tasks', 'nmap', reason=REASON):
			runner = self._workflow(run_opts={'scanners': ['naabu', 'nmap']})
		self.assertIn(f'Skipped task nmap/light: {REASON}', [r.message for r in runner.results if isinstance(r, Warning)])
		with disable('workflows', 'host_recon', reason=REASON):
			runner = self._scan()
		self.assertIn(f'Skipped workflow host_recon: {REASON}', [r.message for r in runner.results if isinstance(r, Warning)])

	def test_disabled_workflow_skipped_in_scan(self):
		with disable('workflows', 'host_recon'):
			runner = self._scan()
		self.assertIn(
			'Skipped workflow host_recon: This workflow was disabled for security or license reasons.',
			[r.message for r in runner.results if isinstance(r, Warning)])
		self.assertIn('katana', [info['name'] for info in runner.celery_ids_map.values()])

	def test_scan_with_every_workflow_skipped(self):
		with disable('workflows', 'host_recon', 'url_crawl', 'url_vuln'):
			runner = self._scan()
			self.assertIsNotNone(runner.build_celery_workflow())

	def test_disabled_async_run_completes(self):
		from secator.runners import Workflow
		with disable('workflows', 'host_recon'):
			runner = Workflow(TemplateLoader(name='workflow/host_recon'), inputs=['192.0.2.10'], run_opts={'sync': False})
			runner.run()
		self.assertTrue(runner.done)
		self.assertEqual(runner.status, 'SUCCESS')  # a policy skip, like a skipped workflow step

	def test_disabled_workflow_and_scan_do_not_start(self):
		from secator.runners import Scan, Workflow
		for runner_cls, section, name in ((Workflow, 'workflows', 'host_recon'), (Scan, 'scans', 'host')):
			with self.subTest(name=name), disable(section, name):
				runner = runner_cls(TemplateLoader(name=f'{section[:-1]}/{name}'), inputs=['192.0.2.10'], run_opts={})
				with mock.patch.object(runner_cls, 'build_celery_workflow') as build:
					results = runner.run()
				build.assert_not_called()
				self.assertEqual(
					[r.message for r in results if isinstance(r, Warning)],
					[f'This {section[:-1]} was disabled for security or license reasons.'])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestAi(unittest.TestCase):

	def test_hidden_from_the_library_reference(self):
		from secator.ai.prompts import build_runner_reference
		self.assertIn('\nnmap|', '\n' + build_runner_reference('task'))
		with disable('tasks', 'nmap'), disable('workflows', 'host_recon'):
			self.assertNotIn('\nnmap|', '\n' + build_runner_reference('task'))
			self.assertNotIn('\nhost_recon|', '\n' + build_runner_reference('workflow'))
			self.assertIn('\nnaabu|', '\n' + build_runner_reference('task'))

	def test_prompt_line(self):
		from secator.ai.prompts import build_disabled_section, get_system_prompt
		self.assertEqual(build_disabled_section(), '')
		self.assertNotIn('<disabled>', get_system_prompt('chat'))
		with disable('tasks', 'nmap', 'testssl', 'cidr_split'), disable('workflows', 'host_recon'):
			line = build_disabled_section()
			self.assertIn('<disabled>', get_system_prompt('chat'))
		self.assertIn('nmap (task and binary)', line)
		self.assertIn('testssl (task, binary testssl.sh)', line)
		self.assertIn('cidr_split (task)', line)
		self.assertIn('host_recon (workflow)', line)
		self.assertIn('Do not call them or run them through run_shell', line)
		self.assertIn('for security or license reasons', line)

	def test_reasons_reach_the_ai(self):
		from secator.ai.guardrails import PermissionEngine
		from secator.ai.prompts import build_disabled_section
		from secator.ai.tools.base import ToolError
		from secator.ai.tools.runners import resolve_task
		from secator.ai.tools.shell import _disabled_env
		from secator.config import AiAddon
		with disable('tasks', 'nmap', reason=REASON), disable('workflows', 'host_recon'):
			line = build_disabled_section()
			with self.assertRaisesRegex(ToolError, f"'nmap': {REASON}"):
				resolve_task('nmap')
			engine = PermissionEngine(AiAddon.model_fields['permissions'].default, targets=['192.0.2.10'])
			self.assertIn(REASON, engine.check_action({'action': 'shell', 'command': 'sudo nmap 192.0.2.10'}).reason)
			self.assertEqual(_disabled_env()['SECATOR_TASKS_OVERRIDES_NMAP_DISABLED_REASON'], REASON)
		self.assertIn(f'nmap (task and binary): {REASON}', line)
		self.assertIn('host_recon (workflow)', line)

	def test_run_task_and_run_workflow_refused(self):
		from secator.ai.tools.base import ToolError
		from secator.ai.tools.runners import resolve_task, resolve_workflow
		with disable('tasks', 'nmap'), disable('workflows', 'host_recon'):
			for resolve, name in ((resolve_task, 'nmap'), (resolve_task, 'nmap/light'), (resolve_workflow, 'host_recon')):
				with self.subTest(name=name), self.assertRaisesRegex(
						ToolError, f"'{name}': This (task|workflow) was disabled for security or license reasons.") as error:
					resolve(name)
				self.assertEqual(error.exception.level, 'warning')  # shown as a Warning, and kept in the model's result
			with self.assertRaises(ToolError) as error:
				resolve_task('no_such_task')
			self.assertNotIn('nmap', str(error.exception))
			self.assertIn('naabu', str(error.exception))
			resolve_task('naabu')
			resolve_workflow('url_crawl')

	def test_shell_denied_in_every_mode(self):
		from secator.ai.guardrails import PermissionEngine
		from secator.ai.interactivity import Frontend
		from secator.ai.tools.base import ActionContext, Call
		from secator.ai.tools.shell import RunShell
		from secator.config import AiAddon
		permissions = AiAddon.model_fields['permissions'].default
		with disable('tasks', 'nmap'):
			engine = PermissionEngine(permissions, targets=['192.0.2.10'])
		for command in ('nmap 192.0.2.10', 'sudo nmap -sV 192.0.2.10', 'echo; /usr/bin/nmap 192.0.2.10'):
			with self.subTest(command=command):
				verdict = engine.check_action({'action': 'shell', 'command': command})
				self.assertEqual((verdict.decision, verdict.kind), ('deny', 'disabled'))
				self.assertIn('This task was disabled for security or license reasons.', verdict.reason)
				for dangerous in (False, True):  # a dangerous run skips the guardrails, not this
					ctx = ActionContext(targets=['192.0.2.10'], model='m', results=[], permission_engine=engine,
					                    backend=Frontend(), dangerous=dangerous)
					call = Call('run_shell', {'command': command}, id='c1')
					items = list(RunShell().preflight(call, ctx))
					self.assertTrue(call.failed)
					self.assertIn('disabled for security or license reasons', items[-1].content)
					self.assertEqual(
						[w.message for w in items if isinstance(w, Warning)], [verdict.reason])
		self.assertNotEqual(engine.check_action({'action': 'shell', 'command': 'naabu -host 192.0.2.10'}).kind, 'disabled')

	def test_configured_cmd_denied(self):
		from secator.ai.guardrails import PermissionEngine
		from secator.config import AiAddon
		patch = mock.patch.dict('secator.config.CONFIG.tasks', {'overrides': {
			'nmap': {'disabled': True, 'cmd': '/opt/nmap-custom -v'}}})
		with patch:
			engine = PermissionEngine(AiAddon.model_fields['permissions'].default, targets=['192.0.2.10'])
		for command in ('/opt/nmap-custom 192.0.2.10', 'nmap 192.0.2.10'):
			with self.subTest(command=command):
				self.assertEqual(engine.check_action({'action': 'shell', 'command': command}).kind, 'disabled')

	def test_sandbox_exec_gets_the_switch(self):
		from secator.ai.tools.shell import _wrap_docker_exec
		self.assertTrue(_wrap_docker_exec('box', 'id').startswith('docker exec box '))
		with disable('workflows', 'host_recon', reason=REASON):
			wrapped = _wrap_docker_exec('box', 'id')
		self.assertIn("-e SECATOR_WORKFLOWS_OVERRIDES_HOST_RECON_DISABLED=1 ", wrapped)
		self.assertIn(f"-e 'SECATOR_WORKFLOWS_OVERRIDES_HOST_RECON_DISABLED_REASON={REASON}' box ", wrapped)

	def test_child_processes_get_the_switch(self):
		from secator.ai.tools.shell import _disabled_env
		self.assertEqual(_disabled_env(), {})
		with disable('tasks', 'nmap'), disable('workflows', 'host_recon'):
			self.assertEqual(_disabled_env(), {
				'SECATOR_TASKS_OVERRIDES_NMAP_DISABLED': '1', 'SECATOR_WORKFLOWS_OVERRIDES_HOST_RECON_DISABLED': '1'})


if __name__ == '__main__':
	unittest.main()
