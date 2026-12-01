import unittest
from unittest import mock

from click.testing import CliRunner

from secator.config import CONFIG
from secator.loader import discover_tasks
from secator.runners import Scan, Task, Workflow
from secator.runners._helpers import prefix_queue
from secator.tasks import katana, urlparser
from secator.template import TemplateLoader

# katana's dynamic profile: headless -> extra_large, else medium
KATANA_CASES = [({'queue_prefix': 'p', 'headless': True}, 'p-extra_large'), ({'queue_prefix': 'p'}, 'p-medium')]


def _queues(canvas):
	for sig in getattr(canvas, 'tasks', None) or [canvas]:
		yield from _queues(sig) if getattr(sig, 'tasks', None) else [sig.options.get('queue')]


class TestQueuePrefix(unittest.TestCase):

	def setUp(self):
		self._orig = CONFIG.celery.queue_prefix
		CONFIG.celery.queue_prefix = 'cfg'

	def tearDown(self):
		CONFIG.celery.queue_prefix = self._orig

	def test_prefix_queue(self):
		self.assertEqual(prefix_queue('small', {'queue_prefix': 'p'}), 'p-small')
		self.assertEqual(prefix_queue('small'), 'cfg-small')
		CONFIG.celery.queue_prefix = ''
		self.assertEqual(prefix_queue('small'), 'small')

	def test_no_prefix_unchanged(self):
		CONFIG.celery.queue_prefix = ''
		self.assertEqual(katana.s(['http://a'], headless=True).options['queue'], 'extra_large')
		self.assertEqual(katana.s(['http://a']).options['queue'], 'medium')

	def test_command_signatures(self):
		for opts, expected in KATANA_CASES:
			self.assertEqual(katana.s(['http://a'], **opts).options['queue'], expected)
			self.assertEqual(katana.si(['http://a'], **opts).options['queue'], expected)
			with mock.patch('secator.celery.run_command.apply_async') as apply_async:
				katana.delay(['http://a'], **opts)
			self.assertEqual(apply_async.call_args.kwargs['queue'], expected)
		self.assertEqual(katana.s(['http://a']).options['queue'], 'cfg-medium')

	def test_python_runner_signatures(self):
		self.assertEqual(urlparser.s(['http://a'], queue_prefix='p').options['queue'], 'p-small')
		self.assertEqual(urlparser.si(['http://a'], queue_prefix='p').options['queue'], 'p-small')
		with mock.patch('secator.celery.run_command.apply_async') as apply_async:
			urlparser.delay(['http://a'], queue_prefix='p')
		self.assertEqual(apply_async.call_args.kwargs['queue'], 'p-small')

	def test_runners(self):
		task = TemplateLoader(input={'name': 'katana', 'type': 'task'})
		workflow = TemplateLoader(input={'name': 'wf', 'type': 'workflow', 'tasks': {'katana': {}}})
		scan = TemplateLoader(input={'name': 'sc', 'type': 'scan', 'workflows': {'url_crawl': {}}})
		for opts, expected in KATANA_CASES:
			queues = list(_queues(Task(task, inputs=['http://a'], run_opts=opts).build_celery_workflow()))
			self.assertEqual(queues, [expected])
			queues = list(_queues(Workflow(workflow, inputs=['http://a'], run_opts=opts).build_celery_workflow()))
			self.assertEqual(queues, ['p-small', expected, 'p-results'])
			queues = list(_queues(Scan(scan, inputs=['http://a'], run_opts=opts).build_celery_workflow()))
			self.assertIn(expected, queues)
			self.assertTrue(all(q.startswith('p-') for q in queues))

	def test_chunks(self):
		from secator.celery import break_task
		for opts, expected in KATANA_CASES:
			task = katana(['http://a', 'http://b'], sync=False, **opts)
			task.has_children = True
			workflow = break_task(task, dict(opts, sync=False))
			self.assertEqual({sig.options['queue'] for sig in workflow.tasks}, {expected})
			self.assertEqual(workflow.body.options['queue'], 'p-results')


class TestWorkerQueues(unittest.TestCase):

	def _worker_queues(self, *args):
		from secator.cli import worker
		addons = mock.patch.dict('secator.cli.ADDONS_ENABLED', {'worker': True, 'redis': True})
		with addons, mock.patch('secator.cli.subprocess.run') as run:
			run.return_value.returncode = 0
			CliRunner().invoke(worker, list(args))
		cmd = run.call_args.args[0].split()
		return {q for i, arg in enumerate(cmd) if arg.startswith('-Q') for q in cmd[i + 1].split(',')}

	def test_subscribes_to_every_task_queue(self):
		profiles = {'celery', 'results', 'mongodb'}
		for cls in discover_tasks():
			if callable(cls.profile):
				profiles.update(cls.profile(opts) for opts in ({}, {'headless': True, 'screenshot': True}))
			else:
				profiles.add(cls.profile)
		self.assertLessEqual(profiles, self._worker_queues())
		with mock.patch.object(CONFIG.celery, 'queue_prefix', 'fleet1'):
			self.assertLessEqual({f'fleet1-{q}' for q in profiles}, self._worker_queues())

	def test_dev_workers_prefixed(self):
		self.assertEqual(self._worker_queues('--dev'), {'celery', 'small', 'medium', 'large', 'extra_large'})
		with mock.patch.object(CONFIG.celery, 'queue_prefix', 'fleet1'):
			self.assertTrue(all(q.startswith('fleet1-') for q in self._worker_queues('--dev')))
