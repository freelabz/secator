"""Each result of a run is appended once to ``results.ndjson``, however the run is executed.

A task wrapper reads its command's results back from the store to yield them. Writing them again
left two lines per result, after the end-of-run compaction, in sync and worker runs alike.

The sync cases run the wrapper in this process. The worker case starts a real worker
(``secator worker``) on a filesystem broker in a temporary data folder and runs the CLI against it.
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest import mock

import orjson

from secator.definitions import ADDONS_ENABLED
from secator.runners import Task
from secator.template import TemplateLoader

FIXTURE = Path(__file__).resolve().parents[1] / 'fixtures' / 'inprocess_children' / 'inproc_echo.py'
CLI = [sys.executable, '-c', 'from secator.cli import cli; cli()']
TIMEOUT = 120


def _lines_per_uuid(folder):
	"""Number of lines of each ``_uuid`` in a report folder's results.ndjson, by result type."""
	counts = Counter()
	for line in (Path(folder) / 'results.ndjson').read_bytes().splitlines():
		record = orjson.loads(line)
		counts[(record['_type'], record['_uuid'])] += 1
	return counts


def _load_fixture_task():
	spec = spec_from_file_location('inproc_echo', FIXTURE)
	module = module_from_spec(spec)
	spec.loader.exec_module(module)
	return module.inproc_echo


class _SingleWrite:

	def assertEachResultWrittenOnce(self, folder, tags):
		counts = _lines_per_uuid(folder)
		self.assertEqual(sum(1 for rtype, _ in counts if rtype == 'tag'), tags, counts)
		self.assertEqual({key: n for key, n in counts.items() if n != 1}, {})


class TestSyncRunWritesEachResultOnce(_SingleWrite, unittest.TestCase):

	def setUp(self):
		patcher = mock.patch('secator.runners.task.discover_tasks', return_value=[_load_fixture_task()])
		patcher.start()
		self.addCleanup(patcher.stop)

	def _run(self, targets):
		config = TemplateLoader(input={'type': 'task', 'name': 'inproc_echo'})
		task = Task(config, targets, run_opts={'sync': True, 'print_item': False, 'print_line': False}, context={})
		return task.run(), task.reports_folder

	def test_single_task(self):
		results, folder = self._run(['alpha'])
		self.assertEqual([r.value for r in results if r._type == 'tag'], ['alpha'])  # still yielded
		self.assertEachResultWrittenOnce(folder, tags=1)

	def test_chunked_task(self):
		results, folder = self._run(['alpha', 'beta'])
		self.assertEqual(sorted(r.value for r in results if r._type == 'tag'), ['alpha', 'beta'])
		self.assertEachResultWrittenOnce(folder, tags=2)


@unittest.skipUnless(ADDONS_ENABLED['worker'], 'worker addon not installed')
class TestWorkerRunWritesEachResultOnce(_SingleWrite, unittest.TestCase):

	@classmethod
	def setUpClass(cls):
		cls.tmp = Path(tempfile.mkdtemp(prefix='secator-single-write-worker-'))
		cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
		data = cls.tmp / 'data'
		(data / 'templates').mkdir(parents=True)
		shutil.copy(FIXTURE, data / 'templates' / FIXTURE.name)
		# Drop broker/data overrides from the caller's env: the worker and the CLI must share this
		# temp folder's filesystem broker and reports.
		inherited = {
			k: v for k, v in os.environ.items()
			if not k.startswith(('SECATOR_CELERY_', 'SECATOR_DIRS_'))
		}
		cls.env = {
			**inherited,
			'HOME': str(cls.tmp),
			'SECATOR_DIRS_DATA': str(data),
			'SECATOR_CELERY_BROKER_URL': 'filesystem://',
			'SECATOR_CELERY_RESULT_BACKEND': f'file://{data / "celery" / "results"}',
			'SECATOR_OFFLINE_MODE': '1',
		}
		cls.reports = data / 'reports'
		cls.log = open(cls.tmp / 'worker.log', 'w+')
		cls.addClassCleanup(cls.log.close)
		cls._cli('worker', '--check')  # first command creates the data folders: not concurrently with the worker
		cls.worker = subprocess.Popen(
			CLI + ['worker', '-P', 'prefork', '-c', '2', '-n', 'single-write@%h'],
			env=cls.env, cwd=cls.tmp, stdout=cls.log, stderr=subprocess.STDOUT, start_new_session=True)
		cls.addClassCleanup(cls._stop_worker)
		deadline = time.monotonic() + TIMEOUT
		while 'worker is available' not in cls._cli('worker', '--check').stdout:  # else the CLI runs in sync mode
			if cls.worker.poll() is not None or time.monotonic() > deadline:
				raise RuntimeError(f'worker did not start:\n{(cls.tmp / "worker.log").read_text()[-3000:]}')

	@classmethod
	def _cli(cls, *args):
		return subprocess.run(
			CLI + list(args), env=cls.env, cwd=cls.tmp, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
			text=True, timeout=TIMEOUT)

	@classmethod
	def _stop_worker(cls):
		# Signal the whole group: the CLI runs the Celery worker (and its prefork children) as a child.
		for sig in (signal.SIGTERM, signal.SIGKILL):
			try:
				os.killpg(cls.worker.pid, sig)
				cls.worker.wait(timeout=20)
			except (ProcessLookupError, subprocess.TimeoutExpired):
				pass

	def _run(self, targets):
		before = set(self.reports.glob('*/tasks/*/results.ndjson'))
		proc = self._cli('x', 'inproc_echo', ','.join(targets))
		folders = set(self.reports.glob('*/tasks/*/results.ndjson')) - before
		self.log.flush()
		logs = f'--- cli ---\n{proc.stdout[-3000:]}\n--- worker ---\n{(self.tmp / "worker.log").read_text()[-3000:]}'
		self.assertEqual(proc.returncode, 0, logs)
		self.assertEqual(len(folders), 1, logs)
		self.assertIn('Celery task created', proc.stdout, logs)  # the worker ran it, not this process
		return folders.pop().parent

	def test_single_task(self):
		self.assertEachResultWrittenOnce(self._run(['alpha']), tags=1)

	def test_chunked_task(self):
		self.assertEachResultWrittenOnce(self._run(['alpha', 'beta']), tags=2)
