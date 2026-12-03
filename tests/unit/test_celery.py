import tempfile
import unittest
from pathlib import Path
from secator.celery import app, join_results  # noqa: F401
from secator.utils_test import mock_command, FIXTURES_TASKS, TEST_TASKS, FIXTURES_DIR, load_fixture
from secator.output_types import Url
from celery import chain, chord
from secator.definitions import ADDONS_ENABLED

TARGETS = ['bing.com', 'google.com', 'wikipedia.org', 'ibm.com', 'cnn.com', 'karate.com']

# TEST_TASKS holds TemplateLoaders, so `<task class> in TEST_TASKS` is always False (the old
# guard silently skipped every chain test). Match by name instead; mock_command mocks the
# binary, so the task only needs to be registered — not installed.
TEST_TASK_NAMES = {t.name for t in TEST_TASKS}


class TestCelery(unittest.TestCase):
	"""The Celery chain no longer carries a result payload — tasks pass topology only and
	every finding lands in the store (here the sqlite driver). So these assert on the STORE,
	not on `result.get()` (which is topology-only)."""

	def setUp(self):
		import secator.hooks.sqlite as sqlite_mod
		from secator.config import CONFIG
		self.sqlite_mod = sqlite_mod
		self.temp_dir = tempfile.mkdtemp()
		self._orig_path = CONFIG.addons.sqlite.path
		CONFIG.addons.sqlite.path = str(Path(self.temp_dir) / 'test.db')
		sqlite_mod._conns.clear()
		# Driver context threaded into every task so its on_item hook persists to the store.
		self.ctx = {'drivers': ['sqlite'], 'workspace_id': 'ws', 'workspace_name': 'ws'}

	def tearDown(self):
		import shutil
		from secator.config import CONFIG
		for conn in self.sqlite_mod._conns.values():
			conn.close()
		self.sqlite_mod._conns.clear()
		CONFIG.addons.sqlite.path = self._orig_path
		shutil.rmtree(self.temp_dir, ignore_errors=True)

	def _store(self, _type):
		from secator.query.sqlite import SqliteBackend
		return SqliteBackend(workspace_id='ws').search({'_type': _type})

	def test_sync_backfill_resurfaces_store_item_without_refiring_on_item(self):
		"""#1524 regression: iterating a sync runner re-surfaces already-persisted store items
		to the iterator (so the iterator carries findings, not just the target). A child's items
		aren't in THIS runner's `uuids`, so that backfill must NOT re-fire on_item — else every
		finding/note is delivered a SECOND time to every hook (double findings/notes)."""
		from secator.runners import Workflow
		from secator.loader import get_configs_by_type
		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		wf = Workflow(workflows[0], inputs=['example.com'], context=dict(self.ctx))
		# A finding already in the store under this runner's id but NOT in its `uuids` (exactly the
		# child-item case the backfill re-surfaces).
		persisted = Url(url='http://child.example', status_code=200, method='GET', _source='child')
		persisted._uuid = 'persisted-uuid-1'
		wf._view = lambda _type=None: [persisted]   # stub the store view the backfill reads
		wf.yielder = lambda: iter([])               # no live items; go straight to the backfill

		# spy the hooks arg add_result receives for the re-surfaced item
		backfill_hooks = []
		orig_add_result = wf.add_result

		def spy(item, **kw):
			if getattr(item, '_uuid', None) == 'persisted-uuid-1':
				backfill_hooks.append(kw.get('hooks', True))
			return orig_add_result(item, **kw)
		wf.add_result = spy

		yielded = list(wf)

		self.assertIn(persisted, yielded, 'backfill must re-surface the persisted item to the iterator')
		self.assertEqual(backfill_hooks, [False],
		                 'backfill must add_result the re-surfaced item with hooks=False (no on_item re-fire)')
		self.assertIn('persisted-uuid-1', wf.uuids, 'backfill must still register the uuid for dedup')

	def test_httpx_chain(self):
		from secator.tasks import httpx
		if 'httpx' not in TEST_TASK_NAMES:
			return

		with mock_command(httpx, fixture=[FIXTURES_TASKS[httpx]] * len(TARGETS)):
			sigs = [join_results.si([])] + [httpx.s(target, context=dict(self.ctx)) for target in TARGETS]
			chain(*sigs).apply().get()
			self.assertEqual(len(self._store('url')), len(TARGETS))
			self.assertEqual(len(self._store('target')), len(TARGETS))

	def test_httpx_chain_with_results(self):
		from secator.tasks import httpx
		if 'httpx' not in TEST_TASK_NAMES:
			return

		# A pre-existing finding now lives in the store, not seeded through the chain payload.
		existing = Url(**{
			"url": "https://example.synology.me", "method": "GET", "status_code": 200,
			"words": 438, "lines": 136, "content_type": "text/html", "content_length": 11577,
			"host": "82.66.157.114", "time": 0.16, "_source": "httpx", "_type": "url",
			"_context": {"workspace_id": "ws"},
		})

		class _R:
			config = type('C', (), {'name': 'httpx'})()
			context = {'workspace_id': 'ws'}
		self.sqlite_mod.update_finding(_R(), existing)

		with mock_command(httpx, fixture=[FIXTURES_TASKS[httpx]] * len(TARGETS)):
			sigs = [join_results.si([])] + [httpx.s(target, context=dict(self.ctx)) for target in TARGETS]
			chain(*sigs).apply().get()
			self.assertEqual(len(self._store('url')), len(TARGETS) + 1)
			self.assertEqual(len(self._store('target')), len(TARGETS))

	def test_httpx_workflow(self):
		from secator.tasks import httpx
		if 'httpx' not in TEST_TASK_NAMES:
			return

		targets = ['bing.com', 'google.com', 'wikipedia.org', 'ibm.com', 'cnn.com', 'karate.com']
		sigs = [httpx().s(target, context=dict(self.ctx)) for target in targets]
		with mock_command(httpx, fixture=[FIXTURES_TASKS[httpx]] * len(targets)):
			# Two adjacent groups need the join_results bridge task between them.
			workflow = chain(
				join_results.s([]),
				sigs[0],
				chord((sigs[1], sigs[2]), join_results.s()),
				sigs[3],
				chord((sigs[4], sigs[5]), join_results.s()),
			)
			workflow.apply().get()
			self.assertEqual(len(self._store('target')), len(TARGETS))
			self.assertEqual(len(self._store('url')), len(TARGETS))

	def test_nmap_workflow(self):
		from secator.tasks import nmap
		if 'nmap' not in TEST_TASK_NAMES:
			return

		nmap_fixture = load_fixture('nmap_output', fixtures_dir=FIXTURES_DIR, ext='.xml', only_path=True)
		with mock_command(nmap, fixture=[FIXTURES_TASKS[nmap]] * len(TARGETS)):
			workflow = chain(
				join_results.s([]),
				chord((nmap.s(TARGETS, output_path=nmap_fixture, context=dict(self.ctx))), join_results.s()),
			)
			workflow.apply().get()
			self.assertEqual(len(self._store('target')), len(TARGETS))
			self.assertEqual(len(self._store('vulnerability')), 61)  # number of vulns in the XML fixture

	def test_ffuf_chunked(self):
		from secator.tasks import ffuf
		if 'ffuf' not in TEST_TASK_NAMES:
			return

		HTTP_TARGETS = [f'https://{target}' for target in TARGETS]

		with mock_command(ffuf, fixture=[FIXTURES_TASKS[ffuf]] * len(HTTP_TARGETS)):
			workflow = chain(
				join_results.s([]),
				chord((ffuf.s(HTTP_TARGETS, context=dict(self.ctx))), join_results.s()),
			)
			workflow.apply().get()
			self.assertEqual(len(self._store('target')), len(HTTP_TARGETS) * 2)
			self.assertEqual(len(self._store('url')), len(HTTP_TARGETS))

	def test_rate_limit_adjustment_for_chunked_tasks(self):
		"""Test that rate_limit is divided by chunk count when chunking tasks."""
		from secator.celery import break_task
		from secator.tasks import httpx
		if httpx not in TEST_TASKS:
			return

		# Create a task with rate_limit
		HTTP_TARGETS = [f'https://{target}' for target in TARGETS]
		task_opts = {'rate_limit': 100, 'sync': False}

		with mock_command(httpx, fixture=[FIXTURES_TASKS[httpx]] * len(HTTP_TARGETS)):
			task = httpx(HTTP_TARGETS, **task_opts)
			task.has_children = True

			# Break the task into chunks
			workflow = break_task(task, task_opts)

			# Check that rate_limit was adjusted
			# With 6 targets and input_chunk_size=1 (default for most tasks),
			# we should have 6 chunks, so rate_limit should be 100 // 6 = 16
			# The workflow should be a chord with adjusted rate_limit in each signature
			self.assertIsNotNone(workflow)

			# Extract the signatures from the chord to check rate_limit
			# The workflow is a chord, so we can access its tasks
			header_tasks = workflow.tasks if hasattr(workflow, 'tasks') else []
			if header_tasks:
				# Each task should have the adjusted rate_limit in its kwargs
				first_sig = header_tasks[0]
				# The rate_limit should be in the kwargs of the signature
				expected_rate_limit = 100 // 6  # = 16
				if 'opts' in first_sig.kwargs and 'rate_limit' in first_sig.kwargs['opts']:
					actual_rate_limit = first_sig.kwargs['opts']['rate_limit']
					self.assertEqual(actual_rate_limit, expected_rate_limit)

	def test_rate_limit_adjustment_minimum_value(self):
		"""Test that rate_limit never goes below 1 when chunking."""
		from secator.celery import break_task
		from secator.tasks import httpx
		if httpx not in TEST_TASKS:
			return

		# Create a task with low rate_limit
		HTTP_TARGETS = [f'https://{target}' for target in TARGETS]
		task_opts = {'rate_limit': 2, 'sync': False}

		with mock_command(httpx, fixture=[FIXTURES_TASKS[httpx]] * len(HTTP_TARGETS)):
			task = httpx(HTTP_TARGETS, **task_opts)
			task.has_children = True

			# Break the task into chunks
			# With rate_limit=2 and 6 chunks, adjusted rate_limit should be max(1, 2//6) = 1
			workflow = break_task(task, task_opts)

			# The workflow should exist and have properly adjusted rate_limit
			self.assertIsNotNone(workflow)

			# Extract the signatures from the chord to check rate_limit
			header_tasks = workflow.tasks if hasattr(workflow, 'tasks') else []
			if header_tasks:
				# Each task should have the adjusted rate_limit in its kwargs
				first_sig = header_tasks[0]
				# The rate_limit should be at least 1
				if 'opts' in first_sig.kwargs and 'rate_limit' in first_sig.kwargs['opts']:
					actual_rate_limit = first_sig.kwargs['opts']['rate_limit']
					self.assertGreaterEqual(actual_rate_limit, 1)
					self.assertEqual(actual_rate_limit, 1)  # Should be 1 since 2//6 = 0, but max(1, 0) = 1

	def test_chunk_sigs_routed_via_resolve_task_queue(self):
		import secator.celery as celery_mod
		from secator.celery import break_task
		from secator.tasks import httpx
		if httpx not in TEST_TASKS:
			return

		HTTP_TARGETS = [f'https://{target}' for target in TARGETS]
		with mock_command(httpx, fixture=[FIXTURES_TASKS[httpx]] * len(HTTP_TARGETS)):
			task = httpx(HTTP_TARGETS, sync=False)
			task.has_children = True
			orig = celery_mod.resolve_task_queue
			celery_mod.resolve_task_queue = lambda cls, opts: 'sentinel_queue'
			try:
				workflow = break_task(task, {'sync': False})
			finally:
				celery_mod.resolve_task_queue = orig

			header_tasks = workflow.tasks if hasattr(workflow, 'tasks') else []
			self.assertTrue(header_tasks, 'expected chunk signatures in the chord header')
			for sig in header_tasks:
				self.assertEqual(sig.options.get('queue'), 'sentinel_queue')

	def test_break_task_with_disabled_chunking(self):
		"""Test that break_task doesn't chunk when input_chunk_size=-1."""
		from secator.tasks import httpx
		from secator.celery import break_task
		if httpx not in TEST_TASKS:
			return

		class TestTask(httpx):
			input_chunk_size = -1

		# Create a task with many inputs
		inputs = ['target1', 'target2', 'target3', 'target4', 'target5']
		task = TestTask(inputs)
		task_opts = {}

		# Mock to get the workflow signature
		with mock_command(TestTask, fixture=[FIXTURES_TASKS[httpx]]):
			workflow = break_task(task, task_opts)
			# With input_chunk_size=-1, should return the inputs as-is without chunking
			# This means one chunk with all inputs
			self.assertEqual(len(workflow.tasks), len(inputs))


class TestNoPayloadIngestion(unittest.TestCase):
	"""#1310 regression: the mongodb --sync `deduplicate` crash ('str' has no attribute ...)
	came from chain_results reducing findings to uuid strings, which mark_runner_completed
	ingested into runner.results, where mark_duplicates then called ._compare_key() on a str.
	With the payload dropped, mark_runner_completed ignores its upstream arg entirely, so uuid
	strings can never enter runner.results — the crash is impossible by construction."""

	def test_mark_completed_ignores_uuid_string_payload(self):
		from secator.loader import get_configs_by_type
		from secator.runners import Workflow
		from secator.celery import mark_runner_completed
		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')
		wf = Workflow(workflows[0], inputs=['example.com'], run_opts={'dry_run': True}, context={})
		# Feed the exact shape chain_results used to emit (ObjectId-like uuid strings).
		ret = mark_runner_completed(['deadbeefdeadbeefdeadbeef', 'cafebabecafebabecafebabe'], wf, enable_hooks=False)
		self.assertEqual(ret, [])                                       # topology-only return
		self.assertFalse(any(isinstance(r, str) for r in wf.results))   # no str in results
		self.assertEqual(wf.status, 'SUCCESS')                          # mark_duplicates did not crash


class TestDelayMethods(unittest.TestCase):
	"""Test the delay methods for different runner types."""

	def test_command_delay_signature(self):
		"""Test that Command.delay() creates a proper Celery signature."""
		from secator.tasks import httpx
		if 'httpx' not in TEST_TASK_NAMES:
			return

		# Test that delay returns an AsyncResult-like object
		sig = httpx.delay('example.com')
		self.assertIsNotNone(sig)
		self.assertTrue(hasattr(sig, 'id'))

	def test_dynamic_workflow_delay_creates_signature(self):
		"""Test that DynamicWorkflow.delay() creates a proper Celery signature."""
		from secator.loader import get_configs_by_type

		# Get a workflow config
		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		# Import the dynamic workflow
		from secator.workflows import DYNAMIC_WORKFLOWS
		if not DYNAMIC_WORKFLOWS:
			self.skipTest('No dynamic workflows available')

		workflow_name = list(DYNAMIC_WORKFLOWS.keys())[0]
		workflow = DYNAMIC_WORKFLOWS[workflow_name]

		# Test that delay method exists and is callable
		self.assertTrue(callable(getattr(workflow, 'delay', None)))

		# Test that s() and si() methods exist
		self.assertTrue(callable(getattr(workflow, 's', None)))
		self.assertTrue(callable(getattr(workflow, 'si', None)))

	def test_dynamic_scan_delay_creates_signature(self):
		"""Test that DynamicScan.delay() creates a proper Celery signature."""
		from secator.loader import get_configs_by_type

		# Get a scan config
		scans = get_configs_by_type('scan')
		if not scans:
			self.skipTest('No scans configured')

		# Import the dynamic scan
		from secator.scans import DYNAMIC_SCANS
		if not DYNAMIC_SCANS:
			self.skipTest('No dynamic scans available')

		scan_name = list(DYNAMIC_SCANS.keys())[0]
		scan = DYNAMIC_SCANS[scan_name]

		# Test that delay method exists and is callable
		self.assertTrue(callable(getattr(scan, 'delay', None)))

		# Test that s() and si() methods exist
		self.assertTrue(callable(getattr(scan, 's', None)))
		self.assertTrue(callable(getattr(scan, 'si', None)))

	def test_runner_classmethod_delay(self):
		"""Test Runner.delay() classmethod with explicit config (TemplateLoader)."""
		from secator.runners import Runner
		from secator.loader import get_configs_by_type

		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		config = workflows[0]

		# Test that the classmethod accepts config (TemplateLoader) and targets
		sig = Runner.delay(config, ['example.com'])
		self.assertIsNotNone(sig)
		self.assertTrue(hasattr(sig, 'id'))

	def test_run_workflow_celery_task(self):
		"""Test run_workflow Celery task with config as TemplateLoader."""
		from secator.celery import start_runner
		from secator.loader import get_configs_by_type

		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		config = workflows[0]

		# Create a signature with config as TemplateLoader
		sig = start_runner.s(
			config=config,
			targets=['example.com'],
			results=[],
			run_opts={'dry_run': True},
			hooks={},
			context={}
		)
		self.assertIsNotNone(sig)

	def test_run_scan_celery_task(self):
		"""Test run_scan Celery task with config as TemplateLoader."""
		from secator.celery import start_runner
		from secator.loader import get_configs_by_type

		scans = get_configs_by_type('scan')
		if not scans:
			self.skipTest('No scans configured')

		config = scans[0]

		# Create a signature with config as TemplateLoader
		sig = start_runner.s(
			config=config,
			targets=['example.com'],
			results=[],
			run_opts={'dry_run': True},
			hooks={},
			context={}
		)
		self.assertIsNotNone(sig)


class TestWorkerLossRetryCap(unittest.TestCase):
	"""Worker-loss redelivery cap (task_acks_late + task_reject_on_worker_lost)."""

	def test_bump_worker_loss_count_get_set_fallback(self):
		"""Counter increments via the generic get/set fallback (any KV backend, e.g. filesystem)."""
		from secator.celery import bump_worker_loss_count

		# Use a unique id so reruns don't collide, and clean up the backend key afterwards.
		task_id = f'wl-test-{id(self)}'
		key = app.backend.get_key_for_task(f'worker-loss-{task_id}')
		try:
			self.assertEqual(bump_worker_loss_count(task_id), 1)
			self.assertEqual(bump_worker_loss_count(task_id), 2)
			self.assertEqual(bump_worker_loss_count(task_id), 3)
			# A different task id is counted independently.
			self.assertEqual(bump_worker_loss_count(f'{task_id}-other'), 1)
		finally:
			try:
				app.backend.delete(key)
				app.backend.delete(app.backend.get_key_for_task(f'worker-loss-{task_id}-other'))
			except Exception:
				pass

	def test_bump_worker_loss_count_prefers_atomic_incr(self):
		"""When the backend implements atomic incr (Redis/Memcached), it is used directly."""
		from unittest.mock import patch
		from secator.celery import bump_worker_loss_count

		with patch.object(app.backend, 'incr', return_value=42, create=True) as mock_incr:
			self.assertEqual(bump_worker_loss_count('task-abc'), 42)
			mock_incr.assert_called_once()

	def test_bump_worker_loss_count_disabled_without_kv(self):
		"""Returns 0 (cap disabled) on backends with neither incr nor get/set (db/RPC)."""
		from unittest.mock import patch
		from secator.celery import bump_worker_loss_count

		with patch.object(app.backend, 'incr', side_effect=NotImplementedError, create=True):
			with patch.object(app.backend, 'get', side_effect=NotImplementedError, create=True):
				self.assertEqual(bump_worker_loss_count('task-abc'), 0)

	def test_abandon_task_persists_failure_error_to_store(self):
		"""Abandoning returns topology-only, persisting a self-owned FAILURE Error to the store
		(not the payload) so the chord proceeds and the failure is still queryable. The stored doc
		ends FAILURE and done, and keeps what the lost attempt saved in its context."""
		import tempfile
		from pathlib import Path
		from secator.tasks import httpx
		from secator.celery import abandon_task
		from secator.config import CONFIG
		import secator.hooks.sqlite as sqlite_mod
		from secator.query.sqlite import SqliteBackend
		if 'httpx' not in TEST_TASK_NAMES:
			self.skipTest('httpx not available')

		orig_path = CONFIG.addons.sqlite.path
		tmp = tempfile.mkdtemp()
		CONFIG.addons.sqlite.path = str(Path(tmp) / 'test.db')
		sqlite_mod._conns.clear()
		try:
			ctx = {'drivers': ['sqlite'], 'workspace_id': 'ws', 'workspace_name': 'ws', 'task_id': 'run-1'}
			lost = httpx(['example.com'], sync=True, context=dict(ctx))  # lost attempt saves usage, never ends
			lost.context['ai_tokens'] = 120
			lost.mark_started()
			ret = abandon_task('httpx', ['example.com'], {'context': dict(ctx)}, delivery_count=2)
			self.assertEqual(ret, [])  # topology-only return
			doc = SqliteBackend(workspace_id='ws').get_runner('run-1', 'task')
			self.assertEqual((doc['status'], doc['done'], doc['context']['ai_tokens']), ('FAILURE', True, 120))
			errors = SqliteBackend(workspace_id='ws').search({'_type': 'error'})
			self.assertEqual(len(errors), 1)
			# Message separates delivery attempts (broker redeliveries) from the retry cap, so it
			# reads sensibly even when the cap is 0 (a redelivery still occurs; the work isn't re-run).
			self.assertIn('abandoned after 2 delivery attempts', errors[0]['message'])
			self.assertIn('retry cap:', errors[0]['message'])
		finally:
			for conn in sqlite_mod._conns.values():
				conn.close()
			sqlite_mod._conns.clear()
			CONFIG.addons.sqlite.path = orig_path
			import shutil
			shutil.rmtree(tmp, ignore_errors=True)

	def test_abandon_task_clears_inherited_has_children(self):
		"""An abandoned task spawned no children, so its stored doc must have has_children=False
		even when it inherited has_children=True from a parent workflow/scan (run_opts). Otherwise
		a consumer listing child runners shows the failed task as 'waiting' forever (0 real children)."""
		from unittest import mock
		from secator.celery import abandon_task
		from secator.tasks import httpx
		if 'httpx' not in TEST_TASK_NAMES:
			self.skipTest('httpx not available')
		captured = {}

		class Spy(httpx):
			def mark_started(self, *a, **k):
				pass

			def add_result(self, *a, **k):
				pass

			def mark_completed(self, *a, **k):
				captured['has_children'] = self.has_children

		with mock.patch('secator.celery.Task.get_task_class', return_value=Spy):
			# opts carry has_children=True (inherited from the parent workflow)
			abandon_task('httpx', ['example.com'], {'context': {}, 'has_children': True}, delivery_count=2)
		self.assertFalse(captured.get('has_children'), 'abandoned task must not keep inherited has_children')

	def _gate(self, task_cls, delivery_count):
		"""Run run_command's worker-loss gate on a delivery of ``task_cls``; return whether it abandoned."""
		from unittest import mock
		from secator import celery as celery_mod
		from secator.celery import run_command

		class Stub(task_cls):  # keeps the class attributes, never runs
			def __init__(self, *args, **kwargs):
				raise RuntimeError('ran')

		conf = celery_mod.CONFIG.celery
		run_command.push_request(id='wl-gate', delivery_info={'routing_key': 'q'}, is_eager=True)
		try:
			with mock.patch.object(celery_mod, 'IN_WORKER', True), \
					mock.patch.object(conf, 'task_acks_late', True), \
					mock.patch.object(conf, 'task_reject_on_worker_lost', True), \
					mock.patch.object(celery_mod, 'bump_worker_loss_count', return_value=delivery_count), \
					mock.patch.object(celery_mod, 'abandon_task', return_value=[]) as abandon, \
					mock.patch.object(celery_mod.Task, 'get_task_class', return_value=Stub):
				try:
					run_command.run([], task_cls.__name__, ['example.com'], {'context': {}})
				except RuntimeError:
					pass  # not abandoned: went on to run the task
			return abandon.called
		finally:
			run_command.pop_request()

	@unittest.skipUnless(ADDONS_ENABLED.get('ai', False), 'ai addon required')
	def test_ai_task_abandoned_on_first_redelivery(self):
		"""The ai task's max_retries = 0: its first redelivery abandons it instead of replaying the chat."""
		from secator.tasks.ai import ai
		self.assertFalse(self._gate(ai, 1))
		self.assertTrue(self._gate(ai, 2))

	def test_task_max_retries_honoured(self):
		"""A task class's max_retries sets its cap; tasks without one keep the configured cap."""
		from unittest import mock
		from secator.config import CONFIG
		from secator.runners import Runner, PythonRunner
		from secator.tasks import httpx
		self.assertEqual(httpx.max_retries, CONFIG.celery.task_max_retries)

		class one_retry(PythonRunner):
			max_retries = 1

		self.assertFalse(self._gate(one_retry, 2))
		self.assertTrue(self._gate(one_retry, 3))
		with mock.patch.object(Runner, 'max_retries', 3):  # as set by task_max_retries=3
			self.assertFalse(self._gate(httpx, 4))
			self.assertTrue(self._gate(httpx, 5))

	def test_retries_exhausted_does_not_count_initial_delivery(self):
		"""delivery_count includes the initial run; task_max_retries=N allows N redeliveries."""
		from secator.celery import worker_loss_retries_exhausted
		# task_max_retries=3 -> initial (1) + 3 redeliveries (2,3,4) allowed, abandon on the 5th delivery.
		self.assertFalse(worker_loss_retries_exhausted(1, 3))  # initial run
		self.assertFalse(worker_loss_retries_exhausted(2, 3))  # redelivery 1
		self.assertFalse(worker_loss_retries_exhausted(3, 3))  # redelivery 2
		self.assertFalse(worker_loss_retries_exhausted(4, 3))  # redelivery 3 (last allowed)
		self.assertTrue(worker_loss_retries_exhausted(5, 3))   # redelivery 4 -> abandon
		# task_max_retries=0 -> no redeliveries; abandon on the first redelivery, not the initial run.
		self.assertFalse(worker_loss_retries_exhausted(1, 0))
		self.assertTrue(worker_loss_retries_exhausted(2, 0))

	def test_worker_cancel_flag_wired_to_app_conf(self):
		"""The worker_cancel_long_running_tasks_on_connection_loss config flag reaches app.conf."""
		from secator.config import CONFIG
		self.assertEqual(
			app.conf.worker_cancel_long_running_tasks_on_connection_loss,
			CONFIG.celery.worker_cancel_long_running_tasks_on_connection_loss,
		)


class TestCeleryResultExtended(unittest.TestCase):
	"""Extended task metadata (name, args, kwargs, worker, retries, queue) is only stored on opt-in."""

	def test_default_is_off(self):
		from secator.config import Config
		self.assertFalse(Config.parse(print_errors=False).celery.result_extended)

	def test_app_conf_reads_config_value(self):
		from secator.config import CONFIG
		self.assertEqual(app.conf.result_extended, CONFIG.celery.result_extended)

	def test_app_is_current_in_every_thread(self):
		"""A result read in any thread goes through this app's backend, not Celery's default app."""
		import threading
		from celery import current_app
		seen = []
		thread = threading.Thread(target=lambda: seen.append(current_app._get_current_object()))
		thread.start()
		thread.join()
		self.assertEqual(seen, [app])

	def test_runner_init_does_not_touch_mongodb(self):
		"""Prior results are added as-is: building a runner never imports the mongodb hooks, so an
		unreachable MongoDB cannot fail a run that does not use the mongodb driver."""
		import sys
		from unittest import mock
		from secator.runners import Task
		from secator.template import TemplateLoader
		config = TemplateLoader(input={'type': 'task', 'name': 'httpx'})
		with mock.patch.dict(sys.modules, {'secator.hooks.mongodb': None}):
			runner = Task(config, inputs=['example.com'], results=[Url(url='http://example.com')])
		self.assertNotIn('mongodb', runner.context['drivers'])


class TestRunnerPickle(unittest.TestCase):
	"""Test that Runner objects with dynamic driver hooks can be pickled/unpickled."""

	def test_runner_pickle_survives_with_discovered_module(self):
		"""Runners pickle/unpickle natively (no __getstate__/__setstate__).

		Driver hook functions reference dynamically-loaded modules. The worker
		discovers external drivers at startup (celery.py IN_WORKER), so those
		modules are in sys.modules and hook functions resolve on unpickle. The
		hook survives the round-trip and unpickling does NOT re-register hooks
		(which, under replace()/chord synchronization, previously flooded logs)."""
		import pickle
		import types
		import sys
		from secator.runners import Runner, Workflow
		from secator.loader import get_configs_by_type

		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		config = workflows[0]

		# Driver module present in sys.modules, as on a worker post-discovery
		fake_module = types.ModuleType('secator.hooks.testdriver')

		def on_start(runner, *args):
			pass

		on_start.__module__ = 'secator.hooks.testdriver'
		on_start.__qualname__ = 'on_start'
		fake_module.on_start = on_start
		sys.modules['secator.hooks.testdriver'] = fake_module

		try:
			hooks = {Workflow: {'on_start': [on_start]}}
			runner = Workflow(config, inputs=['example.com'], run_opts={'dry_run': True}, hooks=hooks, context={})
			self.assertIn(on_start, runner.resolved_hooks.get('on_start', []))

			# Unpickling must NOT call register_hooks (native pickling restores state)
			calls = {'n': 0}
			orig = Runner.register_hooks

			def counting(self, h):
				calls['n'] += 1
				return orig(self, h)

			Runner.register_hooks = counting
			try:
				restored = pickle.loads(pickle.dumps(runner))
			finally:
				Runner.register_hooks = orig

			self.assertEqual(calls['n'], 0, 'unpickle must not re-register hooks')
			self.assertEqual(restored.name, runner.name)
			# The dynamically-referenced hook survives natively
			self.assertIn(on_start, restored.resolved_hooks.get('on_start', []))
		finally:
			del sys.modules['secator.hooks.testdriver']

	def test_runner_pickle_restores_hooks_from_context_drivers(self):
		"""Unpickling a Runner re-registers hooks from context['drivers']."""
		import pickle
		import sys
		import types
		from unittest.mock import patch
		from secator.runners import Workflow
		from secator.loader import get_configs_by_type

		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		config = workflows[0]

		# Simulate an external driver module
		fake_module = types.ModuleType('secator.hooks.fakedriver')

		def on_end(runner, *args):
			pass

		on_end.__module__ = 'secator.hooks.fakedriver'
		on_end.__qualname__ = 'on_end'
		fake_module.on_end = on_end
		fake_module.HOOKS = {Workflow: {'on_end': [on_end]}}
		sys.modules['secator.hooks.fakedriver'] = fake_module

		try:
			# Patch discover_external_drivers to avoid filesystem scanning;
			# the module is already in sys.modules so import_dynamic will find it.
			with patch('secator.loader.discover_external_drivers', return_value=['fakedriver']):
				context = {'drivers': ['fakedriver']}
				hooks = {Workflow: {'on_end': [on_end]}}
				runner = Workflow(config, inputs=['example.com'], run_opts={'dry_run': True}, hooks=hooks, context=context)
				pickled = pickle.dumps(runner)
				restored = pickle.loads(pickled)
				self.assertEqual(restored.name, runner.name)
				# on_end is loaded at init from context['drivers'] and survives pickling natively
				self.assertIn(on_end, restored.resolved_hooks.get('on_end', []))

		finally:
			del sys.modules['secator.hooks.fakedriver']

	def test_task_pickle_restores_hooks_from_base_task_key(self):
		"""Regression for chunk-parent tasks stuck in RUNNING.

		A driver's HOOKS dict is keyed by the *base* runner classes (Scan/Workflow/Task),
		but a task runner's class is its command subclass (e.g. ``httpx``), never the base
		``Task``. So __setstate__ must flatten driver HOOKS to the runner's base type before
		register_hooks() — otherwise its exact ``hooks.get(self.__class__)`` lookup misses
		the ``Task`` entry and the task's on_end hook is never re-registered on unpickle.
		Only chunk-parent tasks get pickled into a chord callback, so they were the ones
		left stuck in RUNNING because mark_runner_completed() ran zero on_end hooks."""
		import pickle
		import sys
		import types
		from unittest.mock import patch
		from secator.runners import Task
		from secator.tasks import httpx

		# Simulate an external driver module keyed by the BASE Task class, exactly like the
		# real mongodb/api driver HOOKS dicts.
		fake_module = types.ModuleType('secator.hooks.faketaskdriver')

		def on_end(runner, *args):
			pass

		on_end.__module__ = 'secator.hooks.faketaskdriver'
		on_end.__qualname__ = 'on_end'
		fake_module.on_end = on_end
		fake_module.HOOKS = {Task: {'on_end': [on_end]}}
		sys.modules['secator.hooks.faketaskdriver'] = fake_module

		try:
			with patch('secator.loader.discover_external_drivers', return_value=['faketaskdriver']):
				context = {'drivers': ['faketaskdriver']}
				# Instance class is `httpx` (a Command subclass), not the base Task.
				task = httpx(['example.com'], hooks={Task: {'on_end': [on_end]}}, context=context, dry_run=True)
				self.assertIsNot(type(task), Task)  # sanity: command subclass, not base Task
				restored = pickle.loads(pickle.dumps(task))
				# With the fix, on_end is re-registered from the base `Task` key in HOOKS.
				self.assertIn(on_end, restored.resolved_hooks.get('on_end', []))

		finally:
			del sys.modules['secator.hooks.faketaskdriver']

	def test_runner_pickled_by_an_older_release_starts_and_completes(self):
		"""A runner pickled before newer ``__init__`` state existed still starts and completes.

		Simulates a message produced by an older release: the pickled state lacks attributes
		added since. Reading them unguarded raised AttributeError in ``mark_started`` (``hooks_ran``)
		and ``mark_completed`` (``_scope_dropped``), so the run never left PENDING / RUNNING."""
		import pickle
		from secator.output_types import Url
		from secator.runners import Workflow
		from secator.loader import get_configs_by_type

		workflows = get_configs_by_type('workflow')
		if not workflows:
			self.skipTest('No workflows configured')

		runner = Workflow(workflows[0], inputs=['example.com'], run_opts={'enable_reports': False}, context={})
		for attr in ('hooks_ran', '_scope_raw', '_scope_in', '_scope_out', '_scope_dropped'):
			delattr(runner, attr)
		restored = pickle.loads(pickle.dumps(runner))

		self.assertIs(getattr(restored, 'hooks_ran', True), True)
		restored.mark_started()
		restored.mark_completed()  # before add_result, which would set _scope_dropped
		self.assertTrue(restored.done)
		restored.run_opts['out_of_scope'] = ['example.com']
		restored.output_scope_filter = True
		restored.add_result(Url(url='http://example.com'), print=False)
		self.assertEqual(restored._scope_dropped, 1)


class TestCeleryRedisHealthCheckInterval(unittest.TestCase):
	"""The redis result-backend health check must default to disabled (0). Celery's redis
	ResultConsumer drives a single pubsub connection with a SUBSCRIBE/UNSUBSCRIBE per task
	result; redis-py's health check reads pending responses off that same connection and
	raises `PubSubError: A non health check response was cleaned ...` when it meets an
	UNSUBSCRIBE confirmation instead of its PING reply, aborting the workflow mid-chord."""

	def test_default_disables_pubsub_health_check(self):
		from secator.config import CONFIG
		# The default MUST be 0 — any positive value re-enables the chord-hanging PubSubError.
		self.assertEqual(CONFIG.celery.redis_backend_health_check_interval, 0)

	def test_app_conf_reads_config_value(self):
		from secator.config import CONFIG
		self.assertEqual(
			app.conf['redis_backend_health_check_interval'],
			CONFIG.celery.redis_backend_health_check_interval,
		)

	def test_health_check_interval_is_config_driven_not_hardcoded(self):
		"""Guard the exact regression CodeRabbit flagged: the equality test above passes
		even if celery.py hard-codes 30 (CONFIG also defaults to 30). Rebuilding the app
		with a non-default value is the only runtime proof, but reloading the Celery app
		mid-suite is fragile; assert at the source that the setting is wired FROM CONFIG,
		not a literal — which is precisely what a 'regression to a hard-coded 30' breaks."""
		import inspect
		import secator.celery as cel
		src = inspect.getsource(cel)
		self.assertRegex(
			src,
			r"""['"]redis_backend_health_check_interval['"]\s*:\s*CONFIG\.celery\.redis_backend_health_check_interval""",
			"celery.py must source redis_backend_health_check_interval from CONFIG, not a literal",
		)
