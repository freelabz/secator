# tests/unit/test_sqlite_driver.py

import tempfile
import unittest
from pathlib import Path


class SqliteTestBase(unittest.TestCase):
	"""Points the sqlite driver at a temp DB and resets the connection cache."""

	def setUp(self):
		import secator.hooks.sqlite as sqlite_mod
		from secator.config import CONFIG
		self.sqlite_mod = sqlite_mod
		self.temp_dir = tempfile.mkdtemp()
		self.db_path = str(Path(self.temp_dir) / 'test.db')
		self._orig_path = CONFIG.addons.sqlite.path
		CONFIG.addons.sqlite.path = self.db_path
		sqlite_mod._conns.clear()

	def tearDown(self):
		import shutil
		from secator.config import CONFIG
		for conn in self.sqlite_mod._conns.values():
			conn.close()
		self.sqlite_mod._conns.clear()
		CONFIG.addons.sqlite.path = self._orig_path
		shutil.rmtree(self.temp_dir)


class TestSqliteConnection(SqliteTestBase):
	def test_schema_created(self):
		conn = self.sqlite_mod.get_sqlite_conn()
		tables = {
			r[0] for r in conn.execute(
				"SELECT name FROM sqlite_master WHERE type='table'").fetchall()
		}
		self.assertEqual({'findings', 'tasks', 'workflows', 'scans'}, tables & {'findings', 'tasks', 'workflows', 'scans'})

	def test_wal_mode(self):
		conn = self.sqlite_mod.get_sqlite_conn()
		mode = conn.execute('PRAGMA journal_mode').fetchone()[0]
		self.assertEqual(mode.lower(), 'wal')

	def test_regexp_function_registered(self):
		conn = self.sqlite_mod.get_sqlite_conn()
		row = conn.execute("SELECT 'CVE-2026-1' REGEXP 'CVE-2026'").fetchone()
		self.assertEqual(row[0], 1)
		row = conn.execute("SELECT 'foo' REGEXP 'CVE'").fetchone()
		self.assertEqual(row[0], 0)

	def test_regexp_none_value(self):
		self.assertFalse(self.sqlite_mod._regexp('CVE', None))

	def test_regexp_none_pattern(self):
		self.assertFalse(self.sqlite_mod._regexp(None, 'CVE-2026'))

	def test_regexp_invalid_pattern_returns_false(self):
		# An unbalanced group is an invalid regex; should be swallowed (return False), not raise.
		self.assertFalse(self.sqlite_mod._regexp('(unclosed', 'anything'))

	def test_regexp_leading_wildcard_stripped(self):
		self.assertTrue(self.sqlite_mod._regexp('*CVE', 'a-CVE-2026'))


class TestComputeDuplicateUpdates(unittest.TestCase):
	def _finding(self, uuid_, url, fp=False, related=None):
		from secator.output_types import Url
		item = Url(url=url, _context={'workspace_id': 'ws1', 'workspace_duplicate': False})
		item._uuid = uuid_
		item._related = related or []
		item.is_false_positive = fp
		return item

	def test_marks_duplicates(self):
		from secator.hooks._dedup import compute_duplicate_updates
		a = self._finding('u1', 'http://x/a')
		b = self._finding('u2', 'http://x/a')  # duplicate of a
		c = self._finding('u3', 'http://x/c')  # unique
		updates = compute_duplicate_updates([], [a, b, c], copy_fields=[])
		# The first item keeps workspace_duplicate False and lists its duplicates
		self.assertFalse(updates['u1']['_context.workspace_duplicate'])
		self.assertIn('u2', updates['u1']['_related'])
		self.assertTrue(updates['u1']['_tagged'])
		# The duplicate is flagged
		self.assertTrue(updates['u2']['_context.workspace_duplicate'])
		self.assertTrue(updates['u2']['_tagged'])
		# Unique item is not a duplicate
		self.assertFalse(updates['u3']['_context.workspace_duplicate'])

	def test_no_duplicates(self):
		from secator.hooks._dedup import compute_duplicate_updates
		a = self._finding('u1', 'http://x/a')
		b = self._finding('u2', 'http://x/b')
		updates = compute_duplicate_updates([], [a, b], copy_fields=[])
		self.assertFalse(updates['u1']['_context.workspace_duplicate'])
		self.assertFalse(updates['u2']['_context.workspace_duplicate'])

	def test_workspace_duplicate_path(self):
		from secator.hooks._dedup import compute_duplicate_updates
		# An already-tagged workspace finding 'w1' matches a new untagged item 'u1' (same url).
		# w1 carries its own _related history ['old'].
		ws_finding = self._finding('w1', 'http://x/a', related=['old'])
		new_item = self._finding('u1', 'http://x/a')
		updates = compute_duplicate_updates([ws_finding], [new_item], copy_fields=[])
		# The new item is the main, not a duplicate, and is tagged.
		self.assertFalse(updates['u1']['_context.workspace_duplicate'])
		self.assertTrue(updates['u1']['_tagged'])
		# It relates to the matching workspace finding and inherits its _related history.
		self.assertIn('w1', updates['u1']['_related'])
		self.assertIn('old', updates['u1']['_related'])
		# The matching workspace finding is flagged as a duplicate.
		self.assertTrue(updates['w1']['_context.workspace_duplicate'])
		self.assertTrue(updates['w1']['_tagged'])

	def test_copy_fields_from_previous_main(self):
		from secator.hooks._dedup import compute_duplicate_updates
		# Previous main (workspace) finding has a non-empty field; new item lacks it -> copied.
		ws_finding = self._finding('w1', 'http://x/a')
		ws_finding.host = 'example.com'  # non-empty on previous main
		new_item = self._finding('u1', 'http://x/a')
		new_item.host = ''  # empty on new item -> should be filled from previous
		updates = compute_duplicate_updates([ws_finding], [new_item], copy_fields=['host'])
		self.assertEqual(updates['u1'].get('host'), 'example.com')


class TestSqliteOffset(SqliteTestBase):
	def _seed(self, n):
		from secator.hooks import sqlite as mod
		from secator.output_types import Url

		class FakeRunner:
			def __init__(self):
				self.config = type('C', (), {'name': 'httpx'})()
				self.context = {'workspace_id': 'ws1'}

		runner = FakeRunner()
		for i in range(n):
			mod.update_finding(runner, Url(url=f'http://x/{i}', _context={'workspace_id': 'ws1'}))

	def test_offset_pages_via_native_offset(self):
		from secator.query.sqlite import SqliteBackend
		self._seed(10)
		b = SqliteBackend(workspace_id='ws1')
		page1 = b.search({'_type': 'url'}, limit=3, offset=0)
		page2 = b.search({'_type': 'url'}, limit=3, offset=3)
		self.assertEqual(len(page1), 3)
		self.assertEqual(len(page2), 3)
		# disjoint pages
		u1 = {r['url'] for r in page1}
		u2 = {r['url'] for r in page2}
		self.assertEqual(u1 & u2, set())

	def test_offset_unlimited(self):
		from secator.query.sqlite import SqliteBackend
		self._seed(5)
		b = SqliteBackend(workspace_id='ws1')
		# limit=0 (unlimited) + offset still skips.
		self.assertEqual(len(b.search({'_type': 'url'}, limit=0, offset=2)), 3)


class TestSqliteNotes(SqliteTestBase):
	def test_identical_notes_keep_their_own_uuid(self):
		from secator.query.sqlite import SqliteBackend
		b = SqliteBackend(workspace_id='ws1')
		note = {'target_type': 'url', 'target_key': {'url': 'http://x'}, 'body': 'same', '_context': {'workspace_id': 'ws1'}}
		b._execute_create_note(dict(note))
		b._execute_create_note(dict(note))
		uuids = {n['_uuid'] for n in b.list_notes()}
		self.assertEqual(len(uuids), 2)

	def test_no_table_lists_none_and_read_failure_returns_none(self):
		from unittest import mock
		from secator.query.sqlite import SqliteBackend
		b = SqliteBackend(workspace_id='ws1')
		self.assertEqual(b.list_notes(), [])
		with mock.patch.object(SqliteBackend, '_get_conn', side_effect=OSError('locked')):
			self.assertIsNone(b.list_notes())


class TestSqliteHooks(SqliteTestBase):
	def _make_finding(self, url):
		from secator.output_types import Url
		return Url(url=url, _context={'workspace_id': 'ws1', 'workspace_duplicate': False})

	def test_update_finding_inserts_and_assigns_uuid(self):
		from secator.hooks import sqlite as mod
		from secator.query.sqlite import SqliteBackend

		class FakeRunner:
			def __init__(self):
				self.config = type('C', (), {'name': 'httpx'})()
				self.context = {'workspace_id': 'ws1'}

		runner = FakeRunner()
		item = self._make_finding('http://x/a')
		self.assertEqual(item._uuid, '')
		returned = mod.update_finding(runner, item)
		self.assertTrue(returned._uuid)  # uuid assigned

		results = SqliteBackend(workspace_id='ws1').search({'_type': 'url'})
		self.assertEqual(len(results), 1)
		self.assertEqual(results[0]['url'], 'http://x/a')

	def test_update_runner_inserts_and_stores_id(self):
		import uuid
		from secator.hooks import sqlite as mod

		class FakeRunner:
			def __init__(self):
				self.config = type('C', (), {'type': 'task', 'name': 'httpx'})()
				# {type}_id is minted by the runner core (Runner.__init__); the driver only persists.
				self.context = {'workspace_id': 'ws1', 'task_id': str(uuid.uuid4())}
				self.status = 'RUNNING'

			def toDict(self):
				return {'name': 'httpx', 'status': self.status, 'chunk': None}

		runner = FakeRunner()
		mod.update_runner(runner)
		self.assertIn('task_id', runner.context)
		task_id = runner.context['task_id']

		conn = mod.get_sqlite_conn()
		row = conn.execute("SELECT workspace_id FROM tasks WHERE id=?", (task_id,)).fetchone()
		self.assertIsNotNone(row)
		self.assertEqual(row[0], 'ws1')

		# Second call updates the same row (no new id)
		runner.status = 'SUCCESS'
		mod.update_runner(runner)
		self.assertEqual(runner.context['task_id'], task_id)
		count = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
		self.assertEqual(count, 1)

	def test_tag_duplicates(self):
		from secator.hooks import sqlite as mod

		class FakeRunner:
			def __init__(self):
				self.config = type('C', (), {'name': 'httpx'})()
				self.context = {'workspace_id': 'ws1'}

		runner = FakeRunner()
		mod.update_finding(runner, self._make_finding('http://x/a'))
		mod.update_finding(runner, self._make_finding('http://x/a'))  # duplicate
		mod.update_finding(runner, self._make_finding('http://x/b'))

		# tag_duplicates is a Celery @shared_task: the registry caches the task whose
		# function globals may bind a *stale* CONFIG object after another test calls
		# clear_modules() (which drops secator.config from sys.modules). Point that exact
		# CONFIG at our temp DB so the task reads/writes the same database this test set up.
		mod.tag_duplicates.run.__globals__['CONFIG'].addons.sqlite.path = self.db_path
		mod.tag_duplicates('ws1')

		conn = mod.get_sqlite_conn(self.db_path)
		dup_count = conn.execute(
			"SELECT COUNT(*) FROM findings WHERE json_extract(data,'$._context.workspace_duplicate')=1"
		).fetchone()[0]
		self.assertEqual(dup_count, 1)
		tagged = conn.execute("SELECT COUNT(*) FROM findings WHERE _tagged=1").fetchone()[0]
		self.assertEqual(tagged, 3)

	def test_reinsert_keeps_column_and_json_consistent(self):
		from secator.hooks import sqlite as mod

		class FakeRunner:
			def __init__(self):
				self.config = type('C', (), {'name': 'httpx'})()
				self.context = {'workspace_id': 'ws1'}

		runner = FakeRunner()
		item = self._make_finding('http://x/a')
		mod.update_finding(runner, item)
		# Simulate tagging: mark it tagged + duplicate via the dedup apply path.
		conn = mod.get_sqlite_conn()
		mod._apply_finding_update(conn, item._uuid, {
			'_tagged': True, '_context.workspace_duplicate': True,
		})
		conn.commit()
		# Re-save the SAME finding (same uuid) with a fresh/stale in-memory item.
		mod.update_finding(runner, item)
		# Column and JSON must agree (no drift): both reflect the re-saved payload.
		row = conn.execute(
			"SELECT _tagged, json_extract(data, '$._tagged') FROM findings WHERE uuid=?",
			(item._uuid,)).fetchone()
		self.assertEqual(int(bool(row[0])), int(bool(row[1])))

	def test_hooks_structure(self):
		from secator.hooks import sqlite as mod
		from secator.runners import Scan, Task, Workflow
		self.assertIn(Task, mod.HOOKS)
		self.assertIn(Workflow, mod.HOOKS)
		self.assertIn(Scan, mod.HOOKS)
		self.assertIn('on_item', mod.HOOKS[Task])


class TestWriteModelOnItem(SqliteTestBase):
	"""Write-model: the store driver's on_item persists for EVERY runner type (Task/Workflow/Scan),
	so execution outputs (Info/Warning/Target) emitted by a Workflow/Scan land in the store through
	the one add_result path — no persist_execution_items shim."""

	def test_on_item_registered_for_all_runner_types(self):
		from secator.hooks import sqlite as mod
		from secator.runners import Scan, Task, Workflow
		for cls in (Task, Workflow, Scan):
			self.assertIn('on_item', mod.HOOKS[cls])
			self.assertIn(mod.update_finding, mod.HOOKS[cls]['on_item'])

	def test_workflow_execution_item_persisted_via_on_item(self):
		from secator.hooks import sqlite as mod
		from secator.output_types import Warning
		from secator.query.sqlite import SqliteBackend

		class FakeWorkflow:
			config = type('C', (), {'type': 'workflow', 'name': 'host_recon'})()
			context = {'workspace_id': 'ws1'}
		mod.update_finding(FakeWorkflow(), Warning(message='state exceeds 16MB', _context={'workspace_id': 'ws1'}))
		results = SqliteBackend(workspace_id='ws1').search({'_type': 'warning'})
		self.assertEqual(len(results), 1)
		self.assertEqual(results[0]['message'], 'state exceeds 16MB')


class TestSqliteBuildWhere(unittest.TestCase):
	"""Query-dict -> SQL WHERE translation (pure, no DB)."""

	def test_nin_with_none_guards_null(self):
		# Regression: `x NOT IN (..., NULL, ...)` is NULL (never TRUE) in SQL 3-valued
		# logic, so a None in the $nin list would drop every row — breaking bare
		# truthiness checks (_TRUTHY uses $nin: [None, '', False, 0]). The None must be
		# pulled out into an explicit `IS NOT NULL` guard, NOT IN only the non-null values.
		from secator.query.sqlite import _build_where
		sql, params = _build_where({'verified': {'$nin': [None, '', False, 0]}})
		self.assertIn('IS NOT NULL', sql)
		self.assertIn('NOT IN (?, ?, ?)', sql)  # only the 3 non-null values
		self.assertNotIn(None, params)
		self.assertEqual(params, ['', False, 0])

	def test_nin_without_none_unchanged(self):
		from secator.query.sqlite import _build_where
		sql, params = _build_where({'status': {'$nin': ['a', 'b']}})
		self.assertIn('NOT IN (?, ?)', sql)
		self.assertNotIn('IS NOT NULL', sql)
		self.assertEqual(params, ['a', 'b'])

	def test_nin_only_none_is_null_guard_only(self):
		from secator.query.sqlite import _build_where
		sql, params = _build_where({'verified': {'$nin': [None]}})
		self.assertIn('IS NOT NULL', sql)
		self.assertNotIn('NOT IN', sql)
		self.assertEqual(params, [])
