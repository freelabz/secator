"""The ai task's --all-workspaces option: read tools search every workspace, everything else stays pinned.

Two synthetic workspaces (``alpha`` and ``beta``) on each backend. The default engine only reads the
run's workspace; the cross-workspace engine reads both and refuses writes; findings the model adds,
updates and child runners stay in the run's workspace.
"""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secator.ai.actions import ActionContext
from secator.ai.tools.base import Call
from secator.ai.tools.pipeline import dispatch
from secator.query import QueryEngine
from secator.query.api import ApiBackend
from secator.query.json import match_query
from secator.query.mongodb import MongoDBBackend


def _vuln(uuid, workspace, name):
	return {
		'_type': 'vulnerability', '_uuid': uuid, 'name': name, 'matched_at': f'http://{workspace}.test',
		'severity': 'high', '_timestamp': 1, '_context': {'workspace_id': workspace, 'workspace_name': workspace},
	}


DOCS = [_vuln('uuid-a', 'alpha', 'vuln in alpha'), _vuln('uuid-b', 'beta', 'vuln in beta')]


def _names(results):
	return sorted(r['name'] for r in results)


class _JsonStore:
	"""Two workspace dirs of ndjson reports in a temp reports dir (temp HOME too)."""

	def setUp(self):
		from secator.config import CONFIG
		self.tmp = tempfile.mkdtemp()
		self.reports = Path(self.tmp) / 'reports'
		for doc in DOCS:
			ws = doc['_context']['workspace_name']
			run_dir = self.reports / ws / 'tasks' / '0'
			run_dir.mkdir(parents=True)
			# local records may not carry a workspace: the backend names it from the folder
			rec = {**doc, '_context': {'task_id': f'task-{ws}'}}
			(run_dir / 'results.ndjson').write_text(json.dumps(rec) + '\n')
			info = {'name': 'httpx', 'status': 'SUCCESS', 'start_time': 1, 'has_parent': False,
			        'config': {'type': 'task'}, 'context': {'task_id': f'task-{ws}', 'workspace_name': ws}}
			(run_dir / 'report.json').write_text(json.dumps({'info': info, 'results': {}}))
		self._patches = [
			mock.patch.dict('os.environ', {'HOME': self.tmp}),
			mock.patch.object(CONFIG.dirs, 'reports', self.reports),
		]
		for p in self._patches:
			p.start()

	def tearDown(self):
		for p in reversed(self._patches):
			p.stop()
		shutil.rmtree(self.tmp, ignore_errors=True)

	def context(self):
		return {'drivers': [], 'workspace_id': 'alpha', 'workspace_name': 'alpha'}


class _SqliteStore:
	"""Both workspaces in one temp sqlite db (the sqlite store holds every workspace)."""

	def setUp(self):
		import secator.hooks.sqlite as sqlite_mod
		from secator.config import CONFIG
		self.sqlite_mod = sqlite_mod
		self.tmp = tempfile.mkdtemp()
		self._orig = CONFIG.addons.sqlite.path
		CONFIG.addons.sqlite.path = str(Path(self.tmp) / 'test.db')
		sqlite_mod._conns.clear()
		conn = sqlite_mod.get_sqlite_conn()
		for doc in DOCS:
			conn.execute('INSERT INTO findings (uuid, type, workspace_id, data) VALUES (?, ?, ?, ?)',
			             (doc['_uuid'], doc['_type'], doc['_context']['workspace_id'], json.dumps(doc)))
			ws = doc['_context']['workspace_id']
			runner = {'name': 'httpx', 'status': 'SUCCESS', 'start_time': 1,
			          'context': {'task_id': f'task-{ws}', 'workspace_id': ws, 'workspace_name': ws}}
			conn.execute('INSERT INTO tasks (id, workspace_id, data) VALUES (?, ?, ?)',
			             (f'task-{ws}', ws, json.dumps(runner)))
		conn.commit()

	def tearDown(self):
		from secator.config import CONFIG
		for conn in self.sqlite_mod._conns.values():
			conn.close()
		self.sqlite_mod._conns.clear()
		CONFIG.addons.sqlite.path = self._orig
		shutil.rmtree(self.tmp, ignore_errors=True)

	def context(self):
		return {'drivers': ['sqlite'], 'workspace_id': 'alpha', 'workspace_name': 'alpha'}


class _Behaviour:
	"""What every backend must do."""

	def test_default_engine_stays_pinned(self):
		results = QueryEngine('alpha', context=self.context()).search({'_type': 'vulnerability'})
		self.assertEqual(_names(results), ['vuln in alpha'])

	def test_all_workspaces_engine_reads_both(self):
		engine = QueryEngine('alpha', context=self.context(), all_workspaces=True)
		results = engine.search({'_type': 'vulnerability'})
		self.assertEqual(_names(results), ['vuln in alpha', 'vuln in beta'])
		self.assertEqual(engine.count({'_type': 'vulnerability'}), 2)
		self.assertEqual(sorted(r['_context']['workspace_name'] for r in results), ['alpha', 'beta'])

	def test_all_workspaces_engine_filters_by_workspace_name(self):
		engine = QueryEngine('alpha', context=self.context(), all_workspaces=True)
		results = engine.search({'_type': 'vulnerability', '_context.workspace_name': 'beta'})
		self.assertEqual(_names(results), ['vuln in beta'])

	def test_all_workspaces_engine_refuses_writes(self):
		engine = QueryEngine('alpha', context=self.context(), all_workspaces=True)
		with self.assertRaises(PermissionError):
			engine.update({'_uuid': 'uuid-b'}, {'$set': {'name': 'x'}})
		with self.assertRaises(PermissionError):
			engine.create_note({'target_type': 'vulnerability', 'body': 'x'})
		with self.assertRaises(PermissionError):
			engine.search({}, include_internal=True)

	def _ctx(self, all_workspaces):
		return ActionContext(targets=[], model='m', context=self.context(), all_workspaces=all_workspaces)

	def _query(self, ctx):
		items = list(dispatch(Call('query_workspace', {'query': {'_type': 'vulnerability'}, 'description': 'q'}), ctx))
		return [i for i in items if isinstance(i, dict) and i.get('_type') == 'vulnerability']

	def test_query_workspace_tool_default_pinned(self):
		results = self._query(self._ctx(False))
		self.assertEqual(_names(results), ['vuln in alpha'])
		self.assertTrue(all('_workspace' not in r for r in results))

	def test_query_workspace_tool_all_workspaces_names_the_workspace(self):
		results = self._query(self._ctx(True))
		self.assertEqual(sorted((r['name'], r['_workspace']) for r in results),
		                 [('vuln in alpha', 'alpha'), ('vuln in beta', 'beta')])

	def test_list_runners_tool(self):
		def runs(ctx):
			items = list(dispatch(Call('list_runners', {'runner_type': 'task'}), ctx))
			return sorted(r.get('_workspace', '-') for r in items if isinstance(r, dict) and r.get('run_id'))
		self.assertEqual(runs(self._ctx(False)), ['-'])
		self.assertEqual(runs(self._ctx(True)), ['alpha', 'beta'])

	def test_get_runner_tool_reads_other_workspace_only_with_flag(self):
		call = {'runner_id': 'task-beta', 'runner_type': 'task'}
		pinned = list(dispatch(Call('get_runner', call), self._ctx(False)))
		self.assertFalse([i for i in pinned if isinstance(i, dict) and i.get('_type') == 'runner_status'])
		found = [i for i in dispatch(Call('get_runner', call), self._ctx(True))
		         if isinstance(i, dict) and i.get('_type') == 'runner_status']
		self.assertEqual(len(found), 1)
		self.assertEqual(found[0]['_workspace'], 'beta')

	def test_update_finding_stays_pinned_with_flag(self):
		ctx = self._ctx(True)
		items = list(dispatch(Call('update_finding', {
			'_uuid': 'uuid-b', 'fields': {'name': 'renamed'}, 'description': 'u'}), ctx))
		self.assertFalse([i for i in items if isinstance(i, dict) and i.get('name') == 'renamed'])
		results = QueryEngine('beta', context={**self.context(), 'workspace_id': 'beta', 'workspace_name': 'beta'}) \
			.search({'_uuid': 'uuid-b'})
		self.assertEqual(_names(results), ['vuln in beta'])

	def test_add_finding_stays_in_current_workspace(self):
		from secator.output_types import Vulnerability
		ctx = self._ctx(True)
		items = list(dispatch(Call('add_finding', {
			'_type': 'vulnerability', 'description': 'a',
			'fields': {'name': 'new', 'matched_at': 'http://alpha.test', 'severity': 'low'}}), ctx))
		added = [i for i in items if isinstance(i, Vulnerability)]
		self.assertEqual(len(added), 1)
		self.assertEqual(added[0]._context['workspace_id'], 'alpha')


class TestJsonAllWorkspaces(_JsonStore, _Behaviour, unittest.TestCase):

	def test_update_finding_stays_pinned_with_flag(self):  # json: the beta workspace is read by its folder
		ctx = self._ctx(True)
		list(dispatch(Call('update_finding', {'_uuid': 'uuid-b', 'fields': {'name': 'renamed'}, 'description': 'u'}), ctx))
		results = QueryEngine('beta', context={'drivers': [], 'workspace_name': 'beta'}).search({'_uuid': 'uuid-b'})
		self.assertEqual(_names(results), ['vuln in beta'])

	def test_ambiguous_report_id_is_refused_across_workspaces(self):
		items = list(dispatch(Call('get_runner', {'runner_id': 'tasks/0', 'runner_type': 'task'}), self._ctx(True)))
		self.assertFalse([i for i in items if isinstance(i, dict) and i.get('_type') == 'runner_status'])
		self.assertTrue([i for i in items if 'several workspaces' in str(getattr(i, 'message', ''))])
		pinned = [i for i in dispatch(Call('get_runner', {'runner_id': 'tasks/0', 'runner_type': 'task'}), self._ctx(False))
		          if isinstance(i, dict) and i.get('_type') == 'runner_status']
		self.assertEqual(len(pinned), 1)

	def test_run_dir_hint_is_ignored_across_workspaces(self):
		context = {**self.context(), 'report_dir': str(self.reports / 'alpha' / 'tasks' / '0')}
		self.assertEqual(_names(QueryEngine('alpha', context=context).search({})), ['vuln in alpha'])
		engine = QueryEngine('alpha', context=context, all_workspaces=True)
		self.assertEqual(_names(engine.search({})), ['vuln in alpha', 'vuln in beta'])


class TestSqliteAllWorkspaces(_SqliteStore, _Behaviour, unittest.TestCase):

	def test_group_never_merges_two_workspaces(self):
		same = {**_vuln('uuid-c', 'beta', 'vuln in alpha'), 'id': 'CVE-0000-1'}
		alpha = {**DOCS[0], 'id': 'CVE-0000-1'}
		conn = self.sqlite_mod.get_sqlite_conn()
		for doc in (same, alpha):
			conn.execute('INSERT OR REPLACE INTO findings (uuid, type, workspace_id, data) VALUES (?, ?, ?, ?)',
			             (doc['_uuid'], doc['_type'], doc['_context']['workspace_id'], json.dumps(doc)))
		conn.commit()
		items = list(dispatch(Call('query_workspace', {
			'query': {'_type': 'vulnerability', 'id': 'CVE-0000-1'}, 'group': True, 'description': 'g'}), self._ctx(True)))
		rows = [i for i in items if isinstance(i, dict) and i.get('_workspace')]
		self.assertEqual(sorted(r['_workspace'] for r in rows), ['alpha', 'beta'])

	def test_group_keeps_same_named_workspaces_apart(self):
		twin = {**_vuln('uuid-t', 'alpha', 'vuln in alpha'), 'id': 'CVE-0000-2'}
		twin['_context'] = {'workspace_id': 'alpha-2', 'workspace_name': 'alpha'}
		alpha = {**DOCS[0], 'id': 'CVE-0000-2'}
		conn = self.sqlite_mod.get_sqlite_conn()
		for doc in (twin, alpha):
			conn.execute('INSERT OR REPLACE INTO findings (uuid, type, workspace_id, data) VALUES (?, ?, ?, ?)',
			             (doc['_uuid'], doc['_type'], doc['_context']['workspace_id'], json.dumps(doc)))
		conn.commit()
		items = list(dispatch(Call('query_workspace', {
			'query': {'_type': 'vulnerability', 'id': 'CVE-0000-2'}, 'group': True, 'description': 'g'}), self._ctx(True)))
		rows = [i for i in items if isinstance(i, dict) and i.get('_workspace')]
		self.assertEqual(sorted((r['_workspace'], r.get('_workspace_id', '')) for r in rows),
		                 [('alpha', ''), ('alpha', 'alpha-2')])

	def test_group_keeps_one_workspace_together(self):
		# same workspace id, one record without a name (a local record named from its folder)
		unnamed = {**_vuln('uuid-u', 'alpha', 'vuln in alpha'), 'id': 'CVE-0000-3'}
		unnamed['_context'] = {'workspace_id': 'alpha'}
		alpha = {**DOCS[0], 'id': 'CVE-0000-3'}
		conn = self.sqlite_mod.get_sqlite_conn()
		for doc in (unnamed, alpha):
			conn.execute('INSERT OR REPLACE INTO findings (uuid, type, workspace_id, data) VALUES (?, ?, ?, ?)',
			             (doc['_uuid'], doc['_type'], doc['_context']['workspace_id'], json.dumps(doc)))
		conn.commit()
		items = list(dispatch(Call('query_workspace', {
			'query': {'_type': 'vulnerability', 'id': 'CVE-0000-3'}, 'group': True, 'description': 'g'}), self._ctx(True)))
		self.assertEqual(len([i for i in items if isinstance(i, dict) and i.get('_workspace')]), 1)


class _FakeApiStore:
	def __init__(self, docs):
		self.docs, self.queries = docs, []

	def __call__(self, method, endpoint, data=None):
		from urllib.parse import parse_qs, urlparse
		self.queries.append(data)
		params = parse_qs(urlparse(endpoint).query)
		skip, limit = int(params.get('skip', ['0'])[0]), int(params.get('limit', ['0'])[0])
		items = [dict(d) for d in self.docs if match_query(d, data or {})]
		return {'items': items[skip:skip + limit] if limit else items[skip:], 'total': len(items)}


class TestApiAllWorkspaces(unittest.TestCase):
	"""The api backend sends the search without a workspace filter; the server applies its own access rules."""

	def setUp(self):
		self.store = _FakeApiStore(DOCS)
		patcher = mock.patch.object(ApiBackend, '_make_request', side_effect=self.store)
		patcher.start()
		self.addCleanup(patcher.stop)
		self.context = {'drivers': ['api'], 'workspace_id': 'alpha'}

	def test_default_pinned(self):
		self.assertEqual(_names(QueryEngine('alpha', context=self.context).search({})), ['vuln in alpha'])
		self.assertEqual(self.store.queries[-1]['_context.workspace_id'], 'alpha')

	def test_all_workspaces(self):
		engine = QueryEngine('alpha', context=self.context, all_workspaces=True)
		self.assertEqual(_names(engine.search({})), ['vuln in alpha', 'vuln in beta'])
		self.assertNotIn('_context.workspace_id', self.store.queries[-1])
		with self.assertRaises(PermissionError):
			engine.update({'_uuid': 'uuid-b'}, {'$set': {'name': 'x'}})

	def test_caller_cannot_pin_another_workspace_id(self):
		QueryEngine('alpha', context=self.context).search({'_context.workspace_id': 'beta'})
		self.assertEqual(self.store.queries[-1]['_context.workspace_id'], 'alpha')


class TestMongoAllWorkspaces(unittest.TestCase):
	"""The mongodb backend drops the workspace filter only on the cross-workspace engine."""

	def _query(self, all_workspaces):
		backend = MongoDBBackend('alpha', all_workspaces=all_workspaces)
		backend._client = mock.MagicMock()
		backend.search({'_type': 'vulnerability'})
		return backend._client.main.findings.find.call_args[0][0], backend

	def test_default_pinned(self):
		query, _ = self._query(False)
		self.assertEqual(query['_context.workspace_id'], 'alpha')

	def test_all_workspaces(self):
		query, backend = self._query(True)
		self.assertNotIn('_context.workspace_id', query)
		self.assertEqual(query['_type'], 'vulnerability')
		with self.assertRaises(PermissionError):
			backend.update({'_uuid': 'x'}, {'$set': {'name': 'y'}})
		backend._client.main.findings.update_many.assert_not_called()


class TestChildrenStayPinned(unittest.TestCase):
	"""Runners the AI starts keep the run's workspace and never inherit all_workspaces, except a subagent."""

	def test_model_cannot_pass_all_workspaces_to_a_child(self):
		from secator.ai.tools.runners import _sanitize_child_opts
		self.assertEqual(_sanitize_child_opts({'all_workspaces': True, 'rate_limit': 5}), {'rate_limit': 5})

	def test_prefixed_forbidden_child_opts_are_dropped(self):
		# a workflow strips its own name from an option, and a task reads its prefixed options
		from secator.ai.tools.runners import _sanitize_child_opts
		opts = {'custom_all_workspaces': True, 'ai.all_workspaces': True, 'custom_dangerous': True, 'rate_limit': 5}
		self.assertEqual(_sanitize_child_opts(opts), {'rate_limit': 5})

	def test_child_run_opts_and_context(self):
		from secator.ai.tools.base import result_context
		from secator.ai.tools.runners import child_run_opts
		ctx = ActionContext(targets=[], model='m', all_workspaces=True,
		                    context={'workspace_id': 'alpha', 'workspace_name': 'alpha'})
		self.assertNotIn('all_workspaces', child_run_opts(ctx))
		context = result_context(Call('run_task', {}), ctx)
		self.assertEqual((context['workspace_id'], context['workspace_name']), ('alpha', 'alpha'))
		self.assertNotIn('all_workspaces', context)

	def test_subagent_inherits_read_access(self):
		from secator.ai.agent import Budget
		from secator.ai.tools import subagent
		seen = {}

		def capture(child, targets, call, ctx, context=None):
			seen.update(opts=dict(child.opts), context=dict(context))
			raise RuntimeError('stop here')

		for flag in (True, False):
			ctx = ActionContext(targets=['a.test'], model='m', all_workspaces=flag, budget=Budget(5),
			                    context={'workspace_id': 'alpha', 'workspace_name': 'alpha'})
			call = Call('run_subagent', {'objective': 'look', 'targets': ['a.test'], 'mode': 'scan'})
			call.state = {'mode': 'scan', 'granted': []}
			with mock.patch.object(subagent, 'build_runner', capture):
				with mock.patch.object(subagent, '_evidence', return_value=''), self.assertRaises(RuntimeError):
					list(subagent.RunSubagent().run(call, ctx))
			self.assertIs(seen['opts'].get('all_workspaces', False), flag)
			self.assertEqual(seen['context']['workspace_id'], 'alpha')


class TestPromptAndOption(unittest.TestCase):

	def test_option_is_marked_dangerous(self):
		from secator.tasks.ai import ai
		opt = ai.opts['all_workspaces']
		self.assertIs(opt['default'], False)
		self.assertIn('dangerous', opt['help'])
		self.assertIn('EVERY workspace', opt['help'])

	def test_prompt_mentions_it_only_when_enabled(self):
		from secator.ai.prompts import get_system_prompt
		self.assertNotIn('<all_workspaces>', get_system_prompt('chat'))
		self.assertIn('<all_workspaces>', get_system_prompt('chat', all_workspaces=True))


if __name__ == '__main__':
	unittest.main()
