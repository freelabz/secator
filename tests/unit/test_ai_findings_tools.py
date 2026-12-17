"""Tests for the workspace finding tools: query_workspace, add_finding, mark_vuln_exploited / false_positive."""

import json
import types
import unittest
from unittest.mock import patch, MagicMock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.actions import ActionContext
	from secator.ai.encryption import NullEncryptor
	from secator.ai.tools.base import Call
	from secator.ai.tools.findings import _coerce_finding_fields
	from secator.ai.tools.pipeline import dispatch, execute
	from secator.output_types import Ai, Error, Warning, Vulnerability, Url, ExploitAttempt
	from tests.unit.test_ai_finding_mgmt import FakeEngine

	class _PrefixEncryptor(NullEncryptor):
		"""Decrypts by dropping an ``ENC_`` prefix."""

		def decrypt(self, text):
			return text.replace('ENC_', '')


def _model_call(name, args):
	"""A tool call as a provider hands it over: the arguments are a JSON string."""
	return types.SimpleNamespace(id='call_1', function=types.SimpleNamespace(name=name, arguments=json.dumps(args)))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestHandleQuery(unittest.TestCase):
	"""Tests for the query_workspace tool."""

	def test_query_no_workspace(self):
		"""A NON-local backend (mongodb/api) without a workspace_id yields the
		'No workspace' guard. The local driver is exempt (it answers from in-memory
		results — see test_query_local_driver_exempt_from_workspace_guard)."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "mongodb"
		ctx = ActionContext(targets=['t.com'], model='m', context={})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call('query_workspace', {'query': {}}), ctx))

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('workspace', results[0].message.lower())

	def test_query_rejects_server_side_js_operators(self):
		"""$where / $expr (server-side JS / per-doc expression eval) are rejected before
		the query reaches the DB — yields an Error, engine never queried."""
		mock_engine = MagicMock()
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			for q in ({'$where': 'this.x==1'}, {'_type': 'vulnerability', '$expr': {'$gt': ['$a', '$b']}},
			          {'$or': [{'name': {'$regex': 'x'}}, {'$where': '1'}]}):
				results = list(dispatch(Call('query_workspace', {'query': q}), ctx))
				self.assertTrue(any(isinstance(r, Error) and 'not allowed' in r.message for r in results),
				                f"expected rejection for {q}")
		mock_engine.search.assert_not_called()

	def test_query_rejects_overlong_regex(self):
		"""An over-long $regex (ReDoS vector) is rejected."""
		mock_engine = MagicMock()
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call('query_workspace', {'query': {'name': {'$regex': 'a' * 5000}}}), ctx))
		self.assertTrue(any(isinstance(r, Error) and 'too long' in r.message for r in results))
		mock_engine.search.assert_not_called()

	def test_query_local_driver_no_workspace_ok(self):
		"""The local (json) driver answers without a workspace_id (it reads this run's
		findings); only a non-local driver requires a workspace."""
		ctx = ActionContext(targets=['t.com'], model='m', context={},
							results=[{'host': 'a.com', 'port': 80, '_type': 'port', '_context': {}}])

		with patch.object(ctx, 'get_query_engine') as mock_get_engine:
			mock_engine = MagicMock()
			mock_engine.backend.name = "json"  # local driver
			mock_engine.search.return_value = [{'host': 'a.com', 'port': 80, '_context': {}}]
			mock_get_engine.return_value = mock_engine

			results = list(dispatch(Call('query_workspace', {'query': {'host': 'a.com'}}), ctx))

		# Should have Ai + result dict (no warning)
		ai_results = [r for r in results if isinstance(r, Ai)]
		self.assertEqual(len(ai_results), 1)
		self.assertEqual(ai_results[0].ai_type, 'query')

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_success(self, mock_get_engine):
		mock_engine = MagicMock()
		mock_engine.search.return_value = [
			{'host': 'a.com', 'port': 80, '_type': 'port', '_context': {}},
			{'host': 'b.com', 'port': 443, '_type': 'port', '_context': {}},
		]
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})

		results = list(dispatch(Call('query_workspace', {'query': {'port': 80}, 'limit': 10}), ctx))

		# Ai header + 2 result dicts
		ai_results = [r for r in results if isinstance(r, Ai)]
		self.assertEqual(len(ai_results), 1)
		self.assertEqual(ai_results[0].extra_data['results'], 2)
		mock_engine.search.assert_called_once_with({'port': 80}, limit=10, offset=0)
		self.assertEqual(ai_results[0].content, '{"port":80}')

		# Query results are marked observation-only so the runner doesn't re-report them.
		result_dicts = [r for r in results if isinstance(r, dict)]
		self.assertEqual(len(result_dicts), 2)
		for r in result_dicts:
			self.assertTrue(r['_context'].get('ai_query_result'))

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_rows_keep_their_context_and_gain_the_call(self, mock_get_engine):
		mock_engine = MagicMock()
		mock_engine.search.return_value = [{'_type': 'port', '_context': {'workspace_id': 'ws1', 'task_id': 't9'}}]
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'task_id': 'own'})

		results = list(dispatch(Call('query_workspace', {'query': {'port': 80}, 'description': 'Open ports'}, id='c1'), ctx))

		row = [r for r in results if isinstance(r, dict)][0]
		self.assertEqual(row['_context'], {
			'workspace_id': 'ws1', 'task_id': 't9', 'tool_call_id': 'c1', 'tool_call_name': 'query_workspace',
			'ai_query_result': True})
		card = [r for r in results if isinstance(r, Ai)][0]
		self.assertEqual(card.extra_data, {'results': 1, 'limit': 100, 'offset': 0, 'description': 'Open ports'})
		self.assertNotIn('ai_query_result', card._context)

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_grouped_query_pages_through_groups(self, mock_get_engine):
		"""With group=true, offset and limit count groups: each page holds the next groups, not the same ones."""
		from secator.output_types import Info
		mock_engine = MagicMock()
		mock_engine.backend.name = "mongodb"
		# 30 vulnerabilities, each found twice: 60 findings, 30 groups
		mock_engine.search.return_value = [
			{'_type': 'vulnerability', 'id': f'CVE-2020-{i:04d}', 'name': f'vuln {i:02d}', 'matched_at': f'h{n}.example.com',
			 '_uuid': f'{i}-{n}', '_context': {}} for i in range(30) for n in range(2)]
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})

		def page(offset):
			items = list(dispatch(Call('query_workspace', {
				'query': {'_type': 'vulnerability'}, 'group': True, 'limit': 12, 'offset': offset}), ctx))
			rows = [r for r in items if isinstance(r, dict)]
			notes = [r.message for r in items if isinstance(r, Info)]
			return [r['_group_key'] for r in rows], notes
		first, notes = page(0)
		second, _ = page(12)
		last, last_notes = page(24)
		self.assertEqual((len(first), len(second), len(last)), (12, 12, 6))
		self.assertFalse(set(first) & set(second) or set(second) & set(last))
		self.assertIn('Showing results 0-12 of 30. Re-query with offset=12', notes[0])
		self.assertFalse(last_notes)

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_local_driver_pages_the_findings_of_the_run(self, mock_get_engine):
		"""On the local driver, pages go through the run's unstored findings, which a query never marks as its copies."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "json"
		mock_engine.search.return_value = []
		mock_engine.count.return_value = 5
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m')
		ctx.results = [{'_type': 'url', 'url': f'http://t.com/{i}', '_uuid': str(i), '_context': {}} for i in range(5)]

		def page(offset):
			items = list(dispatch(Call('query_workspace', {'query': {'_type': 'url'}, 'limit': 2, 'offset': offset}), ctx))
			return [r['url'] for r in items if isinstance(r, dict)]
		self.assertEqual([page(0), page(2), page(4)],
		                 [['http://t.com/0', 'http://t.com/1'], ['http://t.com/2', 'http://t.com/3'], ['http://t.com/4']])
		self.assertFalse(any(r['_context'] for r in ctx.results))

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_local_driver_does_not_exclude_duplicates(self, mock_get_engine):
		"""The local (json) driver doesn't tag duplicates, so no exclusion is injected."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "json"
		mock_engine.search.return_value = []
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})

		list(dispatch(Call('query_workspace', {'query': {'_type': 'vulnerability'}}), ctx))

		mock_engine.search.assert_called_once_with({'_type': 'vulnerability'}, limit=100, offset=0)

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_hides_flagged_duplicates_unless_asked(self, mock_get_engine):
		"""Flagged duplicates are dropped by default (unflagged findings kept); include_duplicates lists all."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "mongodb"
		mock_engine.search.return_value = [
			{'_uuid': 'main', '_type': 'url', '_context': {'workspace_duplicate': False}},
			{'_uuid': 'dup', '_type': 'url', '_context': {'workspace_duplicate': True}},
			{'_uuid': 'untagged', '_type': 'url', '_context': {}},
		]
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})

		def uuids(args):
			results = dispatch(Call('query_workspace', {'query': {'_type': 'url'}, **args}), ctx)
			return [r['_uuid'] for r in results if isinstance(r, dict)]

		self.assertEqual(uuids({}), ['main', 'untagged'])
		self.assertEqual(uuids({'include_duplicates': True}), ['main', 'dup', 'untagged'])

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_stringified_json_is_coerced(self, mock_get_engine):
		"""A model that passes `query` as a JSON *string* (schema says object) must still work:
		the boundary parses it, with an encryptor active, and the tool searches the dict."""
		mock_engine = MagicMock()
		mock_engine.search.return_value = [{'_type': 'url', '_context': {}}]
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, encryptor=_PrefixEncryptor(),
		                    tools={'query_workspace'})

		results = list(execute([_model_call('query_workspace', {'query': '{"_type": "url", "verified": true}'})], ctx))

		self.assertFalse([r for r in results if isinstance(r, Error)], 'stringified query must not error')
		mock_engine.search.assert_called_once_with(
			{'_type': 'url', 'verified': True}, limit=100, offset=0)

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_string_with_trailing_junk_is_recovered(self, mock_get_engine):
		"""A stringified query followed by a stray brace is not valid JSON: the tool still reads its object."""
		mock_engine = MagicMock()
		mock_engine.search.return_value = []
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, tools={'query_workspace'})

		results = list(execute([_model_call('query_workspace', {'query': '{"_type": "url"}}'})], ctx))

		self.assertFalse([r for r in results if isinstance(r, Error)])
		mock_engine.search.assert_called_once_with(
			{'_type': 'url'}, limit=100, offset=0)

	def test_query_unparseable_string_returns_clean_error(self):
		"""A non-JSON string yields an Error the LLM can act on — not a crash."""
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		results = list(dispatch(Call('query_workspace', {'query': 'not json at all'}), ctx))
		errors = [r for r in results if isinstance(r, Error)]
		self.assertEqual(len(errors), 1)
		self.assertIn('JSON object', errors[0].message)

	def test_query_non_dict_returns_clean_error(self):
		"""A non-dict, non-str query (e.g. a list) yields a clean Error, not a crash."""
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		results = list(dispatch(Call('query_workspace', {'query': ['_type', 'url']}), ctx))
		errors = [r for r in results if isinstance(r, Error)]
		self.assertEqual(len(errors), 1)
		self.assertIn('JSON object', errors[0].message)

	@patch('secator.ai.actions.ActionContext.get_query_engine')
	def test_query_failure(self, mock_get_engine):
		mock_engine = MagicMock()
		mock_engine.search.side_effect = Exception('DB error')
		mock_get_engine.return_value = mock_engine
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})

		results = list(dispatch(Call('query_workspace', {'query': {}}), ctx))

		errors = [r for r in results if isinstance(r, Error)]
		self.assertEqual(len(errors), 1)

	def test_query_decrypts_filter(self):
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, encryptor=_PrefixEncryptor(),
		                    tools={'query_workspace'})

		with patch.object(ctx, 'get_query_engine') as mock_get_engine:
			mock_engine = MagicMock()
			mock_engine.search.return_value = []
			mock_get_engine.return_value = mock_engine

			list(execute([_model_call('query_workspace', {'query': {'host': 'ENC_example.com'}})], ctx))

		# The tool searches with the value the boundary decrypted
		mock_engine.search.assert_called_once()
		call_args = mock_engine.search.call_args[0][0]
		self.assertEqual(call_args['host'], 'example.com')

	def test_union_live_results_dedup_and_filter(self):
		"""_union_live_results filters live by the query, merges into backend results,
		and dedupes by _uuid (backend wins)."""
		from secator.ai.tools.findings import _union_live_results
		persisted = [{"_uuid": "a", "_type": "port"}]
		live = [{"_uuid": "a", "_type": "port"},   # dup -> deduped
				{"_uuid": "b", "_type": "port"},   # new -> included
				{"_uuid": "c", "_type": "url"}]    # wrong type -> filtered out by the query
		out = _union_live_results(list(persisted), live, {"_type": "port"}, 100)
		self.assertEqual(sorted(r["_uuid"] for r in out), ["a", "b"])
		# no live results -> persisted returned unchanged
		self.assertEqual(_union_live_results([{"_uuid": "z"}], [], {}, 0), [{"_uuid": "z"}])

	def test_union_live_results_reads_items_still_held_as_objects(self):
		"""Items of a call still running in the batch (or in a background job) are objects, not dicts yet."""
		from secator.ai.tools.findings import _union_live_results
		from secator.output_types import Ai, Vulnerability
		live = [Ai(content="x", ai_type="response"), Vulnerability(name="SQLi", matched_at="http://a", severity="high")]
		out = _union_live_results([], live, {"_type": "vulnerability"}, 10)
		self.assertEqual([(r["_type"], r["name"]) for r in out], [("vulnerability", "SQLi")])
		self.assertIsInstance(live[1], Vulnerability)  # the run's own items are left as they are

	def test_union_live_results_skips_the_copies_a_read_gave_the_model(self):
		"""A job check or a query result is a copy, never stored: the item it copies is the one listed."""
		from secator.ai.tools.findings import _union_live_results
		item = {"_type": "tag", "name": "t", "_uuid": "u1", "_context": {}}
		copy = {**item, "_uuid": "", "_context": {"ai_query_result": True}}
		self.assertEqual(_union_live_results([], [copy, item], {"_type": "tag"}, 0), [item])

	def test_query_local_driver_unions_live_results(self):
		"""Local (json) driver: query_workspace unions this run's in-memory findings
		with the backend (JSON exporter only writes to disk at end-of-run)."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "json"
		mock_engine.search.return_value = [{"_uuid": "disk1", "_type": "port", "_context": {}}]
		ctx = ActionContext(targets=['t'], model='m', context={'workspace_id': 'ws1'},
							 results=[{"_uuid": "live1", "_type": "port", "_context": {}}])
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call('query_workspace', {'query': {'_type': 'port'}}), ctx))
		uuids = {r.get('_uuid') for r in results if isinstance(r, dict)}
		self.assertIn('disk1', uuids)   # backend result
		self.assertIn('live1', uuids)   # unioned live in-memory result

	def test_query_mongodb_driver_does_not_union(self):
		"""Non-local backend (mongodb) is queried normally — live self.results are NOT unioned."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "mongodb"
		mock_engine.search.return_value = [{"_uuid": "db1", "_type": "port", "_context": {}}]
		ctx = ActionContext(targets=['t'], model='m', context={'workspace_id': 'ws1'},
							 results=[{"_uuid": "live1", "_type": "port", "_context": {}}])
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call('query_workspace', {'query': {'_type': 'port'}}), ctx))
		uuids = {r.get('_uuid') for r in results if isinstance(r, dict)}
		self.assertIn('db1', uuids)
		self.assertNotIn('live1', uuids)   # not unioned for non-local backends

	def test_query_local_driver_exempt_from_workspace_guard(self):
		"""Local driver with NO workspace_id is not blocked by the 'No workspace' guard —
		it answers from in-memory results."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "json"
		mock_engine.search.return_value = []
		ctx = ActionContext(targets=['t'], model='m', context={},   # no workspace_id
							 results=[{"_uuid": "live1", "_type": "port", "_context": {}}])
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call('query_workspace', {'query': {'_type': 'port'}}), ctx))
		warnings = [r for r in results if isinstance(r, Warning)]
		self.assertFalse(any('No workspace' in getattr(w, 'message', '') for w in warnings))
		uuids = {r.get('_uuid') for r in results if isinstance(r, dict)}
		self.assertIn('live1', uuids)

	def test_query_stringified_limit_coerced_to_int(self):
		"""A model-supplied string limit ('10') is coerced to int before the backend
		(a str limit raises TypeError: '>=' not supported between int and str)."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "mongodb"
		mock_engine.search.return_value = []
		ctx = ActionContext(targets=['t'], model='m', context={'workspace_id': 'ws1'}, tools={'query_workspace'})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			list(execute([_model_call('query_workspace', {'query': {'_type': 'ip'}, 'limit': '10'})], ctx))
		self.assertEqual(mock_engine.search.call_args.kwargs.get('limit'), 10)

	def test_query_bad_limit_falls_back_to_default(self):
		"""A non-numeric limit falls back to the default (100), not a crash."""
		mock_engine = MagicMock()
		mock_engine.backend.name = "mongodb"
		mock_engine.search.return_value = []
		ctx = ActionContext(targets=['t'], model='m', context={'workspace_id': 'ws1'}, tools={'query_workspace'})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			list(execute([_model_call('query_workspace', {'query': {}, 'limit': 'notanumber'})], ctx))
		self.assertEqual(mock_engine.search.call_args.kwargs.get('limit'), 100)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestHandleAddFinding(unittest.TestCase):
	"""Tests for the add_finding tool."""

	def _add(self, args):
		return list(dispatch(Call('add_finding', args), ActionContext(targets=['t.com'], model='m')))

	def test_add_vulnerability(self):
		results = self._add({
			'_type': 'vulnerability', 'name': 'SQL Injection', 'severity': 'critical', 'matched_at': 'http://t.com/login'})

		self.assertEqual(len(results), 2)
		self.assertIsInstance(results[1], Vulnerability)
		self.assertEqual(results[1].name, 'SQL Injection')
		self.assertEqual(results[1].severity, 'critical')
		self.assertEqual(results[1].matched_at, 'http://t.com/login')

	def test_add_url(self):
		results = self._add({'_type': 'url', 'url': 'http://t.com/admin', 'status_code': 200})

		self.assertEqual(len(results), 2)
		self.assertIsInstance(results[1], Url)
		self.assertEqual(results[1].url, 'http://t.com/admin')
		self.assertEqual(results[1].status_code, 200)

	def test_add_finding_nested_fields(self):
		# Fields arrive nested under `fields` (a declared object param that survives strict
		# function-calling providers which strip undeclared top-level args). They must be
		# unpacked onto the finding exactly like flat siblings.
		results = self._add({'_type': 'vulnerability', 'fields': {
			'name': 'SQL Injection', 'severity': 'critical', 'matched_at': 'http://t.com/login'}})

		self.assertEqual(len(results), 2)
		self.assertIsInstance(results[1], Vulnerability)
		self.assertEqual(results[1].name, 'SQL Injection')
		self.assertEqual(results[1].severity, 'critical')
		self.assertEqual(results[1].matched_at, 'http://t.com/login')

	def test_add_finding_unknown_type(self):
		results = self._add({'_type': 'nonexistent'})

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('nonexistent', results[0].message)

	def test_add_finding_invalid_fields(self):
		results = self._add({'_type': 'vulnerability', 'bad_field': 'value'})

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Error)

	def test_add_finding_schema_names_each_type_required_fields(self):
		from dataclasses import MISSING, fields
		from secator.ai.tools.findings import AddFinding
		from secator.output_types import FINDING_TYPES
		described = AddFinding.schema['function']['parameters']['properties']['_type']['description']
		self.assertIn('(* = required)', described)
		self.assertIn('port: port*, ip*, host, cpes;', described)
		for cls in FINDING_TYPES:
			if cls.get_name() in ('ai', 'exploit_attempt'):
				continue
			required = [f.name for f in fields(cls)
			            if not f.name.startswith('_') and f.default is MISSING and f.default_factory is MISSING]
			self.assertIn(f"{cls.get_name()}: {', '.join(f + '*' for f in required)}", described)

	def test_add_finding_missing_field_error_is_one_line(self):
		[error] = self._add({'_type': 'port', 'fields': {'port': 22, 'host': 'localhost'}})

		self.assertIsInstance(error, Error)
		self.assertEqual(error.message, "port: missing ip*. Required: port*, ip*.")

	def test_add_finding_decrypts_values(self):
		ctx = ActionContext(targets=['t.com'], model='m', encryptor=_PrefixEncryptor(), tools={'add_finding'})
		args = {'_type': 'vulnerability', 'name': 'XSS', 'matched_at': 'ENC_http://t.com/search'}
		results = list(execute([_model_call('add_finding', args)], ctx))

		vulns = [r for r in results if isinstance(r, Vulnerability)]
		self.assertEqual(len(vulns), 1)
		self.assertEqual(vulns[0].matched_at, 'http://t.com/search')

	def test_add_finding_takes_only_the_description_the_model_gave(self):
		ctx = ActionContext(targets=['t.com'], model='m', tools={'add_finding'})
		args = {'_type': 'vulnerability', 'fields': {'name': 'XSS', 'matched_at': 'http://t.com/search'}}
		bare = [r for r in execute([_model_call('add_finding', args)], ctx) if isinstance(r, Vulnerability)][0]
		self.assertEqual(bare.description, '')
		args['fields']['description'] = 'Reflected in the q parameter'
		given = [r for r in execute([_model_call('add_finding', args)], ctx) if isinstance(r, Vulnerability)][0]
		self.assertEqual(given.description, 'Reflected in the q parameter')

	def test_add_finding_is_scoped_to_the_call(self):
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'task_id': 'own'})
		call = Call('add_finding', {'_type': 'url', 'fields': {'url': 'http://t.com/', '_context': {'workspace_id': 'x'}}},
		            id='call_9')
		card, finding = list(dispatch(call, ctx))
		expected = {'workspace_id': 'ws1', 'tool_call_id': 'call_9', 'tool_call_name': 'add_finding'}
		self.assertEqual(finding._context, expected)
		self.assertEqual(card.extra_data['finding']['_context'], expected)

	def test_coerce_finding_fields_scalar_types(self):
		# LLMs send wrong-typed scalars (bool as "true", float/int as strings).
		# The coercion helper fixes them to the declared field types.
		data = _coerce_finding_fields(
			Vulnerability, {'name': 'SQL Injection', 'verified': 'true', 'cvss_score': '7.5', 'severity_nb': '3'})
		self.assertIs(data['verified'], True)
		self.assertIsInstance(data['verified'], bool)
		self.assertEqual(data['cvss_score'], 7.5)
		self.assertIsInstance(data['cvss_score'], float)
		self.assertEqual(data['severity_nb'], 3)
		self.assertIsInstance(data['severity_nb'], int)
		# str fields are left untouched.
		self.assertEqual(data['name'], 'SQL Injection')
		# Coerced data validates clean.
		self.assertEqual(Vulnerability.validate_fields(data), [])

	def test_add_finding_coerces_scalar_types(self):
		# End-to-end: wrong-typed CONTENT scalars coerce clean. Read-only/verdict fields
		# (verified) are stripped as read-only, so a forged 'verified' must NOT land.
		results = self._add({
			'_type': 'vulnerability', 'name': 'SQL Injection', 'matched_at': 'http://t.com/login',
			'verified': 'true',   # read-only -> stripped
			'cvss_score': '7.5',  # content -> coerced
		})

		# No validation Error: the sloppy types were coerced before validation.
		self.assertEqual(len(results), 2)
		vuln = results[1]
		self.assertIsInstance(vuln, Vulnerability)
		self.assertFalse(vuln.verified)  # stripped -> default, not forced True
		self.assertEqual(vuln.cvss_score, 7.5)
		self.assertIsInstance(vuln.cvss_score, float)

	def test_add_finding_unparseable_scalar_surfaces_error(self):
		# An unparseable CONTENT value must NOT be silently dropped; validation reports it.
		results = self._add({
			'_type': 'vulnerability', 'name': 'SQL Injection', 'matched_at': 'http://t.com/login', 'cvss_score': 'maybe'})

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Error)
		self.assertIn('cvss_score', results[0].message)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestHandleMarkVulnExploited(unittest.TestCase):
	"""Tests for mark_vuln_exploited — mark an existing vuln exploited + record its PoC."""

	def _ctx(self):
		return ActionContext(targets=['t'], model='m', context={'workspace_id': 'ws1'})

	def test_exploited_sets_status_and_poc(self):
		"""Records a success ExploitAttempt + derives the vuln (EXPLOITED/verified/poc),
		keeps confidence/extra_data enrichment vuln-owned, yields an Ai naming the vuln."""
		e = FakeEngine([{"_uuid": "u1", "_type": "vulnerability", "name": "SQLi", "id": "", "matched_at": ""}])
		ctx = self._ctx()
		call = Call("mark_vuln_exploited", {"_uuid": "u1", "poc": "# poc\ncmd -> output",
			"confidence": "high", "extra_data": {"reason": "rce confirmed"}})
		with patch.object(ctx, 'get_query_engine', return_value=e):
			results = list(dispatch(call, ctx))
		# a success attempt is recorded with the date-stamped poc
		att = [r for r in results if isinstance(r, ExploitAttempt)]
		self.assertEqual(len(att), 1)
		self.assertEqual(att[0].verdict, "success")
		self.assertRegex(att[0].poc, r"^_Exploited on \d{4}-\d{2}-\d{2}_")
		self.assertIn("# poc\ncmd -> output", att[0].poc)
		# the vuln is rolled up + enriched
		v = e.search({"_uuid": "u1"})[0]
		self.assertEqual(v["status"], "EXPLOITED")
		self.assertTrue(v["verified"])
		self.assertIn("# poc\ncmd -> output", v["poc"])
		self.assertEqual(v["confidence"], "high")
		self.assertEqual(v["confidence_nb"], 1)
		self.assertEqual(v["extra_data"]["reason"], "rce confirmed")
		ais = [r for r in results if isinstance(r, Ai) and r.ai_type == "mark_vuln_exploited"]
		self.assertEqual(len(ais), 1)
		self.assertEqual(ais[0].extra_data.get("finding", {}).get("status"), "EXPLOITED")
		self.assertIn("SQLi", ais[0].content)
		self.assertFalse([r for r in results if isinstance(r, Error)])

	def test_no_match_yields_error(self):
		"""uuid matches nothing -> Error (so the LLM re-checks the uuid), no Ai."""
		mock_engine = MagicMock()
		mock_engine.update.return_value = 0
		ctx = self._ctx()
		call = Call("mark_vuln_exploited", {"_uuid": "missing", "poc": "x"})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(call, ctx))
		errors = [r for r in results if isinstance(r, Error)]
		self.assertTrue(any("No vulnerability found" in e.message for e in errors))
		self.assertFalse([r for r in results if isinstance(r, Ai)])

	def test_missing_uuid_errors(self):
		mock_engine = MagicMock()
		ctx = self._ctx()
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call("mark_vuln_exploited", {"poc": "x"}), ctx))
		self.assertTrue([r for r in results if isinstance(r, Error)])
		mock_engine.update.assert_not_called()

	def test_empty_poc_errors(self):
		"""Blank poc -> Error, engine never touched (proof is mandatory)."""
		mock_engine = MagicMock()
		ctx = self._ctx()
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call("mark_vuln_exploited", {"_uuid": "u1", "poc": "   "}), ctx))
		self.assertTrue([r for r in results if isinstance(r, Error)])
		mock_engine.update.assert_not_called()


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestHandleMarkVulnFalsePositive(unittest.TestCase):
	"""Tests for mark_vuln_false_positive — mark an existing vuln as a false positive."""

	def _ctx(self):
		return ActionContext(targets=['t'], model='m', context={'workspace_id': 'ws1'})

	def test_marks_false_positive_and_attaches_finding(self):
		"""$set is_false_positive=True + status=FALSE_POSITIVE + verified=False; the result
		carries the re-fetched finding (the old FP path attached none)."""
		mock_engine = MagicMock()
		mock_engine.update.return_value = 1
		mock_engine.search.return_value = [{"_uuid": "u1", "_type": "vulnerability", "name": "XSS"}]
		ctx = self._ctx()
		call = Call("mark_vuln_false_positive", {"_uuid": "u1", "reason": "target not reachable"})
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(call, ctx))
		sset = mock_engine.update.call_args[0][1]["$set"]
		self.assertTrue(sset["is_false_positive"])
		self.assertEqual(sset["status"], "FALSE_POSITIVE")
		self.assertFalse(sset["verified"])
		self.assertEqual(sset["extra_data.false_positive_reason"], "target not reachable")
		ais = [r for r in results if isinstance(r, Ai) and r.ai_type == "mark_vuln_false_positive"]
		self.assertEqual(len(ais), 1)
		self.assertTrue(ais[0].extra_data.get("finding"))
		self.assertIn("XSS", ais[0].content)

	def test_no_match_yields_error(self):
		mock_engine = MagicMock()
		mock_engine.update.return_value = 0
		ctx = self._ctx()
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call("mark_vuln_false_positive", {"_uuid": "x"}), ctx))
		self.assertTrue(any("No vulnerability found" in e.message for e in results if isinstance(e, Error)))
		self.assertFalse([r for r in results if isinstance(r, Ai)])

	def test_missing_uuid_errors(self):
		mock_engine = MagicMock()
		ctx = self._ctx()
		with patch.object(ctx, 'get_query_engine', return_value=mock_engine):
			results = list(dispatch(Call("mark_vuln_false_positive"), ctx))
		self.assertTrue([r for r in results if isinstance(r, Error)])
		mock_engine.update.assert_not_called()
