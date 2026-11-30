"""Tests for the AI list_runners tool + runner_history helpers (time windows, filtering, handler)."""

import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai import runner_history as rh
	from secator.ai.tools._dispatch import ActionContext, dispatch_action
	from secator.ai.tools import build_tool_schemas, tool_call_to_action
	from secator.ai.guardrails import PermissionEngine
	from secator.output_types import Ai, Info

NOW = datetime(2026, 9, 26, 12, 0, 0, tzinfo=timezone.utc)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunnerHistoryHelpers(unittest.TestCase):

	def test_parse_dt_epoch_and_iso(self):
		self.assertEqual(rh.parse_dt(0), datetime(1970, 1, 1, tzinfo=timezone.utc))
		self.assertEqual(rh.parse_dt('1970-01-01T00:00:00Z'), datetime(1970, 1, 1, tzinfo=timezone.utc))
		self.assertEqual(rh.parse_dt('0'), datetime(1970, 1, 1, tzinfo=timezone.utc))  # stringified epoch
		self.assertIsNone(rh.parse_dt(None))
		self.assertIsNone(rh.parse_dt('not-a-date'))

	def test_parse_dt_naive_assumed_utc(self):
		self.assertEqual(rh.parse_dt(datetime(2020, 1, 1)), datetime(2020, 1, 1, tzinfo=timezone.utc))

	def test_parse_since_windows(self):
		from datetime import timedelta as _td
		self.assertEqual(rh.parse_since("24h", now=NOW), NOW - _td(days=1))
		self.assertEqual((NOW - rh.parse_since('30m', now=NOW)).total_seconds(), 1800)
		self.assertEqual((NOW - rh.parse_since('2w', now=NOW)).days, 14)
		self.assertIsNone(rh.parse_since('', now=NOW))
		self.assertIsNone(rh.parse_since(None, now=NOW))

	def test_parse_since_absolute_iso(self):
		self.assertEqual(rh.parse_since('2026-09-20', now=NOW),
		                 datetime(2026, 9, 20, tzinfo=timezone.utc))

	def test_filter_by_window_keeps_incoming_order(self):
		# Most recent first, as list_runners(order='desc') returns them.
		runners = [
			{'name': 'recent', '_type': 'scans', 'status': 'SUCCESS', 'start_time': (NOW.timestamp() - 3600)},
			{'name': 'mid', '_type': 'scans', 'status': 'FAILURE', 'start_time': (NOW.timestamp() - 5 * 3600)},
			{'name': 'old', '_type': 'scans', 'status': 'SUCCESS', 'start_time': (NOW.timestamp() - 3 * 86400)},
		]
		out = rh.filter_runners(runners, since='24h', now=NOW)
		self.assertEqual([r['name'] for r in out], ['recent', 'mid'])  # old dropped, order kept
		self.assertEqual([r['name'] for r in rh.filter_runners(list(reversed(runners)), now=NOW)],
		                 ['old', 'mid', 'recent'])  # never re-sorted
		self.assertEqual(out[0]['_type'], 'scan')  # plural trimmed

	def test_filter_by_status(self):
		runners = [
			{'name': 'a', 'status': 'SUCCESS', 'start_time': NOW.timestamp()},
			{'name': 'b', 'status': 'FAILURE', 'start_time': NOW.timestamp()},
		]
		out = rh.filter_runners(runners, status='failure', now=NOW)
		self.assertEqual([r['name'] for r in out], ['b'])

	def test_filter_drops_untimed_when_since_set(self):
		runners = [{'name': 'notime', 'status': 'SUCCESS'}]
		self.assertEqual(rh.filter_runners(runners, since='24h', now=NOW), [])
		self.assertEqual(len(rh.filter_runners(runners, now=NOW)), 1)  # kept without a window

	def test_summary_is_compact(self):
		runner = {'name': 'x', 'status': 'SUCCESS', 'start_time': NOW.timestamp(), '_type': 'scans',
		          'config': {'huge': 'blob'}, 'results': list(range(999)), '_id': 'scans/3'}
		out = rh.filter_runners([runner], now=NOW)[0]
		self.assertNotIn('config', out)
		self.assertNotIn('results', out)
		self.assertEqual(out['_id'], 'scans/3')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestListRunnersTool(unittest.TestCase):

	def _ctx(self, engine):
		ctx = ActionContext(targets=[], model='m', context={'workspace_id': 'ws'})
		ctx._query_engine = engine
		return ctx

	def test_tool_exposed_in_modes(self):
		for mode in ('attack', 'chat', 'exploit'):
			names = [s['function']['name'] for s in build_tool_schemas(mode)]
			self.assertIn('list_runners', names, mode)

	def test_tool_call_maps_to_action(self):
		a = tool_call_to_action('list_runners', {'runner_type': 'scan', 'since': '24h'})
		self.assertEqual(a['action'], 'list_runners')
		self.assertEqual(a['runner_type'], 'scan')

	def test_guardrails_auto_allow(self):
		engine = PermissionEngine(config={'allow': [], 'deny': [], 'ask': []}, in_scope=['only.example.com'])
		self.assertEqual(engine.check_action({'action': 'list_runners'}).decision, 'allow')

	def test_handler_lists_and_marks_observation_only(self):
		e = MagicMock()
		e.backend.name = 'mongodb'
		e.list_runners.return_value = [
			{'name': 's1', 'status': 'SUCCESS', '_type': 'scans', 'start_time': datetime.now(timezone.utc).timestamp()},
		]
		out = list(dispatch_action({'action': 'list_runners', 'runner_type': 'scan', 'since': '24h'}, self._ctx(e)))
		# top-level runs only by default
		self.assertEqual(e.list_runners.call_args.kwargs['has_parent'], False)
		self.assertEqual(e.list_runners.call_args.kwargs['runner_type'], 'scan')
		# Most recent first, so a truncated listing keeps the most recent runs at the top.
		self.assertEqual(e.list_runners.call_args.kwargs['order'], 'desc')
		ai = [o for o in out if isinstance(o, Ai)]
		self.assertEqual(ai[0].ai_type, 'list_runners')
		self.assertEqual(ai[0].extra_data['count'], 1)
		dict_rows = [o for o in out if isinstance(o, dict)]
		self.assertTrue(dict_rows and dict_rows[0]['_context']['ai_query_result'])

	def test_handler_truncation_keeps_most_recent_runs_first(self):
		from secator.query._base import sort_runners_chronologically
		now = datetime.now(timezone.utc).timestamp()
		# No start/end time: only the backend's fallback timestamp (like a local report's
		# mtime) orders them, so this fails if the tool does not request 'desc'.
		runners = [{'name': f'r{i}', 'status': 'SUCCESS', '_type': 'scans', '_m': now - i * 60} for i in range(5)]
		e = MagicMock()
		e.backend.name = 'json'
		# Emulate a backend honouring the requested order.
		e.list_runners.side_effect = lambda **kw: sort_runners_chronologically(
			list(reversed(runners)), fallback=lambda r: r['_m'], order=kw['order'])
		out = list(dispatch_action({'action': 'list_runners', 'limit': 2}, self._ctx(e)))
		ai = [o for o in out if isinstance(o, Ai)][0]
		self.assertEqual([r['name'] for r in ai.extra_data['runners']], ['r0', 'r1'])
		self.assertTrue(ai.extra_data['has_more'])

	def test_handler_include_children_opens_filter(self):
		e = MagicMock()
		e.backend.name = 'mongodb'
		e.list_runners.return_value = []
		list(dispatch_action({'action': 'list_runners', 'include_children': True}, self._ctx(e)))
		self.assertIsNone(e.list_runners.call_args.kwargs['has_parent'])

	def test_handler_empty_yields_info(self):
		e = MagicMock()
		e.backend.name = 'mongodb'
		e.list_runners.return_value = []
		out = list(dispatch_action({'action': 'list_runners', 'runner_type': 'scan'}, self._ctx(e)))
		self.assertTrue(any(isinstance(o, Info) for o in out))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestMongoListRunnersScoping(unittest.TestCase):
	"""The mongodb backend must scope list_runners by the RIGHT field: a 24-char hex
	ObjectId (what API callers pass) -> context.workspace_id; a name (CLI -ws) ->
	context.workspace_name. Comparing an id against the name field returned 0 runners."""

	WID = '6ab134f8d9ab36c8f1866a52'  # a valid 24-char hex ObjectId
	WNAME = 'my-workspace'

	def _backend(self):
		import pytest
		pytest.importorskip('mongomock')
		import mongomock
		from secator.query.mongodb import MongoDBBackend
		client = mongomock.MongoClient()
		client.main.scans.insert_many([
			{'context': {'scan_id': 's1', 'workspace_id': self.WID, 'workspace_name': self.WNAME},
			 'has_parent': False, 'status': 'SUCCESS'},
			{'context': {'scan_id': 's2', 'workspace_id': 'otherid000000000000000000', 'workspace_name': 'other'},
			 'has_parent': False, 'status': 'SUCCESS'},
		])
		b = MongoDBBackend(self.WID)
		b._client = client
		return b

	def test_objectid_scopes_by_workspace_id(self):
		runners = self._backend().list_runners(workspace_id=self.WID, runner_type='scan')
		ids = sorted(r['context']['scan_id'] for r in runners)
		self.assertEqual(ids, ['s1'])  # was [] before the fix (id compared to workspace_name)

	def test_name_scopes_by_workspace_name(self):
		runners = self._backend().list_runners(workspace_id=self.WNAME, runner_type='scan')
		ids = sorted(r['context']['scan_id'] for r in runners)
		self.assertEqual(ids, ['s1'])


if __name__ == '__main__':
	unittest.main()
