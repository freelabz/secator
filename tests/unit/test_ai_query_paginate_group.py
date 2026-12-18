import unittest
import unittest.mock

from secator.ai.actions import ActionContext
from secator.ai.tools.base import Call
from secator.ai.tools.pipeline import dispatch
from secator.output_types import Error, Info


def _handle_query(args, ctx):
	return dispatch(Call('query_workspace', args), ctx)


class _FakeBackend:
	name = 'mongodb'


class _LocalBackend:
	name = 'json'


class _FakeEngine:
	"""Fake QueryEngine that pages an in-memory list via limit/offset and counts."""

	def __init__(self, findings):
		self.findings = findings
		self.backend = _FakeBackend()
		self.search_calls = []
		self.count_calls = 0

	def search(self, query, limit=0, offset=0, **kwargs):
		self.search_calls.append({'query': query, 'limit': limit, 'offset': offset})
		items = self.findings
		if offset:
			items = items[offset:]
		if limit:
			items = items[:limit]
		return [dict(f) for f in items]

	def count(self, query):
		self.count_calls += 1
		return len(self.findings)


def _vuln(uuid, name, matched_at):
	return {
		'_type': 'vulnerability',
		'_uuid': uuid,
		'name': name,
		'matched_at': matched_at,
		'severity': 'high',
		'_timestamp': 1,
		'_context': {},
	}


def _ctx(engine, results=None):
	return ActionContext(
		targets=[], model='m',
		context={'workspace_id': 'ws1'},
		_query_engine=engine, results=results or [],
	)


def _rows(out):
	return [o for o in out if isinstance(o, dict) and o.get('_type') == 'vulnerability']


def _notes(out):
	return [o.message for o in out if isinstance(o, Info)]


class TestPagination(unittest.TestCase):
	def test_offset_threads_into_backend(self):
		findings = [_vuln(str(i), f'v{i}', f'h{i}') for i in range(10)]
		engine = _FakeEngine(findings)
		args = {'query': {'_type': 'vulnerability'}, 'limit': 3, 'offset': 3}
		out = list(_handle_query(args, _ctx(engine)))
		self.assertEqual(engine.search_calls[0]['offset'], 3)
		self.assertEqual(engine.search_calls[0]['limit'], 3)
		uuids = [r['_uuid'] for r in out if isinstance(r, dict) and r.get('_type') == 'vulnerability']
		self.assertEqual(uuids, ['3', '4', '5'])

	def test_pagination_info_only_when_more(self):
		# 10 findings, full page of 3 at offset 0 -> there IS more -> Info emitted.
		findings = [_vuln(str(i), f'v{i}', f'h{i}') for i in range(10)]
		engine = _FakeEngine(findings)
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 3}, _ctx(engine)))
		infos = [o for o in out if isinstance(o, Info)]
		self.assertEqual(len(infos), 1)
		self.assertIn('offset=3', infos[0].message)
		self.assertEqual(engine.count_calls, 1)

	def test_no_pagination_info_on_partial_page(self):
		# page not full -> no count, no Info note.
		findings = [_vuln(str(i), f'v{i}', f'h{i}') for i in range(2)]
		engine = _FakeEngine(findings)
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 100}, _ctx(engine)))
		self.assertEqual([o for o in out if isinstance(o, Info)], [])
		self.assertEqual(engine.count_calls, 0)

	def test_no_pagination_info_when_full_page_is_all(self):
		# full page but total == page -> no more -> no Info.
		findings = [_vuln(str(i), f'v{i}', f'h{i}') for i in range(3)]
		engine = _FakeEngine(findings)
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 3}, _ctx(engine)))
		self.assertEqual([o for o in out if isinstance(o, Info)], [])


	def test_offset_past_the_end_returns_nothing_and_no_note(self):
		engine = _FakeEngine([_vuln(str(i), f'v{i}', f'h{i}') for i in range(3)])
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 2, 'offset': 10}, _ctx(engine)))
		self.assertEqual((_rows(out), _notes(out)), ([], []))

	def test_limit_zero_returns_every_finding_and_no_note(self):
		engine = _FakeEngine([_vuln(str(i), f'v{i}', f'h{i}') for i in range(5)])
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 0, 'offset': 1}, _ctx(engine)))
		self.assertEqual([r['_uuid'] for r in _rows(out)], ['1', '2', '3', '4'])
		self.assertEqual((_notes(out), engine.count_calls), ([], 0))

	def test_local_driver_pages_stored_and_unstored_findings_together(self):
		"""This run's unstored findings join the stored ones before the cut, and count in the total."""
		engine = _FakeEngine([_vuln(str(i), f'v{i}', f'h{i}') for i in range(3)])
		engine.backend = _LocalBackend()
		live = [_vuln(f'live{i}', f'l{i}', f'x{i}') for i in range(3)]
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 2, 'offset': 2}, _ctx(engine, live)))
		self.assertEqual([r['_uuid'] for r in _rows(out)], ['2', 'live0'])
		self.assertEqual(_notes(out), ['Showing results 2-4 of 6. Re-query with offset=4 for the next page.'])

	def test_local_driver_limit_zero_with_an_offset(self):
		engine = _FakeEngine([_vuln(str(i), f'v{i}', f'h{i}') for i in range(3)])
		engine.backend = _LocalBackend()
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'limit': 0, 'offset': 2},
		                         _ctx(engine, [_vuln('live', 'l', 'x')])))
		self.assertEqual([r['_uuid'] for r in _rows(out)], ['2', 'live'])


class TestGrouping(unittest.TestCase):
	def test_group_returns_reps_with_count_and_uuid(self):
		findings = [
			_vuln('a1', 'CVE-1', 'host-a'),
			_vuln('a2', 'CVE-1', 'host-b'),
			_vuln('b1', 'CVE-2', 'host-c'),
		]
		engine = _FakeEngine(findings)
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'group': True}, _ctx(engine)))
		reps = [o for o in out if isinstance(o, dict) and o.get('_type') == 'vulnerability']
		self.assertEqual(len(reps), 2)  # grouped by name -> 2 groups
		by_name = {r['name']: r for r in reps}
		self.assertEqual(by_name['CVE-1']['_group_count'], 2)
		self.assertEqual(by_name['CVE-2']['_group_count'], 1)
		# _uuid preserved as the drill-down handle
		self.assertTrue(all(r['_uuid'] for r in reps))
		# aggregated matched_at carries both targets of the CVE-1 group
		self.assertIn('host-a', by_name['CVE-1']['matched_at'])
		self.assertIn('host-b', by_name['CVE-1']['matched_at'])

	def test_group_pages_count_groups(self):
		engine = _FakeEngine([_vuln(f'{i}{j}', f'CVE-{i}', f'h{j}') for i in range(5) for j in range(2)])
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'group': True, 'limit': 2, 'offset': 2},
		                         _ctx(engine)))
		self.assertEqual([r['name'] for r in _rows(out)], ['CVE-2', 'CVE-3'])
		self.assertEqual(_notes(out), ['Showing groups 2-4 of 5. Re-query with offset=4 for the next page.'])
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'group': True, 'offset': 9}, _ctx(engine)))
		self.assertEqual((_rows(out), _notes(out)), ([], []))

	def test_group_at_the_scan_limit_is_complete(self):
		from secator.ai.tools import findings
		engine = _FakeEngine([_vuln(str(i), f'CVE-{i}', 'h') for i in range(3)])
		with unittest.mock.patch.object(findings, '_GROUP_SCAN_LIMIT', 3):
			out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'group': True}, _ctx(engine)))
		self.assertEqual((len(_rows(out)), _notes(out)), (3, []))

	def test_group_past_the_scan_limit_says_it_is_incomplete(self):
		from secator.ai.tools import findings
		engine = _FakeEngine([_vuln(str(i), f'CVE-{i}', 'h') for i in range(4)])
		with unittest.mock.patch.object(findings, '_GROUP_SCAN_LIMIT', 3):
			out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'group': True, 'limit': 2}, _ctx(engine)))
		self.assertEqual(len(_rows(out)), 2)
		[capped, page] = _notes(out)
		self.assertIn('Only the first 3 findings were grouped', capped)
		self.assertEqual(page, 'Showing groups 0-2 of 3. Re-query with offset=2 for the next page.')

	def test_group_joins_unstored_findings_of_the_local_run(self):
		engine = _FakeEngine([_vuln('a1', 'CVE-1', 'host-a')])
		engine.backend = _LocalBackend()
		live = [_vuln('a2', 'CVE-1', 'host-b'), _vuln('b1', 'CVE-2', 'host-c')]
		out = list(_handle_query({'query': {'_type': 'vulnerability'}, 'group': True}, _ctx(engine, live)))
		self.assertEqual({r['name']: r['_group_count'] for r in _rows(out)}, {'CVE-1': 2, 'CVE-2': 1})

	def test_group_without_single_type_errors(self):
		engine = _FakeEngine([])
		# _type is operator-wrapped (ambiguous) -> clear Error, no results.
		args = {'query': {'_type': {'$in': ['vulnerability', 'port']}}, 'group': True}
		out = list(_handle_query(args, _ctx(engine)))
		errors = [o for o in out if isinstance(o, Error)]
		self.assertEqual(len(errors), 1)
		self.assertIn('_type', errors[0].message)
		self.assertEqual(engine.search_calls, [])

	def test_group_missing_type_errors(self):
		engine = _FakeEngine([])
		out = list(_handle_query({'query': {'severity': 'high'}, 'group': True}, _ctx(engine)))
		self.assertEqual(len([o for o in out if isinstance(o, Error)]), 1)


if __name__ == '__main__':
	unittest.main()
