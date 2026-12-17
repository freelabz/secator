import json
import unittest
from unittest import mock

from secator.ai.tools.base import ActionContext, Call
from secator.ai.tools.findings import compact_row, identity_fields, meaningful_headers
from secator.ai.tools.pipeline import _shape, dispatch
from secator.output_types import Info, Port, Url, Vulnerability


class _Backend:
	name = 'mongodb'


class _Engine:
	def __init__(self, findings):
		self.findings, self.backend = findings, _Backend()

	def search(self, query, limit=0, offset=0, **kwargs):
		return [dict(f) for f in self.findings[offset:offset + limit if limit else None]]

	def count(self, query):
		return len(self.findings)


def _url(i):
	return {
		'_type': 'url', '_uuid': f'u{i}', 'url': f'https://www.example.com/page{i}', 'status_code': 200,
		'response_headers': {
			'Server': 'nginx', 'Date': 'Mon, 01 Jan 2024 00:00:00 GMT', 'Etag': '"abc"' * 20,
			'Set-Cookie': 'sid=' + 'x' * 60 + '; Path=/; HttpOnly', 'X-Request-Id': 'r' * 80,
			'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-cache, no-store, must-revalidate'},
		'_context': {}}


def _ctx(engine, budget=0):
	return ActionContext(targets=[], model='m', context={'workspace_id': 'ws1'}, _query_engine=engine,
	                     result_budget=budget)


def _run(args, ctx):
	call = Call('query_workspace', {'description': 'list', **args}, id='c1')
	call.kept = [item for item in dispatch(call, ctx) if isinstance(item, dict) or isinstance(item, Info)]
	return call, [item for item in call.kept if isinstance(item, dict)]


class TestMeaningfulHeaders(unittest.TestCase):

	def test_keeps_the_headers_that_matter_and_cuts_cookie_values(self):
		headers = meaningful_headers(_url(0)['response_headers'])
		self.assertEqual(headers, {
			'Server': 'nginx', 'Set-Cookie': 'sid=…; Path=/; HttpOnly', 'Access-Control-Allow-Origin': '*'})

	def test_cookie_list(self):
		self.assertEqual(meaningful_headers({'set-cookie': ['a=1; Secure', 'b=2']}), {'set-cookie': ['a=…; Secure', 'b=…']})

	def test_query_rows_carry_the_meaningful_headers_only(self):
		_, rows = _run({'query': {'_type': 'url'}}, _ctx(_Engine([_url(0)])))
		self.assertEqual(set(rows[0]['response_headers']), {'Server', 'Set-Cookie', 'Access-Control-Allow-Origin'})


class TestWholeRows(unittest.TestCase):

	def test_a_result_over_budget_drops_whole_rows_and_says_the_next_offset(self):
		ctx = _ctx(_Engine([_url(i) for i in range(40)]), budget=1500)
		call, _ = _run({'query': {'_type': 'url'}, 'limit': 40}, ctx)
		text, _, _ = _shape(call, ctx)
		body, note = text.rsplit('\n', 1)
		self.assertNotIn('[TRUNCATED]', text)
		data = json.loads(body.removeprefix('<workspace_data>\n').removesuffix('\n</workspace_data>'))
		note = json.loads(note)
		shown = [row for row in data['results'] if row.get('_type') == 'url']
		self.assertTrue(0 < len(shown) < 40)
		self.assertTrue(note['truncated'])
		self.assertIn(f'offset={len(shown)}', note['hint'])

	def test_a_result_within_budget_is_whole(self):
		ctx = _ctx(_Engine([_url(i) for i in range(3)]), budget=100_000)
		call, _ = _run({'query': {'_type': 'url'}}, ctx)
		text, _, _ = _shape(call, ctx)
		self.assertNotIn('truncated', text)


class TestCompactRows(unittest.TestCase):

	def test_identity_fields(self):
		self.assertEqual(identity_fields(Port), ['host', 'port', 'ip'])
		self.assertEqual(identity_fields(Vulnerability), ['id', 'name'])

	def test_compact_row(self):
		row = compact_row({**_url(0), 'title': 'Home', 'tech': ['nginx'], 'extra_data': {'x': 1}})
		self.assertNotIn('response_headers', row)
		self.assertNotIn('extra_data', row)
		self.assertEqual(row['_uuid'], 'u0')
		self.assertEqual(row['title'], 'Home')
		self.assertIn('url', Url._table_fields)

	def test_flag_on_gives_compact_rows_unless_full(self):
		engine = _Engine([{**_url(0), 'extra_data': {'x': 1}}])
		with mock.patch('secator.ai.tools.findings.CONFIG.addons.ai.compact_query_rows', True):
			_, rows = _run({'query': {'_type': 'url'}}, _ctx(engine))
			self.assertNotIn('extra_data', rows[0])
			_, rows = _run({'query': {'_type': 'url'}, 'full': True}, _ctx(engine))
			self.assertIn('extra_data', rows[0])

	def test_flag_off_by_default(self):
		_, rows = _run({'query': {'_type': 'url'}}, _ctx(_Engine([{**_url(0), 'extra_data': {'x': 1}}])))
		self.assertIn('extra_data', rows[0])
