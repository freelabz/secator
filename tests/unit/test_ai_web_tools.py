"""fetch_url and web_search as tool calls: the items they yield, their arguments, their failures."""
import unittest
from unittest import mock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.tools import search as ws
	from secator.ai.tools.base import ActionContext, Call
	from secator.ai.tools.pipeline import dispatch
	from secator.config import CONFIG
	from secator.output_types import Ai, Error, Info

CONTEXT = {'workspace_id': 'ws1', 'session_id': 's1', 'tool_call_id': 'call_1'}
DDG_BODY = (
	'<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fa.example%2F">Title <b>A</b></a>'
	'<a class="result__a" href="https://b.example/">Title B</a><a class="result__snippet">Snippet &amp; B</a>'
)


def _items(name, **args):
	"""The items of one tool call run in a session of a workspace."""
	ctx = ActionContext(targets=['example.com'], model='m', context={'workspace_id': 'ws1'}, session_id='s1')
	return list(dispatch(Call(name, args, id='call_1'), ctx))


def _settings(tavily_api_key=''):
	"""No proxy, and the given answer-engine key."""
	return mock.patch.dict(CONFIG.addons.ai, {'web_proxy_url': ''}), \
		mock.patch.dict(CONFIG.addons.ai.web_search, {'tavily_api_key': tavily_api_key})


class _Page:
	"""A streamed response standing in for what ``requests.Session.get`` returns."""
	status_code = 200
	url = 'https://example.com/final'
	encoding = 'utf-8'

	def __init__(self, body, content_type='text/html'):
		self.headers = {'Content-Type': content_type}
		self.raw = mock.Mock(**{'read.return_value': body})

	def close(self):
		pass


class _Html:
	"""The answer of the HTML search endpoint, as ``urlopen`` returns it."""

	def __init__(self, body, status=200):
		self.body, self.status = body, status

	def read(self):
		return self.body.encode()

	def __enter__(self):
		return self

	def __exit__(self, *exc):
		return False


def _json(data):
	"""The answer of a JSON search API, as the shared session returns it."""
	return mock.Mock(**{'json.return_value': data})


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestFetchUrlTool(unittest.TestCase):

	def _fetch(self, body, content_type='text/html', **args):
		with mock.patch.dict(CONFIG.addons.ai, {'fetch_url_ssrf_protection': False, 'web_proxy_url': ''}), \
			mock.patch('requests.Session.get', return_value=_Page(body, content_type)):
			return _items('fetch_url', url='https://example.com/', **args)

	def test_card_and_page_row(self):
		body = b'<html><title> A  page </title><script>x()</script><body><p>hello   world</p></body></html>'
		card, page = self._fetch(body)
		self.assertIsInstance(card, Ai)
		self.assertEqual((card.ai_type, card.content), ('fetch_url', 'A page\nhello world'))
		self.assertEqual(card.extra_data, {
			'url': 'https://example.com/final', 'status': 200, 'title': 'A page', 'content_type': 'text/html',
			'truncated': False, 'ai_query_result': True})
		self.assertEqual({k: card._context.get(k) for k in CONTEXT}, CONTEXT)
		self.assertNotIn('ai_query_result', card._context)
		self.assertEqual(page, {
			'_type': 'web_page', 'url': 'https://example.com/final', 'status': 200, 'title': 'A page',
			'text': 'A page\nhello world', '_context': {**card._context, 'ai_query_result': True}})

	def test_text_is_cut_to_max_chars_within_bounds(self):
		body = b'x' * 300_000
		for max_chars, kept in ((None, 20_000), (1000, 1000), (1000.9, 1000), (1, 200), (10**9, 200_000), ([5], 20_000)):
			card, page = self._fetch(body, 'text/plain', max_chars=max_chars)
			self.assertEqual(page['text'], 'x' * kept + '\n... [truncated]', max_chars)
			self.assertTrue(card.extra_data['truncated'])

	def test_blank_lines_collapsed(self):
		_, page = self._fetch(b'a  b\n\n\n\n\tc ', 'text/plain')
		self.assertEqual(page['text'], 'a b\n\nc')

	def test_binary_content_refused(self):
		items = self._fetch(b'\x89PNG', 'image/png')
		self.assertEqual([type(i) for i in items], [Error])
		self.assertEqual(items[0].message, "fetch_url: content-type 'image/png' is not text; not fetching binary content")

	def test_url_required(self):
		for args in ({}, {'url': '  '}, {'url': None}):
			items = _items('fetch_url', **args)
			self.assertEqual([i.message for i in items], ['fetch_url requires a `url`.'])
			self.assertIsInstance(items[0], Error)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestWebSearchTool(unittest.TestCase):

	def _search(self, html=None, api=None, tavily_api_key='', status=200, **args):
		"""Run web_search with the HTML endpoint answering ``html`` (down when None) and the JSON APIs ``api``."""
		proxy, key = _settings(tavily_api_key)
		urlopen = mock.Mock(side_effect=OSError('down')) if html is None else mock.Mock(return_value=_Html(html, status))
		with proxy, key, mock.patch('urllib.request.urlopen', urlopen), \
			mock.patch.object(ws.requests, 'request', return_value=_json(api or {})) as self.request:
			return _items('web_search', **args)

	def test_links_card_and_rows(self):
		card, *rows = self._search(DDG_BODY, query=' poc ', mode='LINKS')
		hits = [
			{'_type': 'web_result', 'title': 'Title A', 'url': 'https://a.example/', 'snippet': ''},
			{'_type': 'web_result', 'title': 'Title B', 'url': 'https://b.example/', 'snippet': 'Snippet & B'}]
		self.assertEqual((card.ai_type, card.content), ('web_search', 'poc'))
		self.assertEqual(card.extra_data, {'results': hits, 'count': 2, 'mode': 'links', 'engine': 'duckduckgo'})
		self.assertEqual({k: card._context.get(k) for k in CONTEXT}, CONTEXT)
		self.assertEqual(rows, [{**hit, '_context': {**card._context, 'ai_query_result': True}} for hit in hits])
		self.request.assert_not_called()

	def test_max_results_within_bounds(self):
		for max_results, count in ((1, 1), (0, 1), (1.9, 1), (None, 2), ('junk', 2)):
			card, *rows = self._search(DDG_BODY, query='q', max_results=max_results)
			self.assertEqual((card.extra_data['count'], len(rows)), (count, count), max_results)

	def test_no_results(self):
		card, note = self._search('<html>challenge</html>', query='q', mode='nonsense')
		self.assertEqual(card.extra_data, {'results': [], 'count': 0, 'mode': 'answer', 'engine': 'duckduckgo'})
		self.assertIsInstance(note, Info)
		self.assertEqual(note.message, "web_search (answer via duckduckgo) returned no results for 'q'.")

	def test_instant_answer_when_html_endpoint_gives_nothing(self):
		api = {'AbstractText': ' About it ', 'Heading': 'It', 'AbstractURL': 'https://w.example/it', 'RelatedTopics': [
			{'Text': 'One', 'FirstURL': 'https://w.example/1'},
			{'Name': 'Group', 'Topics': [{'Text': 'Two', 'FirstURL': 'https://w.example/2'}, {'Text': 'no link'}]}]}
		for html, status in ((None, 200), ('no hits', 200), (DDG_BODY, 202)):
			card, *rows = self._search(html, api, status=status, query='it', max_results=2)
			self.assertEqual(card.extra_data['engine'], 'duckduckgo_ia')
			self.assertEqual([(r['_type'], r['title'], r['url'], r['snippet']) for r in rows], [
				('web_answer', 'It', 'https://w.example/it', 'About it'),
				('web_result', 'One', 'https://w.example/1', 'One')])
		method, url = self.request.call_args.args
		self.assertEqual((method, url), ('GET', 'https://api.duckduckgo.com/'))
		self.assertEqual(self.request.call_args.kwargs['params']['q'], 'it')

	def test_exploit_mode(self):
		api = {'exploits': [{'title': f' E{i} ', 'href': f'https://s.example/{i}', 'score': i, 'type': 'poc',
		                     'published': '2024-01-01'} for i in range(40)]}
		card, *rows = self._search(None, api, query='log4j', mode='exploit', max_results=99, exploit_type='TOOLS',
		                           sort='Date')
		self.assertEqual((card.extra_data['engine'], card.extra_data['count'], len(rows)), ('sploitus', 25, 25))
		self.assertEqual({k: v for k, v in rows[1].items() if k != '_context'}, {
			'_type': 'exploit_result', 'title': 'E1', 'url': 'https://s.example/1', 'score': 1, 'type': 'poc',
			'published': '2024-01-01'})
		self.assertEqual(self.request.call_args.args, ('POST', 'https://sploitus.com/search'))
		self.assertEqual(self.request.call_args.kwargs['json'],
		                 {'type': 'tools', 'sort': 'date', 'query': 'log4j', 'title': False, 'offset': 0})

	def test_exploit_arguments_fall_back_to_defaults(self):
		self._search(None, {}, query='q', mode='exploit', exploit_type='nonsense', sort='nonsense')
		self.assertEqual(self.request.call_args.kwargs['json']['type'], 'exploits')
		self.assertEqual(self.request.call_args.kwargs['json']['sort'], 'default')

	def test_exploit_mode_result_count_without_a_number(self):
		api = {'exploits': [{'title': f'E{i}'} for i in range(40)]}
		for args, count in (({}, 5), ({'max_results': None}, 10)):
			card, *rows = self._search(None, api, query='q', mode='exploit', **args)
			self.assertEqual(len(rows), count, args)

	def test_answer_engine_used_only_with_a_key_and_in_answer_mode(self):
		api = {'answer': ' Because. ', 'results': [{'title': f't{i}', 'url': f'https://r.example/{i}', 'content': ' c '}
		                                           for i in range(30)]}
		card, answer, *rows = self._search(DDG_BODY, api, tavily_api_key='KEY', query='why', max_results=25)
		self.assertEqual(card.extra_data['engine'], 'tavily')
		self.assertEqual({k: v for k, v in answer.items() if k != '_context'},
		                 {'_type': 'web_answer', 'title': 'Synthesized answer', 'url': '', 'snippet': 'Because.'})
		self.assertEqual((len(rows), rows[0]['snippet']), (20, 'c'))
		sent = self.request.call_args.kwargs
		self.assertEqual((sent['headers']['Authorization'], sent['json']['max_results']), ('Bearer KEY', 20))
		card, *_ = self._search(DDG_BODY, api, tavily_api_key='KEY', query='why', mode='links')
		self.assertEqual(card.extra_data['engine'], 'duckduckgo')
		card, *_ = self._search(DDG_BODY, api, query='why')
		self.assertEqual(card.extra_data['engine'], 'duckduckgo')

	def test_failing_answer_engine_falls_back(self):
		proxy, key = _settings('KEY')
		with proxy, key, mock.patch('urllib.request.urlopen', return_value=_Html(DDG_BODY)), \
			mock.patch.object(ws.requests, 'request', side_effect=OSError('down')):
			card, *rows = _items('web_search', query='why')
		self.assertEqual((card.extra_data['engine'], len(rows)), ('duckduckgo', 2))

	def test_query_required(self):
		for args in ({}, {'query': '  '}, {'query': None}):
			items = _items('web_search', **args)
			self.assertEqual([i.message for i in items], ['web_search requires a non-empty `query`.'])
			self.assertIsInstance(items[0], Error)


if __name__ == '__main__':
	unittest.main()
