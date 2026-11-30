"""fetch_url: bounded body reads on redirect and non-redirect responses (HTTP layer mocked)."""
import io
import tracemalloc
import unittest
import zlib
from unittest import mock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from requests.adapters import HTTPAdapter
	from urllib3.response import HTTPResponse
	from secator.ai.tools import web as fu
	from secator.ai.tools.web import fetch_url

_BIG = 20_000_000  # well above fu._MAX_BYTES


class _CountingBody(io.RawIOBase):
	"""A lazily generated body of ``size`` bytes that records how many bytes were read."""

	def __init__(self, size, chunk=b'a'):
		self.size = size
		self.chunk = chunk
		self.read_bytes = 0

	def readable(self):
		return True

	def readinto(self, buf):
		n = min(len(buf), self.size - self.read_bytes)
		if n <= 0:
			return 0
		buf[:n] = (self.chunk * n)[:n]
		self.read_bytes += n
		return n


def _raw(status, headers, body):
	return HTTPResponse(body=body, headers=headers, status=status, preload_content=False, decode_content=True)


class _FakeSend:
	"""Stand-in for ``HTTPAdapter.send``: serve canned urllib3 responses keyed by URL."""

	def __init__(self, routes):
		self.routes = routes
		self.calls = []

	def __call__(self, adapter, request, **kwargs):
		self.calls.append(request.url)
		status, headers, body = self.routes[request.url]
		return adapter.build_response(request, _raw(status, headers, body))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRedirectBodyNotRead(unittest.TestCase):

	def _fetch(self, routes, url, strict=False):
		send = _FakeSend(routes)
		with mock.patch.object(HTTPAdapter, 'send', autospec=True, side_effect=send):
			res, err = fetch_url(url, strict=strict, proxy_url='')
		return res, err, send

	def test_redirect_body_is_not_read(self):
		big = _CountingBody(_BIG)
		routes = {
			'http://a.example/': (302, {'Location': '/next', 'Content-Length': str(_BIG)}, big),
			'http://a.example/next': (200, {'Content-Type': 'text/html'}, io.BytesIO(b'<title>T</title>ok')),
		}
		res, err, send = self._fetch(routes, 'http://a.example/')
		self.assertIsNone(err)
		self.assertEqual(res['url'], 'http://a.example/next')
		self.assertEqual(res['title'], 'T')
		self.assertEqual(big.read_bytes, 0)
		self.assertTrue(big.closed)
		self.assertEqual(send.calls, ['http://a.example/', 'http://a.example/next'])

	def test_redirect_chain_reads_no_hop_body(self):
		bodies = [_CountingBody(_BIG) for _ in range(3)]
		routes = {
			'http://a.example/0': (301, {'Location': 'http://a.example/1'}, bodies[0]),
			'http://a.example/1': (307, {'Location': 'http://a.example/2'}, bodies[1]),
			'http://a.example/2': (308, {'Location': 'http://a.example/end'}, bodies[2]),
			'http://a.example/end': (200, {'Content-Type': 'text/plain'}, io.BytesIO(b'done')),
		}
		res, err, _ = self._fetch(routes, 'http://a.example/0')
		self.assertIsNone(err)
		self.assertEqual(res['text'], 'done')
		self.assertEqual([b.read_bytes for b in bodies], [0, 0, 0])

	def test_too_many_redirects_reads_no_body(self):
		loop = _CountingBody(_BIG)
		routes = {'http://a.example/': (302, {'Location': 'http://a.example/'}, loop)}
		res, err, send = self._fetch(routes, 'http://a.example/')
		self.assertIsNone(res)
		self.assertIn('too many redirects', err)
		self.assertEqual(len(send.calls), fu._MAX_REDIRECTS + 1)
		self.assertEqual(loop.read_bytes, 0)

	def test_redirect_without_location(self):
		routes = {'http://a.example/': (302, {}, _CountingBody(_BIG))}
		res, err, _ = self._fetch(routes, 'http://a.example/')
		self.assertIsNone(res)
		self.assertIn('no Location', err)

	def test_strict_redirect_to_private_refused_without_reading(self):
		big = _CountingBody(_BIG)
		routes = {'http://93.184.215.14/': (302, {'Location': 'http://169.254.169.254/'}, big)}
		res, err, send = self._fetch(routes, 'http://93.184.215.14/', strict=True)
		self.assertIsNone(res)
		self.assertIn('refused to fetch', err)
		self.assertEqual(send.calls, ['http://93.184.215.14/'])
		self.assertEqual(big.read_bytes, 0)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestPageBodyBounded(unittest.TestCase):

	def _fetch(self, routes, url):
		send = _FakeSend(routes)
		extract = mock.patch.object(fu, '_extract_text', wraps=fu._extract_text)
		with mock.patch.object(HTTPAdapter, 'send', autospec=True, side_effect=send), extract as extract:
			res, err = fetch_url(url, strict=False, proxy_url='')
		return res, err, extract

	def test_large_page_read_is_capped(self):
		big = _CountingBody(_BIG)
		routes = {'http://a.example/': (200, {'Content-Type': 'text/plain'}, big)}
		res, err, extract = self._fetch(routes, 'http://a.example/')
		self.assertIsNone(err)
		self.assertTrue(res['truncated'])
		self.assertLessEqual(big.read_bytes, fu._MAX_BYTES + 1)
		self.assertLessEqual(len(extract.call_args[0][0]), fu._MAX_BYTES)
		self.assertTrue(big.closed)

	def test_compressed_page_decoded_size_is_bounded(self):
		# ~400 MB of 'a' gzips to ~400 KB: decoding must stop near the cap, not inflate it all.
		comp = zlib.compressobj(9, zlib.DEFLATED, 31)
		block = b'a' * 1_000_000
		payload = b''.join(comp.compress(block) for _ in range(400)) + comp.flush()
		routes = {'http://a.example/': (200, {'Content-Type': 'text/plain', 'Content-Encoding': 'gzip'}, io.BytesIO(payload))}
		tracemalloc.start()
		try:
			res, err, extract = self._fetch(routes, 'http://a.example/')
			_, peak = tracemalloc.get_traced_memory()
		finally:
			tracemalloc.stop()
		self.assertIsNone(err)
		self.assertTrue(res['truncated'])
		self.assertLessEqual(len(extract.call_args[0][0]), fu._MAX_BYTES)
		self.assertLess(peak, 100_000_000)

	def test_binary_content_type_body_not_read(self):
		big = _CountingBody(_BIG)
		routes = {'http://a.example/': (200, {'Content-Type': 'application/octet-stream'}, big)}
		res, err, _ = self._fetch(routes, 'http://a.example/')
		self.assertIsNone(res)
		self.assertIn('not text', err)
		self.assertEqual(big.read_bytes, 0)


if __name__ == '__main__':
	unittest.main()
