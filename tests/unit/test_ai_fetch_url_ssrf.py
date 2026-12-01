"""fetch_url: optional strict SSRF mode, clearer errors, dedicated web proxy."""
import ipaddress
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	import requests
	from secator.ai.guardrails import PermissionEngine
	from secator.ai.tools import search as ws, web as fu
	from secator.ai.tools.base import ActionContext, Call
	from secator.ai.tools.pipeline import dispatch
	from secator.ai.tools.web import url_refusal, _build_session
	from secator.config import CONFIG
	from secator.output_types import Ai, Error


def _settings(strict=False, proxy_url=''):
	"""Patch the strict mode and the proxy the web tools read from the config."""
	return mock.patch.dict(CONFIG.addons.ai, {'fetch_url_ssrf_protection': strict, 'web_proxy_url': proxy_url})


def _items(name, **args):
	"""The items of one tool call."""
	# No permission rule names a host: what refuses a URL here is the SSRF check alone.
	engine = PermissionEngine({}, targets=['example.com'], workspace='')
	ctx = ActionContext(targets=['example.com'], model='m', context={'workspace_id': 'ws1'}, permission_engine=engine)
	return list(dispatch(Call(name, args, id='call_1'), ctx))


def fetch_url(url, strict=False, proxy_url='', **args):
	"""Run the fetch_url tool: (its ``web_page`` row, None) on success, (None, its error text) on failure."""
	with _settings(strict, proxy_url):
		items = _items('fetch_url', url=url, **args)
	errors = [item.message for item in items if isinstance(item, Error)]
	if errors:
		assert len(items) == 1 and errors[0].startswith('fetch_url: '), items
		return None, errors[0][len('fetch_url: '):]
	card, page = items
	assert isinstance(card, Ai) and card.ai_type == 'fetch_url' and page['_type'] == 'web_page'
	return page, None


class _Resp:
	"""Minimal streamed response stand-in for session.get()."""
	status_code = 200
	is_redirect = False
	url = 'https://example.com/'
	encoding = 'utf-8'

	def __init__(self, body=b'<html><title>T</title><body>hello</body></html>'):
		self.headers = {'Content-Type': 'text/html'}
		self.raw = mock.Mock()
		self.raw.read.return_value = body

	def close(self):
		pass


def _gai(addr):
	return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (addr, 0))]


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestStrictBlocksLiterals(unittest.TestCase):

	BLOCKED = (
		'http://169.254.169.254/latest/meta-data/',
		'http://127.0.0.1/', 'http://10.0.0.5/', 'http://192.168.1.1/', 'http://172.16.0.1/',
		'http://[::1]/', 'http://[fe80::1]/', 'http://[::ffff:127.0.0.1]/', 'http://100.100.100.200/',
	)

	def test_strict_blocks_without_dns(self):
		with mock.patch('socket.getaddrinfo', side_effect=AssertionError('no DNS expected')):
			for url in self.BLOCKED:
				self.assertIn('blocked to prevent SSRF', url_refusal(url, strict=True), url)

	def test_strict_blocks_localhost_via_resolution(self):
		with mock.patch('socket.getaddrinfo', return_value=_gai('127.0.0.1')) as gai:
			reason = url_refusal('http://localhost:8080/', strict=True)
		gai.assert_called_once()
		self.assertIn('resolves to a private/non-public address 127.0.0.1', reason)

	def test_strict_off_is_open(self):
		with mock.patch('socket.getaddrinfo', side_effect=AssertionError('no DNS expected')):
			for url in self.BLOCKED + ('http://localhost/', 'http://metadata.google.internal/'):
				self.assertIsNone(url_refusal(url, strict=False), url)

	def test_scheme(self):
		for strict in (False, True):
			self.assertIn('http/https only', url_refusal('file:///etc/passwd', strict=strict))

	def test_public_ip_literal_allowed(self):
		self.assertIsNone(url_refusal('https://8.8.8.8/', strict=False))
		self.assertIsNone(url_refusal('https://8.8.8.8/', strict=True))

	def test_blocked_hosts_never_fetched(self):
		with mock.patch('requests.Session.get') as get, \
			mock.patch('socket.getaddrinfo', return_value=_gai('127.0.0.1')):
			for url in ('http://169.254.169.254/', 'http://127.0.0.1/', 'http://localhost:8080/'):
				result, err = fetch_url(url, strict=True, proxy_url='')
				self.assertIsNone(result)
				self.assertIn('blocked to prevent SSRF', err)
			get.assert_not_called()


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestStrictOff(unittest.TestCase):

	def test_public_hostname_fetched_without_dns_precheck(self):
		with mock.patch('socket.getaddrinfo', side_effect=AssertionError('no DNS precheck expected')), \
			mock.patch('requests.Session.get', return_value=_Resp()) as get:
			result, err = fetch_url('https://github.com/', strict=False, proxy_url='')
		self.assertIsNone(err)
		self.assertEqual(result['title'], 'T')
		get.assert_called_once()

	def test_no_peer_validation_adapter(self):
		s = _build_session(strict=False)
		self.assertNotIsInstance(s.get_adapter('https://x/'), fu._PeerValidatingHTTPAdapter)
		self.assertFalse(s.trust_env)

	def test_dns_failure_error_message(self):
		exc = requests.ConnectionError(socket.gaierror(-2, 'Name or service not known'))
		with mock.patch('requests.Session.get', side_effect=exc):
			result, err = fetch_url('https://nvd.nist.gov/', strict=False, proxy_url='')
		self.assertIsNone(result)
		self.assertIn('could not resolve host nvd.nist.gov', err)
		self.assertIn('addons.ai.web_proxy_url', err)
		self.assertNotIn('not a public', err)

	def test_strict_mode_read_from_config(self):
		with mock.patch('socket.getaddrinfo', return_value=_gai('10.1.2.3')), mock.patch('requests.Session.get') as get:
			with _settings(strict=True):
				items = _items('fetch_url', url='https://evil.example/')
		self.assertIn('resolves to a private/non-public address 10.1.2.3', items[0].message)
		get.assert_not_called()


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestStrictOn(unittest.TestCase):

	def test_private_resolution_blocked(self):
		with mock.patch('socket.getaddrinfo', return_value=_gai('10.1.2.3')):
			reason = url_refusal('https://evil.example/', strict=True)
		self.assertIn('resolves to a private/non-public address 10.1.2.3', reason)

	def test_public_resolution_allowed(self):
		with mock.patch('socket.getaddrinfo', return_value=_gai('140.82.112.3')):
			self.assertIsNone(url_refusal('https://github.com/', strict=True))

	def test_unresolvable_host_message(self):
		with mock.patch('socket.getaddrinfo', side_effect=socket.gaierror(-2, 'nope')):
			reason = url_refusal('https://github.com/', strict=True)
		self.assertIn('could not resolve host github.com', reason)
		self.assertIn('addons.ai.web_proxy_url', reason)

	def test_proxied_hostname_not_resolved_locally(self):
		with mock.patch('socket.getaddrinfo', side_effect=AssertionError('no DNS expected')), \
			mock.patch('requests.Session.get', autospec=True, return_value=_Resp()) as get:
			result, err = fetch_url('https://github.com/', strict=True, proxy_url='http://10.0.0.1:3128')
		self.assertIsNone(err)
		self.assertEqual(get.call_args.args[0].proxies['https'], 'http://10.0.0.1:3128')

	def test_proxied_private_literal_blocked(self):
		with mock.patch('requests.Session.get') as get:
			for url in ('http://169.254.169.254/', 'http://127.0.0.1/'):
				result, err = fetch_url(url, strict=True, proxy_url='http://10.0.0.1:3128')
				self.assertIn('blocked to prevent SSRF', err)
		get.assert_not_called()

	def test_redirect_to_private_address_blocked(self):
		redirect = _Resp()
		redirect.status_code, redirect.headers, redirect.close = 302, {'location': 'http://127.0.0.1/'}, mock.Mock()
		redirect.is_redirect = True
		with mock.patch('requests.Session.get', return_value=redirect) as get:
			result, err = fetch_url('http://140.82.112.3/', strict=True, proxy_url='http://10.0.0.1:3128')
		self.assertIn("refused to fetch 'http://127.0.0.1/'", err)
		self.assertEqual(get.call_count, 1)
		redirect.close.assert_called_once()

	def test_local_resolving_socks_proxy_still_checked(self):
		with mock.patch.object(fu, 'check_proxy_url', return_value=None), \
			mock.patch('socket.getaddrinfo', return_value=_gai('10.1.2.3')), mock.patch('requests.Session.get') as get:
			result, err = fetch_url('https://evil.example/', strict=True, proxy_url='socks5://10.0.0.1:1080')
		self.assertIn('resolves to a private/non-public address 10.1.2.3', err)
		get.assert_not_called()

	def test_peer_validation_adapter_without_proxy(self):
		s = _build_session(strict=True)
		self.assertIsInstance(s.get_adapter('https://x/'), fu._PeerValidatingHTTPAdapter)

	def test_no_peer_validation_through_proxy(self):
		s = _build_session(strict=True, proxy_url='http://10.0.0.1:3128')
		self.assertNotIsInstance(s.get_adapter('https://x/'), fu._PeerValidatingHTTPAdapter)


class _Handler(BaseHTTPRequestHandler):
	def do_GET(self):
		self.server.hits.append((self.path, self.headers.get('Host')))
		body = b'<html><title>Local</title><body>ok</body></html>'
		self.send_response(200)
		self.send_header('Content-Type', 'text/html')
		self.send_header('Content-Length', str(len(body)))
		self.end_headers()
		self.wfile.write(body)

	def log_message(self, *args):
		pass


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestPinnedAddress(unittest.TestCase):
	"""Strict mode connects to the address it checked, never to a later lookup's answer."""

	# Used only as a lookup answer that passes the public check; never contacted.
	PUBLIC = '93.184.215.14'

	def setUp(self):
		self.server = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
		self.server.hits = []
		self.port = self.server.server_address[1]
		threading.Thread(target=self.server.serve_forever, daemon=True).start()
		self.addCleanup(self.server.server_close)
		self.addCleanup(self.server.shutdown)

	def _lookups(self, *answers):
		"""Patch getaddrinfo: hostname lookups get ``answers`` in order (last one repeats);
		IP literals resolve to themselves. Returns the patcher and the list of looked-up hostnames."""
		names = []

		def fake(host, port, *args, **kwargs):
			try:
				ipaddress.ip_address(host)
				addr = host
			except ValueError:
				names.append(host)
				addr = answers[min(len(names), len(answers)) - 1]
			return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (addr, port or 0))]
		return mock.patch('socket.getaddrinfo', side_effect=fake), names

	def test_later_lookup_to_loopback_refused_before_connect(self):
		lookups, _ = self._lookups(self.PUBLIC, '127.0.0.1')
		with lookups, mock.patch('urllib3.util.connection.create_connection') as connect:
			result, err = fetch_url(f'http://example.com:{self.port}/', strict=True, proxy_url='')
		self.assertIsNone(result)
		self.assertEqual(
			err, f"refused to fetch 'http://example.com:{self.port}/': "
			'host example.com resolves to a non-public address (blocked to prevent SSRF)')
		connect.assert_not_called()
		self.assertEqual(self.server.hits, [])

	def test_connects_to_checked_address_keeping_host(self):
		# Treat the local test server as public so the full strict path runs without network.
		from urllib3.util import connection
		lookups, names = self._lookups('127.0.0.1')
		with lookups, mock.patch.object(fu, '_ip_is_public', return_value=True), \
			mock.patch('urllib3.util.connection.create_connection', wraps=connection.create_connection) as connect:
			result, err = fetch_url(f'http://example.com:{self.port}/page', strict=True, proxy_url='')
		self.assertIsNone(err)
		self.assertEqual(result['title'], 'Local')
		self.assertEqual(connect.call_args.args[0], ('127.0.0.1', self.port))
		self.assertEqual(names, ['example.com', 'example.com'])  # pre-check + connection, nothing after
		self.assertEqual(self.server.hits, [('/page', f'example.com:{self.port}')])

	def test_strict_off_not_pinned(self):
		lookups, _ = self._lookups('127.0.0.1')
		with lookups:
			result, err = fetch_url(f'http://example.com:{self.port}/', strict=False, proxy_url='')
		self.assertIsNone(err)
		self.assertEqual(result['title'], 'Local')

	def test_https_refused_before_tls(self):
		lookups, _ = self._lookups('10.0.0.5')
		conn = fu._PinnedHTTPSConnection('example.com', 443)
		with lookups, mock.patch('urllib3.util.connection.create_connection') as connect:
			with self.assertRaises(fu._NonPublicAddress):
				conn.connect()
		connect.assert_not_called()

	def test_unresolvable_at_connect(self):
		conn = fu._PinnedHTTPConnection('example.com', 80)
		with mock.patch('socket.getaddrinfo', side_effect=socket.gaierror(-2, 'nope')), \
			mock.patch('urllib3.util.connection.create_connection') as connect:
			with self.assertRaises(socket.gaierror):
				conn.connect()
		connect.assert_not_called()

	def test_pools_use_pinned_connections(self):
		pm = _build_session(strict=True).get_adapter('https://x/').poolmanager
		self.assertIs(pm.connection_from_url('https://example.com/').ConnectionCls, fu._PinnedHTTPSConnection)
		self.assertIs(pm.connection_from_url('http://example.com/').ConnectionCls, fu._PinnedHTTPConnection)

	def test_addresses_tried_in_resolver_order(self):
		infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, 0)) for a in ('198.51.100.9', '192.0.2.1', '198.51.100.9')]
		with mock.patch('socket.getaddrinfo', return_value=infos):
			self.assertEqual(fu._resolve('example.com'), ['198.51.100.9', '192.0.2.1'])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestWebProxy(unittest.TestCase):

	def test_configured_proxy_used_and_env_ignored(self):
		seen = {}

		def fake_send(adapter, request, **kwargs):
			seen['proxies'] = kwargs.get('proxies')
			raise requests.ConnectionError('stop')

		env = {'HTTPS_PROXY': 'http://env-proxy:9999', 'HTTP_PROXY': 'http://env-proxy:9999', 'NO_PROXY': '*'}
		with mock.patch.dict('os.environ', env), \
			mock.patch('requests.adapters.HTTPAdapter.send', autospec=True, side_effect=fake_send):
			fetch_url('https://example.com/', strict=False, proxy_url='http://corp-proxy:3128')
		self.assertEqual(seen['proxies'].get('https'), 'http://corp-proxy:3128')
		self.assertNotIn('env-proxy', str(seen['proxies']))

	def test_env_proxies_ignored_without_config(self):
		seen = {}

		def fake_send(adapter, request, **kwargs):
			seen['proxies'] = kwargs.get('proxies')
			raise requests.ConnectionError('stop')

		with mock.patch.dict('os.environ', {'HTTPS_PROXY': 'http://env-proxy:9999'}), \
			mock.patch('requests.adapters.HTTPAdapter.send', autospec=True, side_effect=fake_send):
			fetch_url('https://example.com/', strict=False, proxy_url='')
		self.assertFalse(seen['proxies'].get('https'))

	def test_bad_proxy_scheme(self):
		result, err = fetch_url('https://example.com/', strict=False, proxy_url='ftp://p:21')
		self.assertIsNone(result)
		self.assertIn('not supported', err)

	def test_socks_without_pysocks(self):
		with mock.patch.dict('sys.modules', {'socks': None}):
			result, err = fetch_url('https://example.com/', strict=False, proxy_url='socks5h://p:1080')
		self.assertIsNone(result)
		self.assertIn("requests[socks]", err)

	def test_web_search_uses_proxy(self):
		proxy = 'http://corp-proxy:3128'
		with _settings(proxy_url=proxy), mock.patch.object(ws.requests, 'request') as request:
			request.return_value.json.return_value = {'exploits': []}
			ws.sploitus_search('log4j')
		self.assertEqual(request.call_args.kwargs['proxies'], {'http': proxy, 'https': proxy})

	def test_web_search_no_proxy_by_default(self):
		with _settings(), mock.patch.object(ws.requests, 'request') as request:
			request.return_value.json.return_value = {'exploits': []}
			ws.sploitus_search('log4j')
		self.assertIsNone(request.call_args.kwargs['proxies'])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestConfigKeys(unittest.TestCase):

	def test_defaults(self):
		from secator.config import SecatorConfig
		cfg = SecatorConfig()
		self.assertFalse(cfg.addons.ai.fetch_url_ssrf_protection)
		self.assertEqual(cfg.addons.ai.web_proxy_url, '')


def _cert_verify_error():
	"""A requests SSLError shaped like a real certificate failure behind a TLS-intercepting proxy:
	requests SSLError -> urllib3 MaxRetryError -> urllib3 SSLError -> ssl.SSLCertVerificationError
	(whose ``reason`` is the str 'CERTIFICATE_VERIFY_FAILED')."""
	import ssl
	from urllib3.exceptions import MaxRetryError, SSLError as Urllib3SSLError
	cert_err = ssl.SSLCertVerificationError(
		1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate')
	cert_err.reason = 'CERTIFICATE_VERIFY_FAILED'
	u3 = Urllib3SSLError(cert_err)
	u3.__cause__ = cert_err
	retry = MaxRetryError(None, '/security/vulnerabilities_24.html', reason=u3)
	return requests.exceptions.SSLError(retry), cert_err


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestTlsErrors(unittest.TestCase):

	def test_exc_chain_skips_str_reason(self):
		exc, cert_err = _cert_verify_error()
		self.assertIsInstance(cert_err.reason, str)
		chain = list(fu._exc_chain(exc))
		self.assertIn(cert_err, chain)
		self.assertTrue(all(isinstance(e, BaseException) for e in chain))

	def test_is_dns_failure_false_for_cert_error(self):
		exc, _ = _cert_verify_error()
		self.assertFalse(fu._caused_by(exc, socket.gaierror))

	def test_fetch_url_cert_error_message(self):
		exc, _ = _cert_verify_error()
		for proxy in ('', 'http://corp-proxy:3128'):
			with mock.patch('requests.Session.get', side_effect=exc):
				result, err = fetch_url('https://example.com/', strict=False, proxy_url=proxy)
			self.assertIsNone(result)
			self.assertIn("failed to fetch 'https://example.com/'", err)
			self.assertIn('TLS certificate verification failed', err)
			self.assertIn('SSL_VERIFY=False', err)
			self.assertIn('REQUESTS_CA_BUNDLE', err)

	def test_fetch_url_other_ssl_error_str_reason(self):
		import ssl
		from urllib3.exceptions import MaxRetryError
		inner = ssl.SSLError(1, '[SSL: WRONG_VERSION_NUMBER] wrong version number')
		inner.reason = 'WRONG_VERSION_NUMBER'
		exc = requests.exceptions.SSLError(MaxRetryError(None, '/', reason=inner))
		with mock.patch('requests.Session.get', side_effect=exc):
			result, err = fetch_url('https://example.com/', strict=False, proxy_url='')
		self.assertIsNone(result)
		self.assertTrue(err.startswith("failed to fetch 'https://example.com/'"))
		self.assertNotIn('verification failed', err)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSslVerify(unittest.TestCase):

	def _env(self, **env):
		"""Set ``env``; SSL_VERIFY / REQUESTS_CA_BUNDLE are unset unless given. Restored on cleanup."""
		import os
		patcher = mock.patch.dict('os.environ', env)
		patcher.start()
		self.addCleanup(patcher.stop)
		for k in ('SSL_VERIFY', 'REQUESTS_CA_BUNDLE'):
			if k not in env:
				os.environ.pop(k, None)

	def test_verify_on_by_default(self):
		self._env()
		self.assertIs(fu.ai_web_verify(), True)
		self.assertIs(_build_session(strict=False).verify, True)

	def test_ssl_verify_false_disables(self):
		for val in ('False', 'false', '0', 'no', 'off'):
			self._env(SSL_VERIFY=val)
			self.assertIs(_build_session(strict=False).verify, False)

	def test_empty_ssl_verify_keeps_verification(self):
		for val in ('', '  '):
			self._env(SSL_VERIFY=val)
			self.assertIs(_build_session(strict=False).verify, True)

	def test_ssl_verify_true_keeps_verification(self):
		self._env(SSL_VERIFY='True')
		self.assertIs(_build_session(strict=False).verify, True)

	def test_ca_bundle_env(self):
		self._env(REQUESTS_CA_BUNDLE='/etc/proxy-ca.pem')
		self.assertEqual(_build_session(strict=False).verify, '/etc/proxy-ca.pem')

	def test_verify_sent_and_env_proxy_not_used(self):
		seen = {}

		def fake_send(adapter, request, **kwargs):
			seen.update(kwargs)
			raise requests.ConnectionError('stop')

		self._env(SSL_VERIFY='False', HTTPS_PROXY='http://env-proxy:9999')
		with mock.patch('requests.adapters.HTTPAdapter.send', autospec=True, side_effect=fake_send):
			result, err = fetch_url('https://example.com/', strict=False, proxy_url='')
		self.assertIsNone(result)
		self.assertIs(seen['verify'], False)
		self.assertFalse(seen['proxies'].get('https'))

	def test_web_search_engines_follow_ssl_verify(self):
		for env, expected in (({}, True), ({'SSL_VERIFY': 'False'}, False)):
			self._env(**env)
			with mock.patch.object(ws.requests, 'request') as request:
				request.return_value.json.return_value = {'exploits': []}
				ws.sploitus_search('log4j')
			self.assertIs(request.call_args.kwargs['verify'], expected)

	def test_urllib_engine_follows_ssl_verify(self):
		import ssl
		for env, mode in (({}, ssl.CERT_REQUIRED), ({'SSL_VERIFY': 'False'}, ssl.CERT_NONE)):
			self._env(**env)
			with _settings(), mock.patch('urllib.request.urlopen') as urlopen:
				ws._urlopen(mock.Mock())
			self.assertEqual(urlopen.call_args.kwargs['context'].verify_mode, mode)

	def test_urllib_engine_proxy_keeps_ssl_verify(self):
		import ssl
		import urllib.request
		self._env(SSL_VERIFY='False')
		with _settings(proxy_url='http://corp-proxy:3128'), mock.patch('urllib.request.build_opener') as build:
			ws._urlopen(mock.Mock())
		https = [h for h in build.call_args.args if isinstance(h, urllib.request.HTTPSHandler)]
		self.assertEqual(https[0]._context.verify_mode, ssl.CERT_NONE)
