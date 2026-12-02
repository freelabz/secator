"""fetch_url: read one web page as text; its strict mode only ever connects to public addresses."""
import ipaddress
import os
import re
import socket
import ssl
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

from secator.ai.endpoint import _ssl_verify
from secator.ai.tools.base import BaseTool, ToolError, result_context
from secator.config import CONFIG
from secator.output_types import Ai
from secator.requests import fetch
from secator.utils import debug

_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
_ACCEPT = 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8'
_TIMEOUT = 20
_MAX_BYTES = 2_000_000   # of the raw download
_MAX_CHARS = 20_000      # of the extracted text, by default
_MAX_REDIRECTS = 5
_TEXT_CT = (
	'text/', 'application/json', 'application/xml', 'application/xhtml', '+json', '+xml', 'application/rss',
	'application/atom')
_PROXY_SCHEMES = ('http', 'https', 'socks4', 'socks4a', 'socks5', 'socks5h')
_NO_DNS_HINT = 'no DNS; configure addons.ai.web_proxy_url if behind a proxy'
_WS_RE = re.compile(r'[ \t\r\f\v]+')
_MULTINL_RE = re.compile(r'\n{3,}')


def clamp(value, low, high, default):
	"""An integer argument within its bounds; the default when the model sent no number."""
	return max(low, min(high, int(value))) if isinstance(value, (int, float)) else default


# --- strict mode: public addresses only -----------------------------------------------------------------

def _resolve(host):
	"""Addresses of ``host`` in resolver order, or None when it does not resolve."""
	try:
		infos = socket.getaddrinfo(host, None)
	except (socket.gaierror, UnicodeError, OSError):
		return None
	return list(dict.fromkeys(info[4][0] for info in infos)) or None


def _ip_is_public(ip):
	"""Whether ``ip`` is globally routable, looking inside IPv4-mapped and 6to4 addresses."""
	if isinstance(ip, ipaddress.IPv6Address):
		inner = ip.ipv4_mapped or ip.sixtofour
		if inner is not None:
			return _ip_is_public(inner)
	# Both tests on purpose: `is_global` is the one that rejects shared address space (100.64.0.0/10, where
	# some cloud metadata endpoints live), the explicit list names the ranges that must never pass.
	return ip.is_global and not (
		ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _non_public(addrs):
	"""The first resolved address that is not public, or None; one that does not parse is not public."""
	for addr in addrs:
		try:
			if _ip_is_public(ipaddress.ip_address(addr.split('%')[0])):
				continue
		except ValueError:
			pass
		return addr
	return None


def url_refusal(url, strict=True, proxied=False):
	"""Why ``url`` may not be requested, or None: http(s) only; strict mode also requires a public host.

	An IP literal is checked as is. A hostname must resolve, to public addresses only, unless the request
	is ``proxied`` through a proxy that resolves names itself.
	"""
	try:
		parts = urlparse(url)
		host = parts.hostname
	except ValueError:
		return 'unparseable URL'
	if parts.scheme not in ('http', 'https'):
		return f"scheme {parts.scheme or '(none)'!r} not allowed (http/https only)"
	if not host:
		return 'URL has no host'
	if not strict:
		return None
	try:
		ip = ipaddress.ip_address(host)
	except ValueError:
		ip = None
	if ip is not None:
		return None if _ip_is_public(ip) else f'host {host} is a private/non-public address (blocked to prevent SSRF)'
	if proxied:
		return None
	addrs = _resolve(host)
	if addrs is None:
		return f'could not resolve host {host} ({_NO_DNS_HINT})'
	bad = _non_public(addrs)
	return f'host {host} resolves to a private/non-public address {bad} (blocked to prevent SSRF)' if bad else None


class _NonPublicAddress(NewConnectionError):
	"""The host of a pinned connection resolved to a non-public address."""


class _PinnedAddressMixin:
	"""Connection that resolves its host once, checks the answer and connects to that address only.

	``url_refusal`` checks the host's records, but urllib3 would resolve the host again to open the socket
	and could get another answer. ``Host``, SNI and the certificate check keep using the hostname.
	"""

	def _new_conn(self):
		host = self._dns_host
		addrs = _resolve(host)
		if addrs is None:
			raise socket.gaierror(socket.EAI_NONAME, f'could not resolve host {host}')
		if _non_public(addrs):
			raise _NonPublicAddress(self, f'host {host} resolves to a non-public address')
		error = None
		for addr in addrs:
			self._dns_host = addr
			try:
				return super()._new_conn()
			except ConnectTimeoutError as e:  # NewConnectionError is one too: try the next address
				error = e
			finally:
				self._dns_host = host
		raise error


class _PinnedHTTPConnection(_PinnedAddressMixin, HTTPConnection):
	pass


class _PinnedHTTPSConnection(_PinnedAddressMixin, HTTPSConnection):
	pass


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
	ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
	ConnectionCls = _PinnedHTTPSConnection


class _PeerValidatingHTTPAdapter(HTTPAdapter):
	"""Adapter whose connections only reach a checked public address."""

	def init_poolmanager(self, *args, **kwargs):
		super().init_poolmanager(*args, **kwargs)
		self.poolmanager.pool_classes_by_scheme = {
			**self.poolmanager.pool_classes_by_scheme,
			'http': _PinnedHTTPConnectionPool,
			'https': _PinnedHTTPSConnectionPool,
		}


# --- the session ----------------------------------------------------------------------------------------

def web_proxy():
	"""The proxy of the ai task's own web calls (``addons.ai.web_proxy_url``), or ''."""
	return CONFIG.addons.ai.web_proxy_url.strip()


def ai_web_verify():
	"""``verify`` value of the ai task's web calls: on, unless ``SSL_VERIFY`` is set to a false value.

	Sessions that ignore the environment also ignore ``REQUESTS_CA_BUNDLE``, so it is read here.
	"""
	if os.environ.get('SSL_VERIFY', '').strip() and not _ssl_verify():
		urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
		return False
	return os.environ.get('REQUESTS_CA_BUNDLE') or True


def check_proxy_url(proxy_url):
	"""Why ``proxy_url`` cannot be used, or None."""
	try:
		scheme = urlparse(proxy_url).scheme.lower()
	except ValueError:
		scheme = ''
	if scheme not in _PROXY_SCHEMES:
		return f"addons.ai.web_proxy_url scheme {scheme or '(none)'!r} not supported (use http, https or socks5h)"
	if scheme.startswith('socks'):
		try:
			import socks  # noqa: F401
		except ImportError:
			return "addons.ai.web_proxy_url is a socks proxy but PySocks is not installed (pip install 'requests[socks]')"
	return None


def _build_session(strict=True, proxy_url=''):
	"""A throwaway session: no cookies, no ambient proxy, pinned to public addresses in strict mode."""
	session = requests.Session()
	# The proxy variables set for secator tasks must not change how the ai task reaches the web.
	session.trust_env = False
	session.verify = ai_web_verify()
	session.proxies = {'http': proxy_url, 'https': proxy_url} if proxy_url else {}
	# Through a proxy the socket goes to the proxy, which resolves the target: there is nothing to pin.
	adapter = _PeerValidatingHTTPAdapter() if strict and not proxy_url else HTTPAdapter()
	session.mount('http://', adapter)
	session.mount('https://', adapter)
	return session


def _exc_chain(exc):
	"""``exc`` and every exception it wraps (cause, context, urllib3 ``reason``, args)."""
	seen, stack = set(), [exc]
	while stack:
		e = stack.pop()
		if e is None or id(e) in seen:
			continue
		seen.add(id(e))
		yield e
		# `reason` is an exception on urllib3 errors and a string on ssl ones.
		stack.extend(x for x in (e.__cause__, e.__context__, getattr(e, 'reason', None), *e.args)
		             if isinstance(x, BaseException))


def _caused_by(exc, kind):
	"""Whether an exception of ``kind`` is ``exc`` or anywhere under it."""
	return any(isinstance(e, kind) for e in _exc_chain(exc))


def _failure(exc, url, proxy_url):
	"""Model-facing reason of a request that failed."""
	if type(exc) is ValueError:  # fetch() refused a hop or a redirect, and worded it
		return str(exc)
	# Redirects are followed inside fetch(): only the failed request says which hop it was.
	url = getattr(getattr(exc, 'request', None), 'url', None) or url
	debug(f'fetch_url error for {url}: {exc}', sub='ai.fetch_url')
	host = urlparse(url).hostname
	if _caused_by(exc, _NonPublicAddress):
		return f'refused to fetch {url!r}: host {host} resolves to a non-public address (blocked to prevent SSRF)'
	if _caused_by(exc, ssl.SSLCertVerificationError):
		return (f'failed to fetch {url!r}: TLS certificate verification failed (if a proxy re-signs TLS, '
		        'set REQUESTS_CA_BUNDLE to its CA file, or SSL_VERIFY=False)')
	if not proxy_url and _caused_by(exc, socket.gaierror):
		return f'failed to fetch {url!r}: could not resolve host {host} ({_NO_DNS_HINT})'
	return f'failed to fetch {url!r}: {exc}'


def _extract_text(body, content_type):
	"""(title, readable text) of a text or HTML body."""
	title = ''
	if 'html' in content_type or '<html' in body[:2000].lower():
		# A parser, not regexes: the body is untrusted and a lazy strip regex is quadratic on unclosed tags.
		from bs4 import BeautifulSoup
		soup = BeautifulSoup(body, 'html.parser')
		if soup.title and soup.title.string:
			title = _WS_RE.sub(' ', soup.title.string).strip()
		for el in soup(['script', 'style', 'noscript', 'template', 'svg']):
			el.decompose()
		body = soup.get_text('\n')
	text = '\n'.join(_WS_RE.sub(' ', line).strip() for line in body.splitlines())
	return title, _MULTINL_RE.sub('\n\n', text).strip()


class FetchUrl(BaseTool):
	name = "fetch_url"
	auto_allow = untrusted = True
	schema = {"type": "function", "function": {
		"name": "fetch_url",
		"description": (
			"Fetch a single PUBLIC web page and return its readable text — use it to READ a page you "
			"already know (a HackTricks technique, a vendor advisory, a Debian security-tracker page, a "
			"blog post on a fresh CVE). Only public "
			"http(s) pages are allowed; internal/private hosts are refused."
		),
		"parameters": {
			"type": "object",
			"properties": {
				"url": {"type": "string", "description": "The http(s) URL to fetch."},
				"max_chars": {"type": "integer", "description": "Max characters of extracted text to return (default 20000)."}
			},
			"required": ["url"]
		}
	}}

	def urls(self, call):
		return [url for url in [str(call.get("url") or "").strip()] if url]

	def run(self, call, ctx):
		from secator.ai.tools.permissions import url_denial
		url = str(call.get("url") or "").strip()
		if not url:
			raise ToolError("fetch_url requires a `url`.")
		engine = ctx.permission_engine
		max_chars = clamp(call.get("max_chars"), 200, 200_000, _MAX_CHARS)
		strict, proxy_url = CONFIG.addons.ai.fetch_url_ssrf_protection, web_proxy()
		error = check_proxy_url(proxy_url) if proxy_url else None
		if error:
			raise ToolError(f"fetch_url: {error}")
		# socks4:// and socks5:// resolve names locally: the host is then checked here like without a proxy.
		proxied = bool(proxy_url) and not proxy_url.lower().startswith(('socks4://', 'socks5://'))

		def refusal(hop):
			"""Why a hop (the URL asked for, then each redirect target) may not be requested, or None."""
			return (None if ctx.dangerous else url_denial(engine, hop)) or url_refusal(hop, strict, proxied)

		try:
			resp = fetch(url, session=_build_session(strict, proxy_url), check=refusal, max_redirects=_MAX_REDIRECTS,
			             headers={'User-Agent': _UA, 'Accept': _ACCEPT}, timeout=_TIMEOUT)
		except Exception as e:  # a failed request is the call's result, worded for the model
			raise ToolError(f"fetch_url: {_failure(e, url, proxy_url)}")
		content_type = (resp.headers.get('Content-Type') or '').lower()
		if not any(kind in content_type for kind in _TEXT_CT):
			resp.close()
			raise ToolError(f'fetch_url: content-type {content_type or "(unknown)"!r} is not text; '
			                'not fetching binary content')
		try:
			raw = resp.raw.read(_MAX_BYTES + 1, decode_content=True)
		except Exception as e:
			raise ToolError(f'fetch_url: failed reading body of {resp.url!r}: {e}')
		finally:
			resp.close()
		title, text = _extract_text(raw[:_MAX_BYTES].decode(resp.encoding or 'utf-8', 'replace'), content_type)
		truncated = len(text) > max_chars
		if truncated:
			text = text[:max_chars] + '\n... [truncated]'
		page = {"url": resp.url, "status": resp.status_code, "title": title}
		yield Ai(content=text, ai_type="fetch_url", extra_data={
			**page, "content_type": content_type, "truncated": truncated, "ai_query_result": True})
		yield {"_type": "web_page", **page, "text": text, "_context": {**result_context(call, ctx), "ai_query_result": True}}
