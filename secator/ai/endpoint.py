"""The model endpoint: API base check, TLS verification, OAuth2 token."""
import math
import os
import threading
import time
from urllib.parse import quote_plus, urlparse

import requests

from secator.config import CONFIG


def _normalize_api_base(raw):
	"""``(base, error)`` of a user-entered API base: https, or http to a bare localhost only."""
	base = (raw or '').strip().rstrip('/')
	if not base:
		return '', 'API base cannot be empty.'
	try:
		parsed = urlparse(base)
		host = parsed.hostname
	except ValueError:
		return '', 'Invalid API base URL.'
	if base.startswith('https://'):
		return (base, None) if host else ('', 'Invalid API base URL.')
	# The parsed destination, never a string split: `http://localhost@evil` goes to `evil`, and
	# userinfo is refused, or the key would be sent in clear to a remote host.
	if parsed.scheme == 'http' and host in ('localhost', '127.0.0.1') and not parsed.username and not parsed.password:
		return base, None
	return '', 'API base must be https:// (http:// allowed only for a bare localhost host).'


def _ssl_verify():
	"""Whether to verify TLS certificates: the ``SSL_VERIFY`` variable litellm reads too (default: verify)."""
	val = os.environ.get('SSL_VERIFY')
	return val is None or val.strip().lower() not in ('false', '0', 'no', 'off', '')


class OAuth2TokenCache:
	"""OAuth2 client-credentials tokens, one per (token URL, client, scope): in memory, refetched before they expire."""

	REFRESH_MARGIN = 30  # seconds before expiry to refetch

	def __init__(self):
		self._lock = threading.Lock()
		self._tokens = {}  # settings -> (token, monotonic expiry)

	def get(self, force=False, settings=None):
		"""The token of ``settings`` (token URL, client id, client secret, scope); the addons.ai ones by default."""
		if settings is None:
			cfg = CONFIG.addons.ai
			settings = (cfg.oauth2_endpoint, cfg.oauth2_client_id, cfg.oauth2_client_secret, cfg.oauth2_scope)
		settings = tuple(settings)
		with self._lock:
			token, expires_at = self._tokens.get(settings, (None, 0.0))
			if force or time.monotonic() >= expires_at:
				token, ttl = self._fetch(*settings)
				self._tokens[settings] = (token, time.monotonic() + max(ttl - self.REFRESH_MARGIN, ttl / 2))
			return token

	def drop(self, settings):
		"""Forget the token of ``settings`` (e.g. after a logout)."""
		with self._lock:
			self._tokens.pop(tuple(settings), None)

	@staticmethod
	def _fetch(endpoint, client_id, client_secret, scope):
		"""POST a client_credentials grant (RFC 6749 4.4, HTTP Basic client auth)."""
		if _normalize_api_base(endpoint)[1]:
			raise ValueError('addons.ai.oauth2_endpoint must be https:// (http:// only for a bare localhost host).')
		data = {'grant_type': 'client_credentials'}
		if scope:
			data['scope'] = scope
		resp = requests.post(
			# RFC 6749 2.3.1: form-encode both parts before HTTP Basic.
			endpoint, data=data, auth=(quote_plus(client_id, safe=''), quote_plus(client_secret, safe='')),
			timeout=15, allow_redirects=False, verify=_ssl_verify())
		if resp.status_code != 200:
			raise RuntimeError(f'OAuth2 token request failed (HTTP {resp.status_code}).')
		try:
			body = resp.json()
			token = body['access_token']
			ttl = 300.0 if body.get('expires_in') is None else float(body['expires_in'])
		except (ValueError, KeyError, TypeError):
			token, ttl = None, 0
		# An empty token would make litellm fall back to another configured key for this base.
		if not token or not isinstance(token, str) or not math.isfinite(ttl) or ttl <= 0:
			raise RuntimeError('OAuth2 token response has no valid access_token.')
		return token, ttl


# Process-wide so every call (agent loop, subagents, compaction) shares one token; keeping it on the
# runner would put the token into runner state and subagent opts.
_oauth2_tokens = OAuth2TokenCache()


def _uses_oauth2(api_base, api_key):
	"""Whether this call gets the OAuth2 token: only with no explicit key, on the configured base."""
	cfg = CONFIG.addons.ai
	base = (cfg.api_base or '').rstrip('/')
	return bool(cfg.oauth2_endpoint and base and not api_key and (api_base or '').rstrip('/') == base)
