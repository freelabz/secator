import contextlib
import ipaddress
import os
import socket
import time
import unittest.mock

from secator.config import CONFIG
from secator.definitions import HOST, IP, STRING
from secator.decorators import task
from secator.output_types import (
	Certificate, Error, Info, Ip, Port, Record, Subdomain, Tag, Technology, Url, Vulnerability, Warning
)
from secator.output_types.ip import IpProtocol
from secator.runners import PythonRunner
from secator.utils import extract_domain_info, to_datetime

OPERATIONS = ('host', 'dns', 'search')
DNS_RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA']

# Shodan host tags worth surfacing as findings (the others, e.g. `cloud` or `cdn`, stay on the Ip).
NOTABLE_TAGS = (
	'c2', 'compromised', 'doublepulsar', 'eol-os', 'eol-product', 'honeypot', 'malware', 'open-dir', 'scanner',
	'self-signed', 'ssh-bad-key', 'tor',
)


@task()
class shodan(PythonRunner):
	"""Passive recon from Shodan's crawl data: open ports, services, URLs, certificates, CVEs and DNS records."""
	input_types = [HOST, IP, STRING]
	output_types = [Ip, Port, Technology, Url, Certificate, Vulnerability, Subdomain, Record, Tag]
	tags = ['shodan', 'recon', 'osint', 'passive']
	pypi_dependencies = ['shodan<2']
	opts = {
		'operation': {'type': str, 'default': 'host', 'short': 'op', 'help': 'Operation: host | dns | search'},
		# Empty default + runtime fallback: a CONFIG default would show the configured key in option listings.
		'api_key': {
			'type': str, 'default': '', 'sensitive': True,
			'help': 'Shodan API key (defaults to addons.shodan.api_key or the SHODAN_API_KEY env var)'},
		'history': {'is_flag': True, 'default': False, 'help': 'host / dns: include historical (non-current) data'},
		'resolver': {'type': str, 'default': 'local', 'help': 'host: resolve hostname inputs with local | shodan DNS'},
		'record_types': {'type': list, 'default': DNS_RECORD_TYPES, 'help': 'dns: DNS record types to emit'},
		'pages': {'type': int, 'default': 1, 'help': 'dns: result pages to fetch (100 records, 1 query credit each)'},
		'limit': {'type': int, 'default': 100, 'help': 'search: max results (1 query credit per 100 past the first page)'},
	}

	def yielder(self):
		operation = self.get_opt_value('operation') or 'host'
		if operation not in OPERATIONS:
			yield Error(message=f'Unknown Shodan operation {operation!r} (expected {" | ".join(OPERATIONS)}).')
			return
		api_key = self.get_opt_value('api_key') or CONFIG.addons.shodan.api_key or os.environ.get('SHODAN_API_KEY', '')
		if not api_key:
			yield Warning(message=(
				'Shodan API key not set, skipping: run "secator config set addons.shodan.api_key <KEY>" '
				'or set SHODAN_API_KEY.'))
			return
		try:
			import shodan as shodan_sdk
		except ImportError:
			yield Error(message='The shodan package is not installed: run "secator install tools shodan".')
			return
		api = shodan_sdk.Shodan(api_key)
		yield from getattr(self, f'_run_{operation}')(api, shodan_sdk.APIError)

	# --- operations ---

	def _run_host(self, api, api_error):
		history = bool(self.get_opt_value('history'))
		for target in self.inputs:
			ip, hostname = target, ''
			if not self._is_ip(target):
				hostname = target
				if not extract_domain_info(target, domain_only=True):
					yield Warning(message=f'Skipping {target!r}: not an IP or hostname.')
					continue
				try:
					ip = self._resolve(api, target)
				except (api_error, OSError) as e:
					yield Error(message=f'Could not resolve {target}: {e}')
					continue
				if not ip:
					yield Warning(message=f'No A record found for {target}.')
					continue
			try:
				data = api.host(ip, history=history)
			except api_error as e:
				if 'No information available' in str(e):
					yield Info(message=f'No Shodan data for {ip}.')
				else:
					yield Error(message=f'Shodan host lookup failed for {ip}: {e}')
				continue
			yield from self._map_host(data, ip, hostname)

	def _run_dns(self, api, api_error):
		record_types = [str(t).upper() for t in (self.get_opt_value('record_types') or [])]
		max_pages = max(1, self.get_opt_value('pages') or 1)
		history = bool(self.get_opt_value('history'))
		for domain in self.inputs:
			if self._is_ip(domain) or not extract_domain_info(domain, domain_only=True):
				yield Warning(message=f'Skipping {domain!r}: not a domain.')
				continue
			page, more = 1, True
			while more and page <= max_pages:
				try:
					info = api.dns.domain_info(domain, history=history, page=page)
				except api_error as e:
					if 'No information available' in str(e):
						yield Info(message=f'No Shodan DNS data for {domain}.')
					else:
						yield Error(message=f'Shodan DNS lookup failed for {domain}: {e}')
					break
				yield from self._map_dns(domain, info, record_types)
				more = bool(info.get('more'))
				page += 1
			if more:
				yield Info(message=f'More Shodan DNS records exist for {domain}: raise --pages to fetch them.')

	def _run_search(self, api, api_error):
		"""One Shodan search per input query (e.g. ``"apache country:US"``)."""
		limit = self.get_opt_value('limit') or 100
		seen_ips = set()
		for query in self.inputs:
			try:
				result = api.search(query, limit=limit)
			except api_error as e:
				yield Error(message=f'Shodan search {query!r} failed: {e}')
				continue
			yield Info(message=f'Shodan search {query!r}: {result.get("total", 0)} total results.')
			for banner in (result.get('matches') or []):
				ip = banner.get('ip_str')
				if not ip:
					continue
				host = (banner.get('hostnames') or [''])[0]
				if ip not in seen_ips:
					seen_ips.add(ip)
					yield self._ip(banner, ip, host)
				yield from self._map_banner(banner, ip, host)

	# --- mapping ---

	def _map_host(self, data, ip, hostname):
		ip = data.get('ip_str') or ip
		host = hostname or (data.get('hostnames') or [''])[0]
		yield self._ip(data, ip, host)
		# Hostnames include reverse DNS (cloud / ISP PTRs): only those under the queried domain are subdomains.
		domain = extract_domain_info(hostname, domain_only=True) if hostname else None
		if domain:
			for name in dict.fromkeys(data.get('hostnames') or []):
				if name != domain and name.endswith(f'.{domain}'):
					yield Subdomain(host=name, domain=domain, sources=['shodan'], tags=['shodan'])
		for tag in (data.get('tags') or []):
			if tag in NOTABLE_TAGS:
				yield Tag(name='shodan', value=tag, match=ip, category='info', tags=['shodan'])
		seen_vulns = set()
		for banner in (data.get('data') or []):
			for item in self._map_banner(banner, ip, host):
				if isinstance(item, Vulnerability):
					seen_vulns.add(item.id)
				yield item
		# Host-level CVEs not tied to a banner above (a list of ids, or a dict keyed by id).
		for cve in (data.get('vulns') or []):
			if cve not in seen_vulns:
				yield self._vuln(cve, {}, ip, ip)

	def _ip(self, data, ip, host):
		location = data.get('location') or data
		extra_data = self._compact({
			'org': data.get('org'), 'isp': data.get('isp'), 'asn': data.get('asn'), 'os': data.get('os'),
			'country': location.get('country_name'), 'city': location.get('city'),
			'hostnames': data.get('hostnames'), 'domains': data.get('domains'), 'shodan_tags': data.get('tags'),
		})
		protocol = IpProtocol.IPv6 if ':' in ip else IpProtocol.IPv4
		return Ip(
			ip=ip, host=host, alive=True, protocol=protocol, extra_data=extra_data, tags=['shodan'],
			_timestamp=self._epoch(data.get('last_update') or data.get('timestamp')),
		)

	def _map_banner(self, banner, ip, host):
		"""Findings of one banner, dated when Shodan saw it rather than when the task ran."""
		seen = self._epoch(banner.get('timestamp'))
		for item in self._banner_items(banner, ip, host):
			item._timestamp = seen
			yield item

	def _banner_items(self, banner, ip, host):
		try:
			port = int(banner.get('port'))
		except (TypeError, ValueError):
			return
		product, version = banner.get('product') or '', banner.get('version') or ''
		module = ((banner.get('_shodan') or {}).get('module') or '').split('-')[0]
		cpes = banner.get('cpe23') or banner.get('cpe') or []
		match = f'{ip}:{port}'
		yield Port(
			port=port, ip=ip, host=host, state='open',
			protocol=banner.get('transport') or 'tcp',
			service_name=f'{product}/{version}' if product and version else (product or module),
			cpes=cpes,
			confidence='low', service_confidence='low',
			extra_data=self._compact({
				'product': product, 'version': version, 'module': module,
				'banner': (banner.get('data') or '')[:500], 'shodan_tags': banner.get('tags'),
			}),
			tags=['shodan'] + (['tls'] if banner.get('ssl') else []),
		)
		if product:
			yield Technology(
				product=product, version=version or None, match=match, confidence='low',
				extra_data=self._compact({'cpe': cpes}), tags=['shodan'],
			)
		if banner.get('http'):
			yield from self._map_http(banner, ip, host, port)
		cert = (banner.get('ssl') or {}).get('cert')
		if cert:
			yield self._certificate(banner['ssl'], cert, ip, host, port)
		for cve, meta in (banner.get('vulns') or {}).items():
			yield self._vuln(cve, meta if isinstance(meta, dict) else {}, match, ip, product=product)

	def _map_http(self, banner, ip, host, port):
		http = banner['http']
		scheme = 'https' if banner.get('ssl') else 'http'
		name = http.get('host') or host or ip
		if ':' in name and not name.startswith('['):  # bare IPv6
			name = f'[{name}]'
		default_port = (scheme == 'https' and port == 443) or (scheme == 'http' and port == 80)
		url = f'{scheme}://{name}' + ('' if default_port else f':{port}')
		components = list((http.get('components') or {}).keys())
		yield Url(
			url=url, host=ip, status_code=http.get('status') or 0, title=http.get('title') or '',
			webserver=http.get('server') or '', tech=components, confidence='low',
			extra_data=self._compact({'location': http.get('location'), 'waf': http.get('waf')}),
			tags=['shodan'],
		)
		for component, info in (http.get('components') or {}).items():
			yield Technology(
				product=component, match=url, confidence='low',
				extra_data=self._compact({'categories': (info or {}).get('categories')}), tags=['shodan'],
			)

	def _certificate(self, ssl, cert, ip, host, port):
		subject, issuer = cert.get('subject') or {}, cert.get('issuer') or {}
		cipher = (ssl.get('cipher') or {}).get('name')
		trust = (ssl.get('trust') or {}).get('browser') or {}
		return Certificate(
			host=host or ip, ip=ip,
			fingerprint_sha256=(cert.get('fingerprint') or {}).get('sha256') or '',
			subject_cn=subject.get('CN') or '',
			issuer_cn=issuer.get('CN') or '',
			issuer=issuer.get('O') or '',
			issuer_dn=', '.join(f'{k}={v}' for k, v in issuer.items()),
			not_before=cert.get('issued'), not_after=cert.get('expires'),
			serial_number=str(cert.get('serial') or ''),
			keysize=(cert.get('pubkey') or {}).get('bits'),
			self_signed=bool(subject) and subject == issuer,
			trusted=bool(trust) and all(trust.values()),
			ciphers=[cipher] if cipher else [],
			confidence='low',
			extra_data=self._compact({
				'port': port, 'tls_versions': [v for v in (ssl.get('versions') or []) if not v.startswith('-')],
				'sig_alg': cert.get('sig_alg'), 'jarm': ssl.get('jarm'), 'expired': cert.get('expired'),
			}),
		)

	def _vuln(self, cve, meta, matched_at, ip, product=''):
		# Shodan infers most CVEs from the product version; `verified` ones were checked by its crawlers.
		return Vulnerability(
			name=cve, id=cve, matched_at=matched_at, ip=ip, provider='shodan',
			confidence='high' if meta.get('verified') else 'low',
			cvss_score=self._float(meta.get('cvss')),
			epss_score=self._float(meta.get('epss')),
			description=meta.get('summary') or '',
			references=meta.get('references') or [],
			extra_data=self._compact({
				'product': product, 'cvss_version': meta.get('cvss_version'), 'verified': meta.get('verified'),
				'ranking_epss': meta.get('ranking_epss'),
			}),
			tags=['shodan'] + (['kev'] if meta.get('kev') else []),
		)

	def _map_dns(self, domain, info, record_types):
		for r in (info.get('data') or []):
			rtype = str(r.get('type') or '').upper()
			value = r.get('value')
			if not value or (record_types and rtype not in record_types):
				continue
			seen = self._epoch(r.get('last_seen'))
			sub = r.get('subdomain') or ''
			fqdn = f'{sub}.{domain}' if sub else domain
			yield Record(
				host=fqdn, name=str(value), type=rtype,
				extra_data=self._compact({'ports': r.get('ports')}),
				tags=['shodan'], _timestamp=seen,
			)
			if rtype in ('A', 'AAAA') and self._is_ip(value):
				protocol = IpProtocol.IPv6 if rtype == 'AAAA' else IpProtocol.IPv4
				yield Ip(ip=value, host=fqdn, alive=False, protocol=protocol, tags=['shodan'], _timestamp=seen)
		for sub in dict.fromkeys(info.get('subdomains') or []):
			if sub and sub != '*':
				yield Subdomain(host=f'{sub}.{domain}', domain=domain, sources=['shodan'], tags=['shodan'])

	# --- helpers ---

	def _resolve(self, api, hostname):
		"""IPv4 address of a hostname, from the local resolver or (``--resolver shodan``) Shodan DNS,
		which sends no DNS query from this host."""
		if (self.get_opt_value('resolver') or 'local') != 'shodan':
			return socket.gethostbyname(hostname)
		domain = extract_domain_info(hostname, domain_only=True)
		sub = hostname[:-len(domain)].rstrip('.') if hostname != domain else ''
		info = api.dns.domain_info(domain, type='A')
		for r in (info.get('data') or []):
			if r.get('type') == 'A' and (r.get('subdomain') or '') == sub:
				return r.get('value')
		return None

	@staticmethod
	def _is_ip(value):
		try:
			ipaddress.ip_address(value)
			return True
		except ValueError:
			return False

	@staticmethod
	def _epoch(value):
		"""Epoch seconds of a Shodan date (UTC, without an offset), or now when it is missing or invalid."""
		seen = to_datetime(value)
		return seen.timestamp() if seen else time.time()

	@staticmethod
	def _float(value):
		try:
			return float(value or 0)
		except (TypeError, ValueError):
			return 0.0

	@staticmethod
	def _compact(d):
		return {k: v for k, v in d.items() if v not in (None, '', [], {})}

	@classmethod
	def get_mock_context(cls, fixture):
		"""Mock the Shodan SDK and DNS for the unit-test harness (no network)."""
		@contextlib.contextmanager
		def _ctx():
			mock_api = unittest.mock.MagicMock()
			mock_api.host.return_value = fixture
			patch_sdk = unittest.mock.patch('shodan.Shodan', return_value=mock_api)
			patch_dns = unittest.mock.patch('socket.gethostbyname', return_value='10.0.0.1')
			with patch_sdk, patch_dns:
				yield
		return _ctx()
