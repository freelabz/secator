import json
import os
import time
import unittest
import unittest.mock
from datetime import datetime, timezone

from secator.output_types import (
	Certificate, Error, Info, Ip, Port, Record, Subdomain, Tag, Technology, Url, Vulnerability, Warning
)
from secator.tasks.shodan import shodan

FIXTURES = os.path.join(os.path.dirname(__file__), '..', 'fixtures')


def _fixture(name):
	with open(os.path.join(FIXTURES, name)) as f:
		return json.load(f)


def _of(results, cls):
	return [r for r in results if isinstance(r, cls)]


def _utc(*args):
	return datetime(*args, tzinfo=timezone.utc).timestamp()


class APIError(Exception):
	pass


def _task(**opts):
	"""A task instance without the runner machinery: just the opts the mapping code reads."""
	task = shodan.__new__(shodan)
	values = {'operation': 'host', 'record_types': ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA'], 'pages': 1}
	values.update(opts)
	task.get_opt_value = lambda name, **kwargs: values.get(name)
	return task


class TestShodanConfig(unittest.TestCase):

	def test_addon_defaults(self):
		from secator.config import CONFIG
		self.assertFalse(CONFIG.addons.shodan.enabled)
		self.assertEqual(CONFIG.addons.shodan.api_key, '')

	def test_api_key_is_secret(self):
		from secator.config import ShodanAddon
		self.assertTrue(ShodanAddon.model_fields['api_key'].json_schema_extra.get('secret'))
		self.assertTrue(shodan.opts['api_key']['sensitive'])

	def test_installs_sdk_with_current_interpreter(self):
		self.assertEqual(shodan.pypi_dependencies, ['shodan<2'])
		self.assertIsNone(shodan.install_cmd)


class TestShodanHostMapping(unittest.TestCase):

	def setUp(self):
		self.results = list(_task()._map_host(_fixture('shodan_output.json'), '10.0.0.1', 'www.example.com'))

	def test_ip(self):
		ips = _of(self.results, Ip)
		self.assertEqual(len(ips), 1)
		self.assertEqual(ips[0].ip, '10.0.0.1')
		self.assertTrue(ips[0].alive)
		self.assertEqual(ips[0].extra_data['org'], 'Example Org')
		self.assertEqual(ips[0].extra_data['city'], 'Example City')
		self.assertIn('host-10-0-0-1.isp.example.net', ips[0].extra_data['hostnames'])

	def test_subdomains_only_under_queried_domain(self):
		hosts = sorted(s.host for s in _of(self.results, Subdomain))
		# the reverse DNS name and the apex are not subdomains of the queried domain
		self.assertEqual(hosts, ['api.example.com', 'www.example.com'])

	def test_no_subdomains_for_ip_input(self):
		results = list(_task()._map_host(_fixture('shodan_output.json'), '10.0.0.1', ''))
		self.assertEqual(_of(results, Subdomain), [])

	def test_ports(self):
		ports = {p.port: p for p in _of(self.results, Port)}
		self.assertEqual(sorted(ports), [22, 80, 443])
		self.assertEqual(ports[22].service_name, 'OpenSSH/8.2p1')
		self.assertEqual(ports[22].cpes, ['cpe:2.3:a:openbsd:openssh:8.2p1'])
		self.assertIn('tls', ports[443].tags)
		for port in ports.values():
			self.assertEqual(port.confidence, 'low')
			self.assertEqual(port.state, 'open')

	def test_technologies_carry_cpe(self):
		techs = _of(self.results, Technology)
		ssh = [t for t in techs if t.match == '10.0.0.1:22']
		self.assertEqual(len(ssh), 1)
		self.assertEqual(ssh[0].version, '8.2p1')
		self.assertTrue(ssh[0].cpe.startswith('cpe:2.3:a:openbsd:openssh:8.2p1'))
		self.assertTrue(any(t.product.lower() == 'jquery' for t in techs))

	def test_urls(self):
		urls = {u.url: u for u in _of(self.results, Url)}
		self.assertEqual(sorted(urls), ['http://www.example.com', 'https://www.example.com'])
		http = urls['http://www.example.com']
		self.assertEqual(http.status_code, 200)
		self.assertEqual(http.title, 'Example Domain')
		self.assertEqual(http.webserver, 'Apache/2.4.49 (Unix)')
		self.assertEqual(http.tech, ['jQuery'])
		self.assertEqual(http.confidence, 'low')

	def test_certificate(self):
		certs = _of(self.results, Certificate)
		self.assertEqual(len(certs), 1)
		cert = certs[0]
		self.assertEqual(cert.subject_cn, 'www.example.com')
		self.assertEqual(cert.issuer, 'Example CA')
		self.assertEqual(cert.issuer_cn, 'Example CA R1')
		self.assertEqual(cert.fingerprint_sha256, 'bb')
		self.assertEqual(cert.keysize, 2048)
		self.assertEqual(cert.not_after.year, 2027)
		self.assertFalse(cert.self_signed)
		self.assertEqual(cert.extra_data['tls_versions'], ['TLSv1.2', 'TLSv1.3'])

	def test_vulns(self):
		vulns = {v.id: v for v in _of(self.results, Vulnerability)}
		self.assertEqual(sorted(vulns), ['CVE-2021-40438', 'CVE-2021-41773'])
		verified = vulns['CVE-2021-41773']
		self.assertEqual(verified.matched_at, '10.0.0.1:80')
		self.assertEqual(verified.confidence, 'high')
		self.assertEqual(verified.cvss_score, 7.5)
		self.assertEqual(verified.epss_score, 0.97)
		self.assertIn('kev', verified.tags)
		self.assertEqual(verified.references, ['https://example.com/advisory/CVE-2021-41773'])
		# a host-level CVE not tied to a banner is kept once, on the IP, unverified
		inferred = vulns['CVE-2021-40438']
		self.assertEqual(inferred.matched_at, '10.0.0.1')
		self.assertEqual(inferred.confidence, 'low')

	def test_findings_are_dated_when_shodan_saw_them(self):
		self.assertEqual(_of(self.results, Ip)[0]._timestamp, _utc(2026, 11, 30, 8, 49, 35, 190817))
		seen = {p.port: p._timestamp for p in _of(self.results, Port)}
		self.assertEqual(sorted(seen.values()), [
			_utc(2026, 11, 28, 10), _utc(2026, 11, 29, 10), _utc(2026, 11, 29, 10, 5)])
		# what a banner yields besides its port has the same date
		self.assertEqual(_of(self.results, Certificate)[0]._timestamp, seen[443])
		for item in self.results:
			self.assertFalse({'last_seen', 'last_update'} & set(getattr(item, 'extra_data', {})))

	def test_missing_or_invalid_date_falls_back_to_now(self):
		for value in (None, '', 'not a date'):
			before = time.time()
			port = next(_task()._map_banner({'port': 80, 'timestamp': value}, '10.0.0.1', ''))
			self.assertGreaterEqual(port._timestamp, before)

	def test_notable_tags_only(self):
		tags = [(t.name, t.value) for t in _of(self.results, Tag)]
		self.assertEqual(tags, [('shodan', 'self-signed')])


class TestShodanSearchMapping(unittest.TestCase):

	def _run(self):
		task = _task(operation='search', limit=100)
		task.inputs = ['nginx country:US']
		api = unittest.mock.MagicMock()
		api.search.return_value = _fixture('shodan_search_output.json')
		return list(task._run_search(api, APIError)), api

	def test_one_ip_per_match_and_banner_findings(self):
		results, api = self._run()
		api.search.assert_called_once_with('nginx country:US', limit=100)
		self.assertEqual(sorted(i.ip for i in _of(results, Ip)), ['10.0.0.1', '10.0.0.2'])
		self.assertEqual(sorted((p.ip, p.port) for p in _of(results, Port)), [('10.0.0.1', 80), ('10.0.0.2', 22)])
		self.assertEqual([v.id for v in _of(results, Vulnerability)], ['CVE-2021-23017'])
		self.assertEqual(_of(results, Vulnerability)[0].confidence, 'low')
		self.assertIn('2 total results', _of(results, Info)[0].message)


class TestShodanDnsMapping(unittest.TestCase):

	def setUp(self):
		self.results = list(_task(operation='dns')._map_dns('example.com', _fixture('shodan_dns_output.json'), ['A', 'AAAA', 'MX', 'TXT']))  # noqa: E501

	def test_records_follow_dnsx_shape(self):
		records = [(r.host, r.type, r.name) for r in _of(self.results, Record)]
		self.assertIn(('example.com', 'MX', 'mail.example.com'), records)
		self.assertIn(('www.example.com', 'A', '10.0.0.1'), records)
		self.assertIn(('example.com', 'TXT', 'v=spf1 -all'), records)

	def test_records_are_dated_when_shodan_saw_them(self):
		dated = _of(self.results, Record) + _of(self.results, Ip)
		self.assertEqual({r._timestamp for r in dated}, {_utc(2026, 11, 1)})
		self.assertTrue(all('last_seen' not in r.extra_data for r in dated))

	def test_ips_from_a_and_aaaa(self):
		ips = sorted(i.ip for i in _of(self.results, Ip))
		self.assertEqual(ips, ['10.0.0.1', '10.0.0.1', '10.0.0.5', '2001:db8::1'])

	def test_subdomains(self):
		hosts = sorted(s.host for s in _of(self.results, Subdomain))
		self.assertEqual(hosts, ['internal.example.com', 'mail.example.com', 'www.example.com'])

	def test_record_types_filter(self):
		results = list(_task(operation='dns')._map_dns('example.com', _fixture('shodan_dns_output.json'), ['MX']))
		self.assertEqual({r.type for r in _of(results, Record)}, {'MX'})

	def test_pages_follow_more_flag(self):
		task = _task(operation='dns', pages=3)
		task.inputs = ['example.com']
		api = unittest.mock.MagicMock()
		page = dict(_fixture('shodan_dns_output.json'), more=True)
		api.dns.domain_info.return_value = page
		results = list(task._run_dns(api, APIError))
		self.assertEqual(api.dns.domain_info.call_count, 3)
		self.assertIn('raise --pages', _of(results, Info)[-1].message)


class TestShodanRun(unittest.TestCase):

	def _yield(self, inputs, api=None, **opts):
		task = _task(api_key='test-key', **opts)
		task.inputs = inputs
		api = api or unittest.mock.MagicMock()
		patches = (
			unittest.mock.patch('shodan.Shodan', return_value=api),
			unittest.mock.patch('shodan.APIError', APIError),
			unittest.mock.patch('socket.gethostbyname', return_value='10.0.0.1'),
		)
		with patches[0], patches[1], patches[2]:
			return list(task.yielder())

	def test_missing_api_key_warns_and_stops(self):
		task = _task(api_key='')
		task.inputs = ['10.0.0.1']
		with unittest.mock.patch.dict(os.environ, {}, clear=False):
			os.environ.pop('SHODAN_API_KEY', None)
			results = list(task.yielder())
		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('addons.shodan.api_key', results[0].message)

	def test_unknown_operation(self):
		results = self._yield(['10.0.0.1'], operation='nope')
		self.assertIsInstance(results[0], Error)

	def test_hostname_input_is_resolved(self):
		api = unittest.mock.MagicMock()
		api.host.return_value = _fixture('shodan_output.json')
		results = self._yield(['www.example.com'], api=api)
		api.host.assert_called_once_with('10.0.0.1', history=False)
		self.assertTrue(_of(results, Subdomain))

	def test_free_text_input_is_skipped_in_host_mode(self):
		api = unittest.mock.MagicMock()
		results = self._yield(['apache country:US'], api=api)
		api.host.assert_not_called()
		self.assertIsInstance(results[0], Warning)

	def test_no_information_is_info_not_error(self):
		api = unittest.mock.MagicMock()
		api.host.side_effect = APIError('No information available for that IP.')
		results = self._yield(['10.0.0.1', '10.0.0.2'], api=api)
		self.assertEqual(len(_of(results, Info)), 2)
		self.assertEqual(_of(results, Error), [])

	def test_api_error_continues_with_next_input(self):
		api = unittest.mock.MagicMock()
		api.host.side_effect = [APIError('Invalid API key'), _fixture('shodan_output.json')]
		results = self._yield(['10.0.0.1', '10.0.0.2'], api=api)
		self.assertEqual(len(_of(results, Error)), 1)
		self.assertTrue(_of(results, Port))
