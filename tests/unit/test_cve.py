import json
import os
import unittest
from unittest import mock

from secator.utils_test import load_fixture, FIXTURES_DIR
from secator.tasks._categories import Vuln
from secator.providers._base import CVEProvider
from secator.providers.circl import circl
from secator.providers.vulners import vulners
from secator.config import CONFIG
from secator.cve import extract_software_and_version
from secator.output_types import Url, Vulnerability


class TestCveHelpers(unittest.TestCase):

	def test_lookup_cve_circle(self):
		actual = circl.lookup_cve('CVE-2023-5568', convert=False)
		self.assertIsNone(actual)

	def test_lookup_cve(self):
		fixture = load_fixture('cve_circle_output', FIXTURES_DIR)
		fixture = circl.convert_cve_info(fixture)
		cve_dir = CONFIG.dirs.cves
		os.makedirs(cve_dir, exist_ok=True)
		cve_path = cve_dir / 'CVE-2023-5568.json'
		with open(cve_path, 'w') as f:
			f.write(json.dumps(fixture.toDict(), indent=2))
		vuln = Vuln.lookup_cve('CVE-2023-5568', 'cpe:/o:redhat:enterprise_linux:9')
		vuln2 = Vuln.lookup_cve('CVE-2023-5568', 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*')
		self.assertIn('cpe-match', vuln.tags)
		self.assertIn('cpe-match', vuln2.tags)


class TestVulnersProvider(unittest.TestCase):

	def setUp(self):
		vulners.lookup_cve.cache_clear()
		CVEProvider.lookup_external_cve.cache_clear()
		self.client = mock.MagicMock()
		self.bulletin = load_fixture('cve_vulners_output', FIXTURES_DIR)
		self.client.VulnersApi.return_value.search.get_bulletin.return_value = self.bulletin
		for patcher in (
				mock.patch.dict('sys.modules', {'vulners': self.client}),
				mock.patch.dict(CONFIG.runners, {'skip_cve_search': False}),
				mock.patch.dict(CONFIG, {'offline_mode': False})):
			patcher.start()
			self.addCleanup(patcher.stop)

	def test_lookup_cve_with_api_key(self):
		with mock.patch.dict(CONFIG.addons.vulners, {'api_key': 'test-key'}):
			vuln = CVEProvider.lookup_external_cve('CVE-2023-5568', provider='vulners')
		self.assertIsInstance(vuln, Vulnerability)
		self.assertEqual(vuln.id, 'CVE-2023-5568')
		self.client.VulnersApi.assert_called_once_with(api_key='test-key')
		self.client.VulnersApi.return_value.search.get_bulletin.assert_called_once_with('CVE-2023-5568', fields=['*'])

	def test_lookup_cve_empty_bulletin(self):
		self.client.VulnersApi.return_value.search.get_bulletin.return_value = {}
		with mock.patch.dict(CONFIG.addons.vulners, {'api_key': 'test-key'}):
			self.assertIsNone(vulners.lookup_cve('CVE-2023-5568'))

	def test_convert_cve_info(self):
		vuln = vulners.convert_cve_info(self.bulletin)
		self.assertEqual(vuln.id, 'CVE-2023-5568')
		self.assertEqual(vuln.name, self.bulletin['title'])
		self.assertEqual(vuln.provider, 'vulners.com')
		self.assertEqual(vuln.severity, 'medium')
		self.assertEqual(vuln.cvss_score, 5.9)
		self.assertEqual(vuln.cvss_vec, self.bulletin['cvss']['vector'])
		self.assertEqual(vuln.epss_score, 0.00203)
		self.assertEqual(vuln.tags, ['CWE-122'])
		self.assertEqual(vuln.extra_data, {'cpes': self.bulletin['cpe23']})
		self.assertEqual(vuln.reference, 'https://vulners.com/cve/CVE-2023-5568')
		self.assertEqual(vuln.references[1:], self.bulletin['references'])
		self.assertEqual(vuln.confidence, 'low')

	def test_convert_cve_info_minimal(self):
		vuln = vulners.convert_cve_info({'id': 'CVE-2023-5568', 'cvss': {'score': 9.8}})
		self.assertEqual(vuln.severity, 'critical')
		self.assertEqual(vuln.extra_data, {'cpes': []})
		self.assertEqual(vuln.references, ['https://vulners.com/cve/CVE-2023-5568'])

	def test_vuln_lookup_cve_cpe_match(self):
		# the default provider is bound when the module loads, so route the external lookup to vulners
		with mock.patch.dict(CONFIG.addons.vulners, {'api_key': 'test-key'}), \
				mock.patch.object(CVEProvider, 'lookup_external_cve', side_effect=vulners.lookup_cve), \
				mock.patch.object(CVEProvider, 'lookup_local_cve', return_value=None):
			Vuln.lookup_cve.cache_clear()
			self.addCleanup(Vuln.lookup_cve.cache_clear)
			vuln = Vuln.lookup_cve('CVE-2023-5568', 'cpe:/o:redhat:enterprise_linux:9')
			vuln2 = Vuln.lookup_cve('CVE-2023-5568', 'cpe:/a:apache:http_server:2.4.49')
		self.assertIn('cpe-match', vuln.tags)
		self.assertNotIn('cpe-match', vuln2.tags)
		self.assertNotIn('cpe-match', vulners.lookup_cve('CVE-2023-5568').tags)

	def test_lookup_cve_without_api_key(self):
		with mock.patch.dict(CONFIG.addons.vulners, {'api_key': ''}):
			with self.assertRaises(ValueError):
				vulners.lookup_cve('CVE-2023-5568')
		self.client.VulnersApi.assert_not_called()

	def test_lookup_cve_offline(self):
		with mock.patch.dict(CONFIG.addons.vulners, {'api_key': 'test-key'}), mock.patch.dict(CONFIG, {'offline_mode': True}):
			self.assertIsNone(vulners.lookup_cve('CVE-2023-5568'))
		self.client.VulnersApi.assert_not_called()


class TestSoftwareVersionExtraction(unittest.TestCase):

	def test_extract_software_and_version(self):
		cases = {
			'Underscore.js 1.13.8': ('underscore.js', '1.13.8'),
			'Socket.io 4.5.1': ('socket.io', '4.5.1'),
			'core-js 3.6.5': ('core-js', '3.6.5'),
			'D3 7.0': ('d3', '7.0'),
			'Nginx 1.18.0': ('nginx', '1.18.0'),
			'Apache HTTP Server 2.4.41': ('apache http server', '2.4.41'),
			'Clipboard.js': (None, None),
			'1.2.3': (None, '1.2.3'),
		}
		for value, expected in cases.items():
			with self.subTest(value=value):
				self.assertEqual(extract_software_and_version(value), expected)

	def test_url_get_techs(self):
		url = Url(url='http://example.com', tech=[
			'Underscore.js:1.13.8',
			'Clipboard.js',
			'Nginx:1.18.0',
			'Apache HTTP Server:2.4.41',
			'PHP:8.1.2',
			'jQuery UI:1.12.1',
			'Bootstrap:4.5.2',
		])
		techs = [(t.product, t.version) for t in url.get_techs()]
		self.assertEqual(techs, [
			('Underscore.js', '1.13.8'),
			('Clipboard.js', None),
			('nginx', '1.18.0'),
			('Apache HTTP Server', '2.4.41'),
			('PHP', '8.1.2'),
			('jQuery UI', '1.12.1'),
			('Bootstrap', '4.5.2'),
		])
