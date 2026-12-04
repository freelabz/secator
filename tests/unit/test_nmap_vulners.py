import unittest
from unittest import mock

from secator.output_types import Vulnerability
from secator.tasks.nmap import nmapData

VULNERS_OUTPUT = """cpe:/a:samba:samba:4.6.2:
\tCVE-2017-7494\t10.0\thttps://vulners.com/cve/CVE-2017-7494
\tCVE-2099-0001\t5.0\thttps://vulners.com/cve/CVE-2099-0001
"""


class TestVulnersOutput(unittest.TestCase):

	def test_cve_unknown_to_every_provider_keeps_its_vulners_data(self):
		known = Vulnerability(id='CVE-2017-7494', name='CVE-2017-7494', description='Samba remote code execution')

		def lookup(cve_id, *cpes):
			return known if cve_id == 'CVE-2017-7494' else None

		with mock.patch('secator.tasks.nmap.VulnMulti.lookup_cve', side_effect=lookup):
			vulns = list(nmapData._parse_vulners_output(None, VULNERS_OUTPUT))

		self.assertEqual([v.id for v in vulns], ['CVE-2017-7494', 'CVE-2099-0001'])
		self.assertEqual(vulns[0].description, 'Samba remote code execution')
		self.assertEqual(vulns[1].cvss_score, 5.0)
		self.assertEqual(vulns[1].references, ['https://vulners.com/cve/CVE-2099-0001'])
