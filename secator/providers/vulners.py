from functools import cache

from secator.config import CONFIG
from secator.utils import debug
from secator.providers._base import CVEProvider
from secator.output_types import Vulnerability


class vulners(CVEProvider):
	"""CVE data from Vulners."""

	@cache
	@staticmethod
	def lookup_cve(cve_id):
		"""Search for a CVE on Vulners and return vulnerability data.

		Args:
			cve_id (str): CVE ID.

		Returns:
			Vulnerability | None: vulnerability data, None if no response or empty response.
		"""
		if CONFIG.runners.skip_cve_search:
			debug(f'{cve_id}: skipped remote query since config.runners.skip_cve_search is set.', sub='cve.vulners')
			return None
		if CONFIG.offline_mode:
			debug(f'{cve_id}: skipped remote query since config.offline_mode is set.', sub='cve.vulners')
			return None
		api_key = CONFIG.addons.vulners.api_key
		if not api_key:
			raise ValueError('Vulners API key not set. Please run secator config set addons.vulners.api_key <API_KEY>')
		try:
			from vulners import VulnersApi
			vulners_client = VulnersApi(api_key=api_key)
			cve_data = vulners_client.search.get_bulletin(cve_id, fields=["*"])
			if not cve_data:
				debug(f'{cve_id}: empty response from vulners', sub='cve.vulners')
				return None
			return vulners.convert_cve_info(cve_data)
		except Exception as e:
			debug(f'Failed to lookup CVE {cve_id} from vulners: {str(e)}', sub='cve.vulners')
			return None

	@staticmethod
	def convert_cve_info(cve_info: dict) -> Vulnerability:
		"""Convert a Vulners bulletin to secator Vulnerability."""
		cve_id = cve_info['id']
		cvss = cve_info.get('cvss') or {}
		epss = cve_info.get('epss') or [{}]
		reference = f'https://vulners.com/cve/{cve_id}'
		return Vulnerability(
			name=cve_info.get('title') or cve_id,
			provider='vulners.com',
			id=cve_id,
			severity=cvss.get('severity') or 'unknown',
			cvss_score=cvss.get('score') or 0,
			cvss_vec=cvss.get('vector') or '',
			epss_score=epss[0].get('epss') or 0,
			tags=list(cve_info.get('cwe') or []),
			extra_data={'cpes': cve_info.get('cpe23') or cve_info.get('cpe') or []},
			description=cve_info.get('description') or '',
			references=[reference] + list(cve_info.get('references') or []),
			reference=reference,
			# low until a scanner corroborates it, like the circl provider
			confidence='low',
		)

	@cache
	@staticmethod
	def lookup_cpe(cpe_id):
		"""Search for a CPE on Vulners and return CPE data.

		Args:
			cpe_id (str): CPE ID.

		Returns:
			dict: CPE data.
		"""
		if CONFIG.runners.skip_cve_search:
			debug(f'{cpe_id}: skipped remote query since config.runners.skip_cve_search is set.', sub='cve.vulners')
			return None
		if CONFIG.offline_mode:
			debug(f'{cpe_id}: skipped remote query since config.offline_mode is set.', sub='cve.vulners')
			return None
		api_key = CONFIG.addons.vulners.api_key
		if not api_key:
			raise ValueError('Vulners API key not set. Please run secator config set addons.vulners.api_key <API_KEY>')
		try:
			import vulners
			vulners_client = vulners.VulnersApi(api_key=api_key)
			cpe_data = vulners_client.search.get_bulletin(cpe_id, fields=["*"])
			return cpe_data
		except Exception as e:
			debug(f'Failed to lookup CPE {cpe_id} from vulners: {str(e)}', sub='cve.vulners')
			return None
