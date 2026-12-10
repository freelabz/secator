from textwrap import shorten
from urllib.parse import urlparse

from secator.decorators import task

# fmt: off
from secator.definitions import (
	DELAY, FOLLOW_REDIRECT, HEADER, OPT_NOT_SUPPORTED, PROXY, RATE_LIMIT, RETRIES, THREADS, TIMEOUT, USER_AGENT
)
# fmt: on
from secator.output_types import Exploit, Info, Vulnerability, Warning
from secator.serializers import JSONSerializer
from secator.tasks._categories import Vuln
from secator.cpe import _CPE_ANY, cpe23, cpe_attrs
from secator.technology import entry, lookup

# search_vulns match reason for a CVE whose only link to the query is the general product.
UNCERTAIN_MATCH = 'general_product_uncertain'
# Most vulnerabilities listed (not recorded) for a query that names no asset.
MAX_LISTED = 50


@task()
class search_vulns(Vuln):
	"""Search for known vulnerabilities in software by product name or CPE."""

	# `--use-created-product-ids` is a pure fallback: search_vulns only synthesises and validates a
	# CPE from the query (gated by a 0.5 match threshold + `cpe_matches_query`) when normal
	# CPE-dictionary resolution fails. It therefore strictly adds coverage for versions not yet
	# catalogued in NVD's CPE dictionary (e.g. a freshly released version), which otherwise return
	# "Could not find matching software for query", without changing queries that already resolve.
	cmd = 'search_vulns --use-created-product-ids'
	output_types = [Vulnerability, Exploit]
	tags = ['vuln', 'recon']
	input_flag = '-q'
	input_chunk_size = 1
	# Inputs are product/CPE query strings (fan-in: `matched_at~cpe` or `matched_at~product version`),
	# not targets — never persist them as phantom Target findings.
	enable_targets = False
	item_loaders = [JSONSerializer()]
	json_flag = '-f json'
	version_flag = '-V'
	opts = {
		'ignore_general_product_vulns': {'is_flag': True, 'help': 'Ignore vulnerabilities that only affect a general product'},  # noqa: E501
		'include_single_version_vulns': {'is_flag': True, 'help': 'Include vulnerabilities that only affect one specific version'},  # noqa: E501
		'include_patched': {'is_flag': True, 'help': 'Include vulnerabilities reported as patched'},
		'include_uncertain': {'is_flag': True, 'default': False, 'internal': True, 'help': 'Include vulnerabilities matched on the general product only, with no version evidence (often another product)'},  # noqa: E501
	}
	opt_key_map = {
		'ignore_general_product_vulns': 'ignore-general-product-vulns',
		'include_single_version_vulns': 'include-single-version-vulns',
		'include_patched': 'include-patched',
		HEADER: OPT_NOT_SUPPORTED,
		DELAY: OPT_NOT_SUPPORTED,
		FOLLOW_REDIRECT: OPT_NOT_SUPPORTED,
		PROXY: OPT_NOT_SUPPORTED,
		RATE_LIMIT: OPT_NOT_SUPPORTED,
		RETRIES: OPT_NOT_SUPPORTED,
		THREADS: OPT_NOT_SUPPORTED,
		TIMEOUT: OPT_NOT_SUPPORTED,
		USER_AGENT: OPT_NOT_SUPPORTED,
	}
	install_version = '1.2.8'
	install_cmd = 'pipx install --force search_vulns==[install_version]'
	# `-u` refreshes the local vuln DB, but upstream's update() first runs an unguarded
	# version check (is_version_outdated: GitHub releases/latest redirect -> .split()),
	# which raises AttributeError when GitHub returns no Location header (e.g. it rate-
	# limits CI runners). Keep the refresh best-effort so that flaky external check can't
	# fail the whole tool install.
	install_post = {'*': 'search_vulns -u || true'}
	github_handle = 'ra1nb0rn/search_vulns'
	install_github_bin = False
	proxychains = False
	proxy_socks5 = False
	proxy_http = False
	profile = 'medium'

	@staticmethod
	def before_init(self):
		self._targets_info_yielded = False
		if len(self.inputs) != 1:
			return
		_in = self.inputs[0]
		self.matched_at = None
		if '~' in _in:
			self.matched_at, _, _in = _in.partition('~')
		# A CPE is queried as CPE 2.3: search_vulns does not recognise the CPE 2.2 URIs nmap
		# reports (`cpe:/a:...`), and the free-text clean-up below would break them.
		cpe = cpe23(_in) if _in.strip().lower().startswith('cpe:') else None
		self.inputs[0] = cpe or _in.replace('/', ' ').rstrip()

	@staticmethod
	def on_json_loaded(self, item):
		"""Load vulnerability items from search_vulns JSON output."""
		query = self.inputs[0] if self.inputs else ''
		# A query with no asset before `~` is a lookup: its vulnerabilities are listed, not recorded.
		lookup_only = not getattr(self, 'matched_at', None)
		matched_ats = [query] if lookup_only else self.matched_at.split(',')
		if not getattr(self, '_targets_info_yielded', False):
			targets_str = ', '.join(matched_ats)
			yield Info(message=f'Targets: {targets_str}')
			self._targets_info_yielded = True

		values = item.values()
		if not values:
			return None

		data = list(values)[0]
		if isinstance(data, str):
			yield Warning(message=data.replace('Warning: ', ''))
			return

		vulns = data.get('vulns', {})
		common_extra_data = {}
		# product_ids = data.get('product_ids', {})
		# cpes = product_ids.get('cpe', [])
		# if cpes:
		# 	common_extra_data.update({'cpes': cpes})

		# Matches on the general product (no version range, no product-specific CPE) are guesses from
		# the vendor or a name fragment: e.g. 'apache httpd' pulls in a Samba auth library CVE because
		# its description says "as used in Apache::AuthenSmb". Keep them out unless asked for.
		include_uncertain = self.get_opt_value('include_uncertain')
		skipped, unrecorded = [], []

		# Yield each vulnerability
		for cve_id, vuln_data in vulns.items():
			match_reason = vuln_data.get('match_reason', '')
			if match_reason == UNCERTAIN_MATCH and not include_uncertain:
				skipped.append(cve_id)
				continue
			confidence = 'high'
			tags = search_vulns.extract_tags(vuln_data)
			exploits = vuln_data.get('exploits', [])
			cvss_score = float(vuln_data.get('severity', {}).get('CVSS', {}).get('score', 0))
			cvss_vector = vuln_data.get('severity', {}).get('CVSS', {}).get('vector', '')
			epss_score = float(vuln_data.get('severity', {}).get('EPSS', {}).get('score', 0))
			extra_data = search_vulns.extract_extra_data(vuln_data)
			extra_data.update(search_vulns.extract_service(query))
			references = search_vulns.extract_references(vuln_data)
			data = {
				'id': cve_id,
				'name': cve_id,
				'description': vuln_data.get('description', ''),
				'confidence': confidence,
				'cvss_score': cvss_score,
				'epss_score': epss_score,
				'cvss_vec': cvss_vector,
				'references': references,
				'extra_data': extra_data,
				'provider': 'search_vulns',
				'tags': tags,
			}
			if int(cvss_score) == 0:
				vuln = Vuln.lookup_cve(cve_id)
				if vuln:
					data.update(vuln.toDict())
					data['confidence'] = confidence
					data['references'].extend(references)
					data['extra_data'].update(extra_data)

			# Add 'exploitable' and 'uncertain' tags
			if match_reason == UNCERTAIN_MATCH:
				data['confidence'] = 'low'
				data['tags'].append('uncertain')
			if len(exploits) > 0:
				data['tags'].append('exploitable')
			if lookup_only:  # nor its exploits: they would be recorded on the query too
				unrecorded.append((Vulnerability(**{**data, 'matched_at': query}), exploits[:3]))
				continue
			for matched_at in matched_ats:
				yield Vulnerability(**{**data, 'matched_at': matched_at})

			# Exploits
			if len(exploits) > 2:
				yield Info(message=f'{len(exploits)} exploits found. Keeping max 3')
				exploits = exploits[:3]
			for exploit in exploits:
				extra_data = common_extra_data.copy()
				hostname = urlparse(exploit).hostname
				tags = [hostname]
				provider = hostname.split('.')[-2]
				name = provider.capitalize() + ' exploit'
				id = f'{cve_id}-exploit'
				last_part = exploit.split('/')[-1]
				if hostname == 'github.com' or hostname.endswith('.github.com'):
					# Name GitHub exploits by user/repo so distinct PoC repos for one CVE stay distinct
					# (e.g. https://github.com/user/repo/tree/main -> 'user/repo').
					user, _, repo = urlparse(exploit).path.strip('/').partition('/')
					repo = repo.split('/')[0].removesuffix('.git')
					if user:
						name = f'{user}/{repo}' if repo else user
						id = f'{cve_id}-{name}'
						extra_data.update({'user': user, **({'repo': repo} if repo else {})})
				elif last_part.isnumeric():
					id = last_part
					name += f' {id}'
				for matched_at in matched_ats:
					yield Exploit(
						name=name,
						provider=provider,
						id=id,
						matched_at=matched_at,
						confidence=confidence,
						reference=exploit,
						cves=[cve_id],
						tags=tags,
						extra_data=extra_data,
					)

		if unrecorded:
			yield Warning(message=(
				f'{len(unrecorded)} vulnerabilities were not recorded (no asset). '
				f'Pass <target1>,<target2>~{query} to record them.'
			))
			# Content, not progress: `_context.content` lets an ai task read these lines.
			for vuln, exploits in unrecorded[:MAX_LISTED]:
				title = vuln.name if vuln.name != vuln.id else shorten(vuln.description, 100, placeholder='...')
				line = f'{vuln.id}: {title} ({vuln.severity} {vuln.cvss_score})'
				yield Info(message=line + (f' exploit: {", ".join(exploits)}' if exploits else ''), _context={'content': True})
			if len(unrecorded) > MAX_LISTED:
				yield Info(message=f'+{len(unrecorded) - MAX_LISTED} more', _context={'content': True})

		if skipped:
			yield Info(message=(
				f'Skipped {len(skipped)} vulnerabilities matched on the general product only '
				f'(use -include-uncertain to keep them): {", ".join(skipped)}'
			))

	@staticmethod
	def extract_id(item):
		"""Extract vulnerability ID from the item."""
		return item.get('id', '')

	@staticmethod
	def extract_tags(item):
		"""Extract tags from vulnerability item.

		Field names moved between search_vulns releases; read the new ones and fall back to the old
		so the parser tolerates both: CWE is a list under `cwe_ids` (1.2.8) or a single `cwe_id`
		(1.0.9); known-exploited is a `kev` list of references (1.2.8) or a `cisa_known_exploited`
		boolean (1.0.9).
		"""
		tags = []
		cwe_ids = item.get('cwe_ids') or ([item['cwe_id']] if item.get('cwe_id') else [])
		tags.extend(cwe_ids)
		if item.get('kev') or item.get('cisa_known_exploited'):
			tags.append('actively-exploited')
		return tags

	@staticmethod
	def extract_references(item):
		"""Extract references from vulnerability item."""
		refs = []
		aliases = item.get('aliases', {})
		vuln_id = item.get('id', '')
		if vuln_id and vuln_id in aliases:
			refs.append(aliases[vuln_id])

		# Add exploit references
		exploits = item.get('exploits', [])
		if exploits:
			refs.extend(exploits)

		return refs

	@staticmethod
	def extract_service(query):
		"""Service extra data for a query: a CPE is named as its technology reads ('Microsoft IIS 8.5')
		and kept in ``cpe``; free text is the name as is."""
		attrs = cpe_attrs(query)
		if not attrs:
			return {'service_name': query}
		_, _, product, version = attrs
		key, _ = lookup('', cpes=[query], fuzzy=False)
		name = entry(key)['name'] if key else product.replace('_', ' ')
		return {'service_name': f'{name} {version}' if version not in _CPE_ANY else name, 'cpe': [query]}

	@staticmethod
	def extract_extra_data(item):
		"""Extract extra data from vulnerability item."""
		extra = {}

		# Add published date
		if item.get('published'):
			extra['published'] = item['published']

		# Add CVSS version: 1.2.8 nests it under `severity.CVSS.version`, 1.0.9 had top-level `cvss_ver`.
		cvss_version = item.get('severity', {}).get('CVSS', {}).get('version') or item.get('cvss_ver')
		if cvss_version:
			extra['cvss_version'] = cvss_version

		# Add CWE IDs: 1.2.8 `cwe_ids` (list), 1.0.9 `cwe_id` (str).
		cwe_ids = item.get('cwe_ids') or ([item['cwe_id']] if item.get('cwe_id') else [])
		if cwe_ids:
			extra['cwe_ids'] = cwe_ids

		# Add known-exploited (KEV) flag: 1.2.8 `kev` (list of references), 1.0.9 `cisa_known_exploited` (bool).
		kev = item.get('kev') or item.get('cisa_known_exploited')
		if kev:
			extra['kev'] = kev

		# Add product IDs
		if item.get('product_ids'):
			extra['product_ids'] = item['product_ids']

		# Add match reason
		if item.get('match_reason'):
			extra['match_reason'] = item['match_reason']

		return extra
