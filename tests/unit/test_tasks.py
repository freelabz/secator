import json
import logging
import os
import unittest
import unittest.mock
import warnings

from secator.definitions import DEBUG
from secator.output_types import Exploit, Info, Vulnerability, Warning
from secator.rich import console
from secator.tasks.search_vulns import search_vulns
from secator.utils import setup_logging
from secator.utils_test import (FIXTURES_TASKS, INPUTS_TASKS, META_OPTS,
							  CommandOutputTester, mock_command)

level = logging.DEBUG if DEBUG == ["1"] else logging.ERROR
setup_logging(level)


class TestTaskQueueRouting(unittest.TestCase):
	"""resolve_task_queue: static profiles are overridable, dynamic profiles always win."""

	def setUp(self):
		from secator.config import CONFIG
		self._saved = dict(CONFIG.tasks.overrides) if CONFIG.tasks.overrides else {}

	def tearDown(self):
		from secator.config import CONFIG
		# Mutate in place rather than reassigning, so the DotMap-backed Config field keeps its type
		# (a plain dict would break CONFIG.set()'s auto-vivification of nested keys for later tests).
		CONFIG.tasks.overrides.clear()
		CONFIG.tasks.overrides.update(self._saved)

	def test_static_profile_default(self):
		from secator.runners._helpers import resolve_task_queue
		from secator.tasks import nmap
		self.assertEqual(resolve_task_queue(nmap, {}), 'small')

	def test_static_profile_override_applies(self):
		from secator.config import CONFIG
		from secator.runners._helpers import resolve_task_queue
		from secator.tasks import nmap
		CONFIG.tasks.overrides['nmap'] = {'profile': 'small_long'}
		self.assertEqual(resolve_task_queue(nmap, {}), 'small_long')

	def test_dynamic_profile_ignores_override(self):
		"""A callable profile (katana) must not be flattened by an env override."""
		from secator.config import CONFIG
		from secator.runners._helpers import resolve_task_queue
		from secator.tasks import katana
		CONFIG.tasks.overrides['katana'] = {'profile': 'small_long'}
		# headless vs non-headless still resolve via dynamic_profile, never to the override.
		self.assertNotEqual(resolve_task_queue(katana, {'headless': True}), 'small_long')
		self.assertEqual(resolve_task_queue(katana, {}), 'medium')


class TestTasks(unittest.TestCase, CommandOutputTester):

	def setUp(self):
		warnings.simplefilter('ignore', category=ResourceWarning)
		warnings.simplefilter('ignore', category=DeprecationWarning)

	def _valid_fixture(self, cls, fixture):
		if not fixture:
			if len(FIXTURES_TASKS.keys()) == 1 and hasattr(cls, 'cmd'): # make test fail.
				raise AssertionError(f'No fixture for {cls.__name__}! Add one to the tests/fixtures directory (must not be an empty file / empty json / empty list).')
			return False
		return True

	def test_cmd_converted_schema(self):
		console.print('')

		from secator.config import CONFIG
		if 'debug_command' in CONFIG.debug:
			META_OPTS['print_cmd'] = True
			META_OPTS['print_item'] = True

		failures = []
		for cls, fixture in FIXTURES_TASKS.items():
			with self.subTest(name=cls.__name__):
				# Validate fixture
				if not self._valid_fixture(cls, fixture):
					console.print(f'\tTesting task {cls.__name__} ... [dim gold3] skipped (no fixture)[/]')
					continue

				# Run command
				input_type = cls.input_types[0] if cls.input_types else 'fake'
				targets = INPUTS_TASKS.get(cls.__name__)
				if not targets:
					targets = INPUTS_TASKS.get(input_type, [])
				with mock_command(cls, targets, META_OPTS, fixture) as runner:
					try:
						self._test_runner_output(
							runner,
							expected_output_types=cls.output_types
						)
					except Exception as e:
						failures.append(f'ERROR ({cls.__name__}): {e}')

		if failures:
			raise AssertionError("\n\n" + "\n\n".join(failures))


class TestNmapTruncatedXml(unittest.TestCase):
	"""nmap may produce truncated XML (missing </nmaprun>) when killed, e.g. on task timeout."""

	def _parse(self, content):
		from secator.output_types import Error, Port
		from secator.tasks.nmap import nmap
		fixtures_dir = os.path.join(os.path.dirname(__file__), '..', 'fixtures')
		path = os.path.join(fixtures_dir, '_nmap_truncated_test.xml')
		with open(path, 'w') as f:
			f.write(content)
		try:
			task = nmap.__new__(nmap)
			task.output_path = path
			results = list(task.xml_to_json())
		finally:
			os.remove(path)
		errors = [r for r in results if isinstance(r, Error)]
		ports = [r for r in results if isinstance(r, Port)]
		return errors, ports

	def _load_full_fixture(self):
		path = os.path.join(os.path.dirname(__file__), '..', 'fixtures', 'nmap_output.xml')
		with open(path) as f:
			return f.read()

	def test_full_xml_parses(self):
		"""A complete XML output parses without errors and yields ports."""
		errors, ports = self._parse(self._load_full_fixture())
		self.assertEqual(errors, [])
		self.assertTrue(len(ports) > 0)

	def test_truncated_xml_is_repaired(self):
		"""XML truncated before </nmaprun> (host complete) is repaired and still yields ports."""
		full = self._load_full_fixture()
		truncated = full.split('</host>')[0] + '</host>\n'  # complete host but no runstats/</nmaprun>
		errors, ports = self._parse(truncated)
		self.assertEqual(errors, [])
		self.assertTrue(len(ports) > 0)

	def test_truncated_xml_no_host_does_not_error(self):
		"""XML truncated mid-scan (no completed host) is repaired and parses without errors."""
		truncated = (
			'<?xml version="1.0" encoding="UTF-8"?>\n'
			'<!DOCTYPE nmaprun>\n'
			'<nmaprun scanner="nmap" args="nmap -p - secator.cloud" start="1781863253" version="7.98">\n'
			'<scaninfo type="connect" protocol="tcp" numservices="65535" services="1-65535"/>\n'
			'<verbose level="0"/>\n'
			'<taskprogress task="Connect Scan" time="1781863273" percent="12.10" remaining="139" etc="1781863411"/>\n'
		)
		errors, ports = self._parse(truncated)
		self.assertEqual(errors, [])


class TestMaxTimeout(unittest.TestCase):
	"""Per-task max_timeout resolution (class attribute, config override, global fallback)."""

	def test_default_falls_back_to_global(self):
		"""max_timeout=None resolves to CONFIG.celery.task_max_timeout."""
		from secator.tasks.nmap import nmap
		task = nmap.__new__(nmap)
		self.assertIsNone(task.max_timeout)  # default class attribute
		with unittest.mock.patch('secator.runners.command.CONFIG') as mock_config:
			mock_config.celery.task_max_timeout = 42
			self.assertEqual(task.get_max_timeout(), 42)

	def test_per_task_value_takes_precedence(self):
		"""A per-task max_timeout overrides the global default."""
		from secator.tasks.nmap import nmap
		task = nmap.__new__(nmap)
		task.max_timeout = 100
		with unittest.mock.patch('secator.runners.command.CONFIG') as mock_config:
			mock_config.celery.task_max_timeout = 42
			self.assertEqual(task.get_max_timeout(), 100)

	def test_disabled_timeout_resolves_to_minus_one(self):
		"""A per-task max_timeout of -1 (no timeout) is honored over a global limit."""
		from secator.tasks.nmap import nmap
		task = nmap.__new__(nmap)
		task.max_timeout = -1
		with unittest.mock.patch('secator.runners.command.CONFIG') as mock_config:
			mock_config.celery.task_max_timeout = 42
			self.assertEqual(task.get_max_timeout(), -1)

	def test_config_override_sets_instance_attribute(self):
		"""`tasks.overrides.<task>.max_timeout` is parsed as int and applied as an attribute."""
		from secator.config import CONFIG
		CONFIG.set('tasks.overrides.nmap.max_timeout', '100')
		override = CONFIG.tasks.overrides.get('nmap', {})
		self.assertEqual(override.get('max_timeout'), 100)
		self.assertIsInstance(override.get('max_timeout'), int)


class TestSearchVulnsGrouping(unittest.TestCase):

	def _load_fixture(self):
		fixture_path = os.path.join(
			os.path.dirname(__file__), '..', 'fixtures', 'search_vulns_output.json'
		)
		with open(fixture_path) as f:
			return json.load(f)

	def _certain_count(self, fixture):
		vulns = next(iter(fixture.values())).get('vulns', {}).values()
		return len([v for v in vulns if v.get('match_reason') != 'general_product_uncertain'])

	def _vulns(self, include_uncertain, query='apache httpd 2.4.39'):
		fixture = self._load_fixture()
		task = search_vulns.__new__(search_vulns)
		task.inputs = [query]
		task.matched_at = 'scanme.nmap.org:80'
		task.run_opts = {}
		task.get_opt_value = lambda k: include_uncertain if k == 'include_uncertain' else False
		results = list(search_vulns.on_json_loaded(task, dict([next(iter(fixture.items()))])))
		return {v.id: v for v in results if isinstance(v, Vulnerability)}, results

	def test_general_product_uncertain_matches_are_dropped(self):
		"""An Apache query must not report CVE-1999-1237 (Samba smbvalid library, CVSS 10): search_vulns
		only links it to Apache through the general product (`match_reason: general_product_uncertain`)."""
		vulns, results = self._vulns(include_uncertain=False)
		self.assertNotIn('CVE-1999-1237', vulns)
		self.assertEqual(len(vulns), self._certain_count(self._load_fixture()))
		self.assertTrue(all(v.extra_data.get('match_reason') != 'general_product_uncertain' for v in vulns.values()))
		skipped = [r for r in results if isinstance(r, Info) and 'general product' in r.message]
		self.assertEqual(len(skipped), 1)
		self.assertIn('CVE-1999-1237', skipped[0].message)

	def test_include_uncertain_keeps_them_low_confidence(self):
		vulns, _ = self._vulns(include_uncertain=True)
		self.assertIn('CVE-1999-1237', vulns)
		self.assertEqual(vulns['CVE-1999-1237'].confidence, 'low')
		self.assertIn('uncertain', vulns['CVE-1999-1237'].tags)

	def _service(self, query):
		vulns, _ = self._vulns(include_uncertain=False, query=query)
		extra_data = next(iter(vulns.values())).extra_data
		return extra_data['service_name'], (extra_data.get('cpe') or [None])[0]

	def test_service_name_free_text_unchanged(self):
		self.assertEqual(self._service('apache httpd 2.4.39'), ('apache httpd 2.4.39', None))

	def test_service_name_cpe_uses_technology_name(self):
		"""A CPE query names the service as its technology reads, and keeps the CPE."""
		cpe = 'cpe:2.3:a:microsoft:internet_information_services:8.5:*:*:*:*:*:*:*'
		self.assertEqual(self._service(cpe), ('Microsoft IIS 8.5', cpe))
		cpe = 'cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*'  # legacy vendor of a catalog product
		self.assertEqual(self._service(cpe), ('nginx 1.18.0', cpe))

	def test_service_name_cpe_outside_catalog(self):
		cpe = 'cpe:2.3:a:acme:acme_widget\\!:2.0\\:1:*:*:*:*:*:*:*'
		self.assertEqual(self._service(cpe), ('acme widget! 2.0:1', cpe))

	def test_service_name_cpe_without_version(self):
		for version in ('*', '-'):
			cpe = f'cpe:2.3:a:microsoft:internet_information_services:{version}:*:*:*:*:*:*:*'
			self.assertEqual(self._service(cpe), ('Microsoft IIS', cpe))

	def _lookup(self, raw_input):
		"""Items of one search_vulns chunk (one input each) parsed from the fixture."""
		task = search_vulns.__new__(search_vulns)
		task.inputs = [raw_input]
		task.run_opts = {}
		task.get_opt_value = lambda k: False
		search_vulns.before_init(task)
		return list(search_vulns.on_json_loaded(task, dict([next(iter(self._load_fixture().items()))])))

	def test_query_without_asset_lists_vulns_without_recording_them(self):
		"""No asset before `~`: no Vulnerability is yielded, a Warning says how to record them and each one
		is listed as an Info."""
		count = self._certain_count(self._load_fixture())
		for raw_input in ('apache 2.4.39', '~apache 2.4.39', 'cpe:2.3:a:apache:http_server:2.4.39:*:*:*:*:*:*:*'):
			with self.subTest(raw_input=raw_input):
				results = self._lookup(raw_input)
				self.assertFalse([r for r in results if isinstance(r, (Vulnerability, Exploit))])
				warnings = [r for r in results if isinstance(r, Warning)]
				self.assertEqual(len(warnings), 1)
				self.assertTrue(warnings[0].message.startswith(f'{count} vulnerabilities were not recorded (no asset). '
				                                               'Pass <target1>,<target2>~'))
				self.assertNotIn('CVE-', warnings[0].message)
				listed = [r.message for r in results if isinstance(r, Info) and r.message.startswith('CVE-2022-22720:')]
				self.assertEqual(len(listed), 1)
				self.assertIn(' (critical 9.8) exploit: https://github.com/', listed[0])
				# Content an ai task reads, unlike the runner's progress infos.
				self.assertTrue(all(
					r._context.get('content') for r in results if isinstance(r, Info) and r.message.startswith('CVE-')))
				self.assertFalse([r for r in results if isinstance(r, Info) and r.message.startswith('Targets:') and r._context])

	def test_lookup_list_is_capped(self):
		with unittest.mock.patch('secator.tasks.search_vulns.MAX_LISTED', 1):
			results = self._lookup('apache 2.4.39')
		listed = [r.message for r in results if isinstance(r, Info) and r.message.startswith('CVE-')]
		self.assertEqual(len(listed), 1)
		self.assertIn(Info(message=f'+{self._certain_count(self._load_fixture()) - 1} more'), results)

	def test_query_with_asset_records_vulns(self):
		results = self._lookup('192.0.2.10:80,192.0.2.10:443~apache 2.4.39')
		vulns = [r for r in results if isinstance(r, Vulnerability)]
		self.assertEqual(len(vulns), 2 * self._certain_count(self._load_fixture()))
		self.assertEqual({v.matched_at for v in vulns}, {'192.0.2.10:80', '192.0.2.10:443'})
		self.assertFalse([r for r in results if isinstance(r, Warning)])

	def test_mixed_inputs_are_handled_per_input(self):
		"""Each input runs as its own chunk: only the one with an asset records its vulnerabilities."""
		bare, tied = self._lookup('apache 2.4.39'), self._lookup('192.0.2.10:80~apache 2.4.39')
		self.assertFalse([r for r in bare if isinstance(r, (Vulnerability, Exploit))])
		self.assertTrue(all(v.matched_at == '192.0.2.10:80' for v in tied if isinstance(v, Vulnerability)))
		self.assertTrue([r for r in tied if isinstance(r, Vulnerability)])

	def test_run_without_asset_yields_no_vulnerability(self):
		"""Through the runner, the listed vulnerabilities travel as Warning / Info items only."""
		with mock_command(search_vulns, ['apache 2.4.39'], {'sync': True}, self._load_fixture(), 'run') as results:
			types = [r._type for r in results]
		self.assertNotIn('vulnerability', types)
		self.assertNotIn('exploit', types)
		self.assertIn('warning', types)
		with mock_command(search_vulns, ['192.0.2.10:80~apache 2.4.39'], {'sync': True}, self._load_fixture(),
		                  'run') as results:
			self.assertIn('vulnerability', [r._type for r in results])

	def test_before_init_single_host(self):
		"""before_init parses single host from matched_at~service format."""
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['10.0.0.1:80~apache 2.4.39']
		task.matched_at = None
		search_vulns.before_init(task)
		self.assertEqual(task.matched_at, '10.0.0.1:80')
		self.assertEqual(task.inputs[0], 'apache 2.4.39')

	def test_before_init_no_tilde_leaves_inputs_unchanged(self):
		"""before_init with no tilde leaves inputs and matched_at unchanged."""
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['apache 2.4.39']
		task.matched_at = None
		search_vulns.before_init(task)
		self.assertIsNone(task.matched_at)
		self.assertEqual(task.inputs[0], 'apache 2.4.39')

	def test_before_init_cpe23_kept_as_is(self):
		"""A CPE 2.3 query is passed through untouched (no free-text clean-up)."""
		cpe = 'cpe:2.3:a:microsoft:internet_information_services:8.5:*:*:*:*:*:*:*'
		task = search_vulns.__new__(search_vulns)
		task.inputs = [f'10.0.0.1:80,10.0.0.2:80~{cpe}']
		task.matched_at = None
		search_vulns.before_init(task)
		self.assertEqual(task.matched_at, '10.0.0.1:80,10.0.0.2:80')
		self.assertEqual(task.inputs[0], cpe)

	def test_before_init_cpe22_converted(self):
		"""An nmap CPE 2.2 URI is queried as CPE 2.3 (search_vulns only recognises 2.3), not mangled
		into 'cpe: a:...' by the '/' clean-up."""
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['10.0.0.1:80~cpe:/a:microsoft:internet_information_services:8.5']
		task.matched_at = None
		search_vulns.before_init(task)
		self.assertEqual(task.matched_at, '10.0.0.1:80')
		self.assertEqual(task.inputs[0], 'cpe:2.3:a:microsoft:internet_information_services:8.5:*:*:*:*:*:*:*')

	def test_before_init_free_text_still_cleaned(self):
		"""Free text keeps its existing clean-up ('/' -> ' ')."""
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['10.0.0.1:80~Microsoft-IIS/8.5']
		task.matched_at = None
		search_vulns.before_init(task)
		self.assertEqual(task.inputs[0], 'Microsoft-IIS 8.5')

	def test_before_init_multiple_hosts(self):
		"""before_init correctly captures comma-separated matched_at hosts."""
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['10.0.0.1:80,10.0.0.2:80~apache 2.4.39']
		task.matched_at = None
		search_vulns.before_init(task)
		self.assertEqual(task.matched_at, '10.0.0.1:80,10.0.0.2:80')
		self.assertEqual(task.inputs[0], 'apache 2.4.39')

	def test_on_json_loaded_single_host_emits_one_vuln(self):
		"""on_json_loaded with single matched_at emits one Vulnerability per CVE."""
		fixture = self._load_fixture()
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['apache 2.4.39']
		task.matched_at = '10.0.0.1:80'
		task.run_opts = {}
		task.get_opt_value = lambda k: False

		vulns = []
		for data in fixture.items():
			item = dict([data])
			for result in search_vulns.on_json_loaded(task, item):
				if isinstance(result, Vulnerability):
					vulns.append(result)
			break  # one fixture entry is enough

		cve_count = self._certain_count(fixture)
		self.assertEqual(len(vulns), cve_count)
		for v in vulns:
			self.assertEqual(v.matched_at, '10.0.0.1:80')

	def test_on_json_loaded_multiple_hosts_emits_vuln_per_host(self):
		"""on_json_loaded with comma-separated matched_at emits one Vulnerability per host per CVE."""
		fixture = self._load_fixture()
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['apache 2.4.39']
		task.matched_at = '10.0.0.1:80,10.0.0.2:80'
		task.run_opts = {}
		task.get_opt_value = lambda k: False

		vulns = []
		for data in fixture.items():
			item = dict([data])
			for result in search_vulns.on_json_loaded(task, item):
				if isinstance(result, Vulnerability):
					vulns.append(result)
			break

		cve_count = self._certain_count(fixture)
		self.assertEqual(len(vulns), cve_count * 2)
		matched_ats = {v.matched_at for v in vulns}
		self.assertEqual(matched_ats, {'10.0.0.1:80', '10.0.0.2:80'})

	def _exploits(self, urls, cve_id='CVE-2000-0001'):
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['example 1.0']
		task.matched_at = '10.0.0.1:80'
		task.run_opts = {}
		task.get_opt_value = lambda k: False
		item = {'example 1.0': {'vulns': {cve_id: {
			'severity': {'CVSS': {'score': '5.0'}}, 'exploits': urls}}}}
		return [r for r in search_vulns.on_json_loaded(task, item) if isinstance(r, Exploit)]

	def test_github_exploits_named_by_user_repo(self):
		"""Two GitHub PoC repos for one CVE get distinct names and ids (user/repo), not a shared one."""
		exploits = self._exploits([
			'https://github.com/alice/poc-one',
			'https://github.com/bob/poc-two.git',
		])
		self.assertEqual([e.name for e in exploits], ['alice/poc-one', 'bob/poc-two'])
		self.assertEqual([e.id for e in exploits], ['CVE-2000-0001-alice/poc-one', 'CVE-2000-0001-bob/poc-two'])
		self.assertNotEqual(exploits[0], exploits[1])
		self.assertEqual(exploits[1].extra_data, {'user': 'bob', 'repo': 'poc-two'})

	def test_github_exploit_url_variants(self):
		"""Trailing slashes, /tree, /blob, gists and a missing repo part are parsed without crashing."""
		cases = {
			'https://github.com/alice/poc/': 'alice/poc',
			'https://github.com/alice/poc/tree/main/src': 'alice/poc',
			'https://github.com/alice/poc/blob/main/exploit.py': 'alice/poc',
			'https://gist.github.com/alice/0123abcd': 'alice/0123abcd',
			'https://github.com/alice/poc.git/tree/main': 'alice/poc',
			'https://github.com/alice': 'alice',
			'https://github.com/': 'Github exploit',
		}
		for url, name in cases.items():
			with self.subTest(url=url):
				exploit, = self._exploits([url])
				self.assertEqual(exploit.name, name)
				self.assertEqual(exploit.provider, 'github')

	def test_non_github_exploit_naming_unchanged(self):
		"""Exploit-DB style numeric ids keep their '<Provider> exploit <id>' name and numeric id."""
		exploit, = self._exploits(['https://www.exploit-db.com/exploits/12345'])
		self.assertEqual((exploit.name, exploit.id), ('Exploit-db exploit 12345', '12345'))
		exploit, = self._exploits(['https://notgithub.com/alice/poc'])
		self.assertEqual((exploit.name, exploit.id), ('Notgithub exploit', 'CVE-2000-0001-exploit'))

	def _load_created_cpe_fixture(self):
		fixture_path = os.path.join(
			os.path.dirname(__file__), '..', 'fixtures', 'search_vulns_created_cpe_output.json'
		)
		with open(fixture_path) as f:
			return json.load(f)

	def test_created_cpe_version_in_range_matches_are_kept(self):
		"""A version resolved via a created product ID (`--use-created-product-ids`) is a real
		version match (`match_reason: version_in_range`), not the general-product guess: every CVE
		is kept (none skipped as uncertain), carries its CWE tag(s), and a KEV-listed one is tagged
		`actively-exploited`. This is the case that otherwise fails for versions absent from NVD's
		CPE dictionary."""
		fixture = self._load_created_cpe_fixture()
		task = search_vulns.__new__(search_vulns)
		task.inputs = ['nginx 1.30.6']
		task.matched_at = '10.0.0.1:80'
		task.run_opts = {}
		task.get_opt_value = lambda k: False
		results = list(search_vulns.on_json_loaded(task, dict([next(iter(fixture.items()))])))
		vulns = {v.id: v for v in results if isinstance(v, Vulnerability)}
		raw = next(iter(fixture.values()))['vulns']

		# Sanity: the fixture is a created-CPE capture — all version_in_range, nothing uncertain.
		self.assertTrue(all(d['match_reason'] == 'version_in_range' for d in raw.values()))
		# Every version_in_range CVE is kept (none skipped), the nginx 1.30.x case included.
		self.assertEqual(set(vulns), set(raw))
		skipped = [r for r in results if isinstance(r, Info) and 'general product' in r.message]
		self.assertEqual(skipped, [])
		# CWE tags carried through, and no match is flagged uncertain / low-confidence.
		for cve, v in vulns.items():
			for cwe in raw[cve]['cwe_ids']:
				self.assertIn(cwe, v.tags)
			self.assertNotIn('uncertain', v.tags)
			self.assertEqual(v.confidence, 'high')
		# The KEV-listed CVE is tagged actively-exploited.
		kev_cves = [cve for cve, d in raw.items() if d.get('kev')]
		self.assertTrue(kev_cves)
		for cve in kev_cves:
			self.assertIn('actively-exploited', vulns[cve].tags)


class TestNmapIdsConfidence(unittest.TestCase):
	"""On an IDS mass-scan host, `confidence` is computed PER PORT: every port is
	'low' (noise) unless a service is genuinely fingerprinted (service_confidence
	'high' and not tcpwrapped). `tcpwrapped` is forced to confidence='low' AND
	service_confidence='low' — nmap scores it conf=8, but it's a confirmed non-service.

	Regression: the old code carried a shared global_confidence that the first
	confident port flipped to 'high', clobbering every later port — including
	low-confidence, non-tcpwrapped ports — back to 'high'. The 'ids' tag still marks
	every port on the host.
	"""

	def _parse_ports(self, content):
		from secator.output_types import Port
		fixtures_dir = os.path.join(os.path.dirname(__file__), '..', 'fixtures')
		path = os.path.join(fixtures_dir, '_nmap_ids_test.xml')
		with open(path, 'w') as f:
			f.write(content)
		try:
			from secator.tasks.nmap import nmap
			task = nmap.__new__(nmap)
			task.output_path = path
			results = list(task.xml_to_json())
		finally:
			os.remove(path)
		return [r for r in results if isinstance(r, Port)]

	def _mass_scan_xml(self):
		# Mirrors the reviewer's example: two genuine services (conf=10), a run of
		# tcpwrapped noise (conf=8), and a low-confidence non-tcpwrapped port (conf=1)
		# LAST — the one the old shared-variable clobber wrongly reported 'high'.
		def svc(i):
			if i == 1:
				return '<service name="nfs" product="rpcbind" method="probed" conf="10"/>'
			if i == 24:
				return '<service name="ftp" product="vsftpd" method="probed" conf="10"/>'
			if i == 25:
				return '<service name="ms-wbt-server" method="table" conf="1"/>'  # rdp, low conf
			return '<service name="tcpwrapped" method="probed" conf="8"/>'
		ports = []
		for i in range(1, 26):  # 25 ports -> is_mass_scan (>20)
			ports.append(
				f'<port protocol="tcp" portid="{i}"><state state="open" reason="syn-ack"/>{svc(i)}</port>'
			)
		return (
			'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
			'<nmaprun scanner="nmap" args="nmap" start="1" version="7.98">\n'
			'<host><status state="up" reason="syn-ack"/>'
			'<address addr="1.2.3.4" addrtype="ipv4"/>'
			'<hostnames><hostname name="ids.example.net" type="PTR"/></hostnames>'
			'<ports>' + ''.join(ports) + '</ports></host>\n</nmaprun>\n'
		)

	def test_per_port_confidence_no_clobber(self):
		ports = {p.port: p for p in self._parse_ports(self._mass_scan_xml())}
		self.assertEqual(len(ports), 25)
		# host IDS marker still on every port
		self.assertTrue(all('ids' in p.tags for p in ports.values()))
		# genuine services (service_confidence high, not tcpwrapped) bypass the IDS 'low'
		self.assertEqual(ports[1].confidence, 'high')   # nfs conf=10
		self.assertEqual(ports[24].confidence, 'high')  # ftp conf=10
		# tcpwrapped: confidence low AND service_confidence downgraded to low (was conf=8)
		tcpw = [p for p in ports.values() if p.service_name == 'tcpwrapped']
		self.assertEqual(len(tcpw), 22)
		self.assertTrue(all(p.confidence == 'low' for p in tcpw), 'tcpwrapped must be low')
		self.assertTrue(all(p.service_confidence == 'low' for p in tcpw), 'tcpwrapped service_confidence downgraded')
		# THE REGRESSION: a low-confidence, non-tcpwrapped port that comes AFTER confident
		# ports must stay 'low' — the old shared global_confidence clobbered it to 'high'.
		self.assertEqual(ports[25].service_name, 'ms-wbt-server')
		self.assertEqual(ports[25].confidence, 'low')


class TestConfidenceByNature(unittest.TestCase):
	"""confidence='high' is the schema default (verified/observed); a task pins 'low'
	explicitly when its discovery is passive/unverified. Regression for the #1489 sweep."""

	def test_passive_gau_yields_low_confidence_url(self):
		from collections import defaultdict
		from secator.output_types import Url
		from secator.tasks.gau import gau
		task = gau.__new__(gau)
		task.seen_params = defaultdict(lambda: defaultdict(int))
		task.max_param_occurrences = 1000
		task.get_opt_value = lambda k: False  # subs=False -> yield Url
		urls = [r for r in gau.on_json_loaded(task, {'url': 'http://example.com/a'}) if isinstance(r, Url)]
		self.assertEqual(len(urls), 1)
		self.assertEqual(urls[0].confidence, 'low')
		self.assertEqual(urls[0].confidence_nb, 3)

	def test_active_naabu_yields_high_confidence_port_and_ip(self):
		from secator.output_types import Port, Ip
		from secator.tasks.naabu import naabu
		task = naabu.__new__(naabu)
		task.hosts = []
		task.get_opt_value = lambda k: 's'  # scan_type
		results = list(naabu.on_json_loaded(task, {'ip': '1.2.3.4', 'host': 'h', 'port': 80}))
		ports = [r for r in results if isinstance(r, Port)]
		ips = [r for r in results if isinstance(r, Ip)]
		self.assertEqual(ports[0].confidence, 'high')
		self.assertEqual(ports[0].confidence_nb, 1)
		self.assertEqual(ips[0].confidence, 'high')

	def test_fingerprintx_maps_service_to_port_and_technology(self):
		from secator.output_types import Port, Technology
		from secator.tasks.fingerprintx import fingerprintx
		task = fingerprintx.__new__(fingerprintx)
		item = {
			'ip': '192.0.2.10', 'port': 443, 'protocol': 'https', 'tls': True, 'transport': 'tcp',
			'version': 'nginx/1.25.5', 'metadata': {'statusCode': 200, 'cpes': ['cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*']},
		}
		port, tech = list(fingerprintx.on_json_loaded(task, item))
		self.assertIsInstance(port, Port)
		self.assertEqual(port.host, '192.0.2.10')
		self.assertEqual(port.service_name, 'nginx/1.25.5')
		self.assertEqual(port.cpes, ['cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*'])
		self.assertEqual(port.extra_data, {'name': 'https', 'product': 'nginx', 'version': '1.25.5', 'statusCode': 200})
		self.assertEqual(port.tags, ['tls'])
		self.assertIsInstance(tech, Technology)
		self.assertEqual((tech.match, tech.version), ('192.0.2.10:443', '1.25.5'))

	def test_fingerprintx_versionless_service_yields_port_only(self):
		from secator.tasks.fingerprintx import fingerprintx
		task = fingerprintx.__new__(fingerprintx)
		item = {'host': 'h', 'ip': '192.0.2.10', 'port': 6379, 'protocol': 'redis', 'tls': False, 'metadata': None}
		results = list(fingerprintx.on_json_loaded(task, item))
		self.assertEqual(len(results), 1)
		self.assertEqual((results[0].host, results[0].service_name), ('h', 'redis'))

	def test_fingerprintx_ssh_version_from_banner(self):
		from secator.tasks.fingerprintx import fingerprintx
		task = fingerprintx.__new__(fingerprintx)
		item = {'ip': '192.0.2.10', 'port': 22, 'protocol': 'ssh', 'metadata': {'banner': 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n'}}
		port, tech = list(fingerprintx.on_json_loaded(task, item))
		self.assertEqual(port.service_name, 'OpenSSH/9.6p1')
		self.assertEqual((tech.version, port.extra_data['name']), ('9.6p1', 'ssh'))
		# a banner with no software field gives no version
		item['metadata'] = {'banner': 'SSH-2.0\r\n'}
		results = list(fingerprintx.on_json_loaded(task, item))
		self.assertEqual((len(results), results[0].service_name), (1, 'ssh'))

	def test_fingerprintx_server_header_with_os_comment(self):
		from secator.tasks.fingerprintx import fingerprintx
		task = fingerprintx.__new__(fingerprintx)
		item = {'ip': '192.0.2.10', 'port': 80, 'protocol': 'http', 'version': 'Apache/2.4.62 (Debian)'}
		port, tech = list(fingerprintx.on_json_loaded(task, item))
		self.assertEqual(port.service_name, 'Apache/2.4.62')
		self.assertEqual(tech.version, '2.4.62')
		# a Server header with no version names the product only
		item['version'] = 'nginx'
		results = list(fingerprintx.on_json_loaded(task, item))
		self.assertEqual(len(results), 1)
		self.assertEqual(results[0].extra_data['product'], 'nginx')

	def test_fingerprintx_warns_deprecated(self):
		from secator.output_types import Warning
		from secator.tasks.fingerprintx import fingerprintx
		task = fingerprintx.__new__(fingerprintx)
		results = []
		task.add_result = results.append
		fingerprintx.on_start(task)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('use nerva', results[0].message)

	def test_nerva_maps_service_to_port_and_technology(self):
		from secator.output_types import Port, Technology
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {
			'ip': '192.0.2.10', 'port': 8000, 'protocol': 'http', 'tls': False, 'transport': 'tcp',
			'version': 'SimpleHTTP/0.6 Python/3.14.9',
			'metadata': {
				'cpes': ['cpe:2.3:a:python:python:3.14.9:*:*:*:*:*:*:*'], 'status_code': 200,
				'response_headers': {'Server': ['SimpleHTTP/0.6 Python/3.14.9']},
			},
		}
		port, tech = list(nerva.on_json_loaded(task, item))
		self.assertIsInstance(port, Port)
		self.assertEqual(port.host, '192.0.2.10')
		self.assertEqual(port.service_name, 'SimpleHTTP/0.6')
		self.assertEqual(port.cpes, ['cpe:2.3:a:python:python:3.14.9:*:*:*:*:*:*:*'])
		self.assertEqual(port.extra_data, {'name': 'http', 'product': 'SimpleHTTP', 'version': '0.6', 'status_code': 200})
		self.assertEqual(port.tags, [])
		self.assertIsInstance(tech, Technology)
		self.assertEqual((tech.match, tech.version), ('192.0.2.10:8000', '0.6'))

	def test_nerva_versionless_generic_protocol_yields_port_only(self):
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'host': 'h', 'ip': '192.0.2.10', 'port': 22, 'protocol': 'ssh', 'metadata': {'banner': 'SSH-2.0\r\n'}}
		results = list(nerva.on_json_loaded(task, item))
		self.assertEqual(len(results), 1)
		self.assertEqual((results[0].host, results[0].service_name), ('h', 'ssh'))

	def test_nerva_versionless_product_yields_technology(self):
		from secator.output_types import Port, Technology
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'host': 'h', 'ip': '192.0.2.10', 'port': 3389, 'protocol': 'rdp', 'metadata': {'os_version': '10.0.17763'}}
		port, tech = list(nerva.on_json_loaded(task, item))
		self.assertIsInstance(port, Port)
		self.assertEqual(port.service_name, 'rdp')
		self.assertIsInstance(tech, Technology)
		self.assertEqual((tech.match, tech.product, tech.version), ('h:3389', 'rdp', None))
		# a CPE names the product, even with no version
		item = {'ip': '192.0.2.10', 'port': 5432, 'protocol': 'postgresql',
				'metadata': {'cpes': ['cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*']}}
		_, tech = list(nerva.on_json_loaded(task, item))
		self.assertEqual((tech.product, tech.vendor, tech.version), ('postgresql', 'postgresql', None))

	def test_nerva_protocol_version_is_not_product_version(self):
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'ip': '192.0.2.10', 'port': 8009, 'protocol': 'ajp', 'version': '1.3', 'metadata': {
			'protocol_version': '1.3', 'cping_enabled': True, 'cpes': ['cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*'],
		}}
		port, tech = list(nerva.on_json_loaded(task, item))
		self.assertEqual(port.service_name, 'ajp')
		self.assertEqual(port.extra_data['protocol_version'], '1.3')
		self.assertEqual((tech.product, tech.version), ('Apache Tomcat', None))

	def test_nerva_rpc_entries_summarised(self):
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		entry = {'version': 3, 'protocol': 'tcp\x00', 'address': '0.0.0.0.0.111\x00\x00', 'owner': 'superuser\x00\x00'}
		entries = [{**entry, 'program': p} for p in (100000, 100000, 100005, 100003, 100227, 395184)]
		item = {'ip': '192.0.2.10', 'port': 111, 'protocol': 'rpc', 'metadata': {'entries': entries}}
		results = list(nerva.on_json_loaded(task, item))
		self.assertEqual(len(results), 1)  # rpc is a generic protocol: no technology
		self.assertEqual(results[0].extra_data, {
			'rpc_programs': 'portmapper, mountd, nfs, nfs_acl, 395184', 'name': 'rpc', 'product': 'rpc'})

	def test_nerva_extra_data_size_guard(self):
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'ip': '192.0.2.10', 'port': 4000, 'protocol': 'foo', 'metadata': {
			'padded': 'abc\x00\x00', 'long': 'x' * 257, 'nested': {'a': 1}, 'records': [{'a': 1}],
			'methods': ['password', 'publickey'], 'count': 3, 'enabled': False, 'empty': '\x00',
		}}
		port = list(nerva.on_json_loaded(task, item))[0]
		self.assertEqual(port.extra_data, {
			'padded': 'abc', 'methods': 'password, publickey', 'count': 3, 'enabled': False, 'name': 'foo', 'product': 'foo'})

	def test_nerva_fingerprinted_technologies(self):
		from secator.output_types import Port, Technology
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'host': 'fake.com', 'ip': '192.0.2.10', 'port': 8081, 'protocol': 'http', 'version': 'uvicorn', 'metadata': {
			'status_code': 200,
			'technologies': ['Uvicorn', 'Python', 'openapi:3.1.0', 'Nginx:1.25.5'],
			'cpes': ['cpe:2.3:a:python:python:*:*:*:*:*:*:*:*', 'cpe:2.3:a:openapis:openapi:3.1.0:*:*:*:*:*:*:*'],
			'fingerprint_metadata': {
				'openapi': {'api_title': 'Example API', 'detection_method': 'openapi_spec', 'spec_version': '3.1.0'},
				'Python': {'vendor': 'python', 'product': 'Python'},
				'favicon': {'favicon_hash': '-1538962035', 'paths': ['/a', '/b'], 'raw': {'x': 1}},
			},
		}}
		results = list(nerva.on_json_loaded(task, item))
		port = results[0]
		self.assertIsInstance(port, Port)
		for key in ('technologies', 'fingerprint_metadata', 'cpes', 'fingerprint_vendor', 'fingerprint_raw'):
			self.assertNotIn(key, port.extra_data)
		self.assertEqual(port.extra_data['fingerprint_api_title'], 'Example API')
		self.assertEqual(port.extra_data['fingerprint_favicon_hash'], '-1538962035')
		self.assertEqual(port.extra_data['fingerprint_paths'], '/a, /b')
		techs = {(t.product, t.version): t for t in results if isinstance(t, Technology)}
		# 'Uvicorn' is the service's own product: reported once; 3.1.0 is the OpenAPI spec version
		self.assertEqual(sorted(techs), [('Python', None), ('nginx', '1.25.5'), ('openapi', None), ('uvicorn', None)])
		self.assertEqual(techs[('uvicorn', None)].extra_data, {})  # the Python CPE is not the server's
		self.assertEqual(techs[('Python', None)].extra_data, {'cpe': ['cpe:2.3:a:python:python:*:*:*:*:*:*:*:*']})
		self.assertEqual(techs[('Python', None)].vendor, 'python')
		self.assertTrue(all(t.match == 'fake.com:8081' for t in techs.values()))

	def test_nerva_ssh_version_from_banner(self):
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'ip': '192.0.2.10', 'port': 22, 'protocol': 'ssh', 'tls': True, 'metadata': {
			'banner': 'SSH-2.0-OpenSSH_10.6\r\n', 'algo': 'map[KexAlgos:curve25519-sha256]', 'host_key': 'AAAA',
			'host_key_type': 'ssh-ed25519',
		}}
		port, tech = list(nerva.on_json_loaded(task, item))
		self.assertEqual(port.service_name, 'OpenSSH/10.6')
		self.assertEqual((tech.version, port.extra_data['name']), ('10.6', 'ssh'))
		self.assertNotIn('algo', port.extra_data)
		self.assertNotIn('host_key', port.extra_data)
		self.assertEqual(port.extra_data['host_key_type'], 'ssh-ed25519')

	def test_nerva_security_findings_to_vulnerabilities(self):
		from secator.output_types import Port, Vulnerability
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'host': 'fake.com', 'ip': '192.0.2.10', 'port': 6379, 'protocol': 'redis', 'security_findings': [
			{
				'id': 'redis-no-auth', 'severity': 'medium', 'title': 'Redis Accessible Without Authentication',
				'description': 'Redis accessible without authentication', 'impact': 'Read, modify or delete data.',
				'recommendation': 'Enable authentication.', 'cvss': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
				'evidence': 'PING command succeeded without AUTH',
			},
			{'id': 'http-missing-csp', 'severity': 'low', 'title': 'Missing Content-Security-Policy'},  # hygiene: skipped
			{'id': 'telnet-cleartext', 'severity': 'low', 'title': 'Cleartext Telnet Service'},  # service fact: skipped
			{'id': 'unknown-new-check', 'severity': 'high', 'title': 'Unknown'},  # not allow-listed: skipped
		]}
		results = list(nerva.on_json_loaded(task, item))
		self.assertIsInstance(results[0], Port)
		vulns = [r for r in results if isinstance(r, Vulnerability)]
		self.assertEqual(len(vulns), 1)
		vuln = vulns[0]
		self.assertEqual(vuln.name, 'Redis Accessible Without Authentication')
		self.assertEqual((vuln.id, vuln.provider), ('redis-no-auth', 'nerva'))
		self.assertEqual((vuln.matched_at, vuln.ip), ('fake.com:6379', '192.0.2.10'))
		self.assertEqual((vuln.severity, vuln.confidence), ('medium', 'high'))
		self.assertEqual(vuln.cvss_vec, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N')
		self.assertEqual((vuln.impact, vuln.remediation), ('Read, modify or delete data.', 'Enable authentication.'))
		self.assertEqual(vuln.tags, ['redis', 'misconfiguration'])
		self.assertEqual(vuln.extra_data, {'evidence': 'PING command succeeded without AUTH'})

	def test_nerva_finding_without_evidence_or_title(self):
		from secator.output_types import Vulnerability
		from secator.tasks.nerva import nerva
		task = nerva.__new__(nerva)
		item = {'ip': '192.0.2.10', 'port': 22, 'protocol': 'ssh', 'security_findings': [
			{'id': 'ssh-password-auth', 'severity': 'low', 'description': 'Password authentication allowed'},
		]}
		vuln = [r for r in nerva.on_json_loaded(task, item) if isinstance(r, Vulnerability)][0]
		self.assertEqual((vuln.name, vuln.matched_at, vuln.severity), ('ssh-password-auth', '192.0.2.10:22', 'low'))
		self.assertEqual(vuln.extra_data, {})

	def test_nerva_default_logins_option(self):
		from secator.tasks.nerva import nerva
		self.assertIs(nerva.opts['default_logins']['default'], False)
		self.assertNotIn('misconfigs', nerva.opts)  # one option for the flag
		self.assertNotIn('--misconfigs', nerva('fake.com:22', dry_run=True, print_cmd=False).cmd)
		cmd = nerva('fake.com:22', default_logins=True, dry_run=True, print_cmd=False).cmd
		self.assertIn('--misconfigs', cmd)
		self.assertNotIn('default', cmd)

	def test_passive_output_maps_pin_low(self):
		from secator.definitions import CONFIDENCE
		from secator.output_types import Subdomain, Exploit, UserAccount
		from secator.tasks.subfinder import subfinder
		from secator.tasks.searchsploit import searchsploit
		from secator.tasks.maigret import maigret
		self.assertEqual(subfinder.output_map[Subdomain][CONFIDENCE]({}), 'low')
		self.assertEqual(searchsploit.output_map[Exploit][CONFIDENCE]({}), 'low')
		self.assertEqual(maigret.output_map[UserAccount][CONFIDENCE]({}), 'low')


class TestNucleiHangMonitor(unittest.TestCase):
	"""nuclei's hang-monitor self-kills the process (exit 1) when a goroutine looks stuck
	~60s. secator must surface that as a Warning and NOT fail the task (partial results kept)."""

	def _task(self):
		from secator.tasks.nuclei import nuclei
		t = nuclei.__new__(nuclei)
		t.ignore_return_code = False  # class default; on_line flips it only on a hang
		return t

	def test_normal_line_does_not_trip(self):
		from secator.tasks.nuclei import nuclei
		t = self._task()
		nuclei.on_line(t, '{"template-id":"x"}')
		self.assertFalse(t.ignore_return_code)
		self.assertEqual(list(nuclei.on_cmd_done(t)), [])

	def test_hang_line_suppresses_failure_and_warns(self):
		from secator.tasks.nuclei import nuclei
		from secator.output_types import Warning
		t = self._task()
		line = 'Detected hanging goroutine (count=5/5) = nuclei-stacktrace-abc.dump'
		self.assertEqual(nuclei.on_line(t, line), line)   # line passes through unchanged
		self.assertTrue(t.ignore_return_code)             # exit(1) no longer fails the task
		out = list(nuclei.on_cmd_done(t))
		self.assertEqual(len(out), 1)
		self.assertIsInstance(out[0], Warning)
		self.assertIn('hang-monitor', out[0].message)


class TestKatanaCrawlScope(unittest.TestCase):
	"""katana defaults to the registrable domain ('rdn'): crawling http://scanme.nmap.org followed links to
	nmap.org and svn.nmap.org (~1150 URLs off the target in a host scan). Crawls stay on the target host."""

	def _cmd(self, **opts):
		from secator.tasks.katana import katana
		return katana('http://scanme.nmap.org', print_cmd=False, sync=True, **opts).cmd

	def test_default_scope_is_target_host(self):
		cmd = self._cmd()
		self.assertIn('-field-scope fqdn', cmd)
		self.assertNotIn('-fs ', cmd)

	def test_scope_can_be_widened(self):
		self.assertIn('-field-scope rdn', self._cmd(field_scope='rdn'))
