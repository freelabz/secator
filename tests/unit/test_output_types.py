import unittest
from rich.text import Text
from secator.output_types import Vulnerability
from secator.output_types.error import Error
from secator.output_types.info import Info
from secator.output_types.warning import Warning
from secator.utils import rich_escape

# text that is not markup, or markup to show as is
NOT_MARKUP = [']', r'\]', '[/]', '[bold]', 'arr[0]', "[e.__cause__, e.__context__, getattr(e, 'reason', None)]"]


class TestOutputTypes(unittest.TestCase):
	def test_merge_with(self):
		vuln1 = Vulnerability(name='CVE-2025-53020', severity='high', confidence='high', matched_at='2025-01-01')
		vuln2 = Vulnerability(name='CVE-2025-53020', severity='medium', confidence='medium', matched_at='2025-01-02')
		vuln1.merge_with(vuln2)
		assert vuln1.severity == 'medium'
		assert vuln1.confidence == 'medium'
		assert vuln1.confidence_nb == 2
		assert vuln1.severity_nb == 2
		assert vuln1.matched_at == '2025-01-02'

	def test_merge_with_dict_and_list(self):
		vuln1 = Vulnerability(name='CVE-2025-53020', tags=['nmap'], extra_data={'data': ['nmap'], 'a': 1})
		vuln2 = Vulnerability(name='CVE-2025-53020', tags=['cve'], extra_data={'data': ['cve'], 'b': 2})
		vuln1.merge_with(vuln2)
		assert vuln1.tags == ['nmap', 'cve']
		assert vuln1.extra_data == {'data': ['cve'], 'a': 1, 'b': 2}
		assert vuln1.confidence == 'high'   # default flipped low->high (secator #1489)
		assert vuln1.confidence_nb == 1
		assert vuln1.severity == 'unknown'
		assert vuln1.severity_nb == 5

	def test_merge_with_default_value(self):
		vuln1 = Vulnerability(name='CVE-2025-53020', severity='high')
		vuln2 = Vulnerability(name='CVE-2025-53020')
		vuln1.merge_with(vuln2)
		assert vuln1.severity == 'unknown'
		assert vuln1.severity_nb == 5
		assert vuln1.name == 'CVE-2025-53020'

	def test_merge_with_exclude_fields(self):
		vuln1 = Vulnerability(name='CVE-2025-53020', severity='high')
		vuln2 = Vulnerability(name='CVE-2025-53020', severity='medium')
		vuln1.merge_with(vuln2, exclude_fields=['severity', 'severity_nb'])
		assert vuln1.severity == 'high'
		assert vuln1.severity_nb == 1
		assert vuln1.name == 'CVE-2025-53020'


class TestVulnerabilityStatus(unittest.TestCase):

	def test_status_defaults_to_empty(self):
		# status is a plain field: untouched vulns default to '' (rendered/treated
		# as NEW downstream), which lets dedup carry a prior status forward generically.
		vuln = Vulnerability(name='CVE-2025-53020')
		assert vuln.status == ''

	def test_status_value_preserved_as_is(self):
		# No coercion / uppercasing — treated like any other field.
		assert Vulnerability(name='CVE-2025-53020', status='ACKNOWLEDGED').status == 'ACKNOWLEDGED'
		assert Vulnerability(name='CVE-2025-53020', status='FIXED').status == 'FIXED'

	def test_status_does_not_affect_equality(self):
		# Same identity (name/id/matched_at) but different status must still be equal (dedup-safe).
		vuln1 = Vulnerability(name='CVE-2025-53020', id='CVE-2025-53020', matched_at='host:80', status='NEW')
		vuln2 = Vulnerability(name='CVE-2025-53020', id='CVE-2025-53020', matched_at='host:80', status='FIXED')
		assert vuln1 == vuln2
		assert vuln1._compare_key() == vuln2._compare_key()


class TestAiCallRecords(unittest.TestCase):

	def test_call_records_are_never_duplicates(self):
		from secator.hooks._dedup import compute_duplicate_updates
		from secator.output_types import Ai
		calls = [Ai(content='', ai_type=t, _uuid=str(i)) for i, t in enumerate(('usage', 'usage', 'response', 'response'))]
		updates = compute_duplicate_updates([], calls)
		assert len(updates) == 4
		assert all(not u['_context.workspace_duplicate'] and not u['_related'] for u in updates.values())
		prompts = [Ai(content='hi', ai_type='prompt', _uuid=str(i)) for i in range(2)]
		assert prompts[0]._compare_key() == prompts[1]._compare_key()  # other ai items are unchanged


class TestVulnerabilityRich(unittest.TestCase):

	CPES = ['cpe:/a:redhat:enterprise_linux:8::appstream'] * 2 + [
		'cpe:/a:redhat:enterprise_linux:9::appstream', 'cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*']

	def test_cpes_shows_matched_product_and_count(self):
		service = 'cpe:2.3:a:postgresql:postgresql:14.1:*:*:*:*:*:*:*'
		vuln = Vulnerability(name='CVE-2023-39417', extra_data={'service_name': service, 'cpes': self.CPES})
		rich_str = vuln.__rich__()
		assert 'cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*[/] +2 more]' in rich_str
		assert 'redhat' not in rich_str
		assert vuln.extra_data['cpes'] == self.CPES

	def test_cpes_matches_nmap_service_name(self):
		cpes = ['cpe:/a:redhat:enterprise_linux:8', 'cpe:/a:openbsd:openssh:8.2p1']
		vuln = Vulnerability(name='CVE-2023-38408', extra_data={'service_name': 'OpenSSH/8.2p1', 'cpes': cpes})
		assert 'cpe:/a:openbsd:openssh:8.2p1[/] +1 more]' in vuln.__rich__()

	def test_cpes_matches_queried_cpe(self):
		extra_data = {'service_name': 'PostgreSQL 14.1', 'cpe': ['cpe:2.3:a:postgresql:postgresql:14.1:*:*:*:*:*:*:*']}
		vuln = Vulnerability(name='CVE-2023-39417', extra_data={**extra_data, 'cpes': self.CPES})
		assert 'cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*[/] +2 more]' in vuln.__rich__()

	def test_cpes_falls_back_to_first(self):
		vuln = Vulnerability(name='CVE-2023-39417', extra_data={'cpes': self.CPES[:1]})
		assert 'cpe:/a:redhat:enterprise_linux:8::appstream[/]]' in vuln.__rich__()

	def test_empty_cpes_not_shown(self):
		assert 'cpes' not in Vulnerability(name='CVE-2023-39417', extra_data={'cpes': []}).__rich__()


class TestErrorRich(unittest.TestCase):

	def test_error_rich_with_node_id(self):
		err = Error(message='boom', _source='nmap', _context={'node_id': 'nmap_node_1'})
		rich_str = err.__rich__()
		assert 'nmap_node_1' in rich_str
		assert 'boom' in rich_str

	def test_error_rich_falls_back_to_source(self):
		err = Error(message='boom', _source='nmap', _context={})
		rich_str = err.__rich__()
		assert 'nmap' in rich_str
		assert 'boom' in rich_str

	def test_error_rich_no_source(self):
		err = Error(message='boom')
		rich_str = err.__rich__()
		assert 'boom' in rich_str
		assert '[dim]' not in rich_str

	def test_error_rich_node_id_takes_precedence_over_source(self):
		err = Error(message='boom', _source='nmap', _context={'node_id': 'workflow_node'})
		rich_str = err.__rich__()
		assert 'workflow_node' in rich_str
		assert 'nmap' not in rich_str

	def test_error_from_exception_message_literal(self):
		for text in NOT_MARKUP:
			err = Error.from_exception(ValueError(text))
			assert Text.from_markup(err.__rich__()).plain.startswith(f'[ERR] ValueError: {text}')


class TestWarningRich(unittest.TestCase):

	def test_warning_rich_with_node_id(self):
		warn = Warning(message='watch out', _source='httpx', _context={'node_id': 'httpx_node_2'})
		rich_str = warn.__rich__()
		assert 'httpx_node_2' in rich_str
		assert 'watch out' in rich_str

	def test_warning_rich_falls_back_to_source(self):
		warn = Warning(message='watch out', _source='httpx', _context={})
		rich_str = warn.__rich__()
		assert 'httpx' in rich_str
		assert 'watch out' in rich_str

	def test_warning_rich_no_source(self):
		warn = Warning(message='watch out')
		rich_str = warn.__rich__()
		assert 'watch out' in rich_str

	def test_warning_not_markup_rendered_literally(self):
		for text in [t for t in NOT_MARKUP if t != '[bold]']:   # '[bold]' is valid markup: applied
			warn = Warning(message=f'careful {text}', _source='ai')
			assert warn.message == f'careful {text}'
			assert Text.from_markup(warn.__rich__()).plain == f'[WRN] ai careful {text}'

	def test_warning_keeps_valid_markup(self):
		warn = Warning(message='[bold]careful[/] now')
		assert warn.message == 'careful now'
		assert Text.from_markup(warn.__rich__()).spans[-1].style == 'bold'

	def test_warning_renders_yellow_tag_and_message(self):
		# A warning reads yellow for both the WRN tag and the message (typical terminal look).
		warn = Warning(message='watch out')
		text = Text.from_markup(warn.__rich__())
		tag_span = text.spans[0]
		assert text.plain[tag_span.start:tag_span.end] == 'WRN'
		assert 'yellow' in str(tag_span.style)
		# the message span is also yellow
		msg_styles = [str(s.style) for s in text.spans if text.plain[s.start:s.end] == 'watch out']
		assert any('yellow' in s for s in msg_styles)

	def test_warning_trailing_backslash_no_leaked_close_tag(self):
		# A message ending in a backslash must not leak a literal '[/]' (the backslash would
		# escape the '[' of a trailing close tag): the style is left open to end-of-line.
		warn = Warning(message='regex ending ' + chr(92))
		plain = Text.from_markup(warn.__rich__()).plain
		assert '[/]' not in plain
		assert plain == '[WRN] regex ending ' + chr(92)


class TestInfoRich(unittest.TestCase):

	def test_info_renders_grey_tag_and_message(self):
		# An info line reads grey/dim for both the INF tag and the message.
		info = Info(message='Loaded 3 targets')
		text = Text.from_markup(info.__rich__())
		assert text.plain == '[INF] Loaded 3 targets'
		# every styled span is dim (grey); the old blue tag is gone
		styles = [str(s.style) for s in text.spans]
		assert styles and all('dim' in s for s in styles)
		assert not any('blue' in s for s in styles)

	def test_info_trailing_backslash_no_leaked_close_tag(self):
		# A message ending in a backslash must not leak a literal '[/]': the style is left
		# open to end-of-line rather than closed with a trailing tag the backslash escapes.
		info = Info(message='drive D:' + chr(92))
		plain = Text.from_markup(info.__rich__()).plain
		assert '[/]' not in plain
		assert plain == '[INF] drive D:' + chr(92)

	def test_info_not_markup_rendered_literally(self):
		# A message that is not valid markup (a stray '[/]' or an unknown style) is shown
		# literally rather than swallowed by the surrounding [dim] style or crashing render.
		for text in [t for t in NOT_MARKUP if t != '[bold]']:   # '[bold]' is valid markup: applied
			info = Info(message=f'got {text}')
			assert info.message == f'got {text}'   # the stored message is never mutated
			assert Text.from_markup(info.__rich__()).plain == f'[INF] got {text}'

	def test_info_keeps_valid_markup(self):
		info = Info(message='[bold]careful[/] now')
		text = Text.from_markup(info.__rich__())
		assert text.plain == '[INF] careful now'
		assert any('bold' in str(s.style) for s in text.spans)


class TestRichEscape(unittest.TestCase):

	def test_escaped_text_renders_as_input(self):
		for text in NOT_MARKUP + ['a [/] b'] + ['trailing ' + '\\' * n for n in (1, 2, 3)]:
			assert Text.from_markup(f'[dim]{rich_escape(text)}[/]').plain == text


class TestFindingVerdictFields(unittest.TestCase):
	"""Every finding type carries the cleanup verdict fields (is_false_positive,
	confidence, confidence_nb) uniformly; non-finding types do not. `ai` (the
	conversation/action transcript) is intentionally excluded."""

	VERDICT = ('is_false_positive', 'confidence', 'confidence_nb')

	def _required_kwargs(self, cls):
		from dataclasses import fields, MISSING
		return {f.name: 'x' for f in fields(cls)
		        if f.default is MISSING and f.default_factory is MISSING and not f.name.startswith('_')}

	def test_all_finding_types_expose_verdict_fields(self):
		from secator.output_types import FINDING_TYPES
		for cls in FINDING_TYPES:
			if cls.get_name() == 'ai':
				continue
			fs = set(cls.__dataclass_fields__)
			for v in self.VERDICT:
				self.assertIn(v, fs, f'{cls.get_name()} missing {v}')

	def test_non_finding_types_do_not_gain_verdict_fields(self):
		from secator.output_types import EXECUTION_TYPES, STAT_TYPES
		for cls in EXECUTION_TYPES + STAT_TYPES:
			fs = set(cls.__dataclass_fields__)
			for v in self.VERDICT:
				self.assertNotIn(v, fs, f'{cls.get_name()} should not carry {v}')

	def test_confidence_nb_is_derived_uniformly(self):
		from secator.output_types import FINDING_TYPES
		expected = {'high': 1, 'medium': 2, 'low': 3}
		for cls in FINDING_TYPES:
			if cls.get_name() == 'ai':
				continue
			for conf, nb in expected.items():
				obj = cls(**self._required_kwargs(cls), confidence=conf)
				self.assertEqual(obj.confidence_nb, nb, f'{cls.get_name()} confidence={conf}')

	def test_verdict_fields_round_trip_todict(self):
		from secator.output_types import FINDING_TYPES
		for cls in FINDING_TYPES:
			if cls.get_name() == 'ai':
				continue
			obj = cls(**self._required_kwargs(cls), confidence='medium', is_false_positive=True)
			d = obj.toDict()
			for v in self.VERDICT:
				self.assertIn(v, d, f'{cls.get_name()} toDict missing {v}')
			self.assertTrue(d['is_false_positive'])
			self.assertEqual(cls.load(d).confidence_nb, 2)

	def test_validate_fields_accepts_verdict_on_previously_fieldless_types(self):
		# certificate + technology gained the fields -> update_finding can now set them.
		from secator.output_types import Certificate, Technology
		for cls in (Certificate, Technology):
			errs = cls.validate_fields({'is_false_positive': True, 'confidence': 'low'})
			self.assertEqual(errs, [], f'{cls.get_name()}: {errs}')
			bad = cls.validate_fields({'is_false_positive': 'nope'})
			self.assertTrue(bad)  # wrong type still rejected

	def test_all_finding_types_default_confidence_high(self):
		# #1489: every finding type that carries `confidence` now defaults 'high' (nb=1).
		from secator.output_types import FINDING_TYPES
		for cls in FINDING_TYPES:
			if cls.get_name() == 'ai' or 'confidence' not in cls.__dataclass_fields__:
				continue
			obj = cls(**self._required_kwargs(cls))
			self.assertEqual(obj.confidence, 'high', cls.get_name())
			self.assertEqual(obj.confidence_nb, 1, cls.get_name())

	def test_explicit_low_confidence_survives_default_flip(self):
		# The migration principle: a task/provider that deliberately pins confidence='low'
		# (e.g. nmap vulscan, the circl CVE provider) still yields 'low' (nb=3), unaffected
		# by the 'high' type default.
		from secator.output_types import Vulnerability
		v = Vulnerability(name='x', confidence='low')
		self.assertEqual(v.confidence, 'low')
		self.assertEqual(v.confidence_nb, 3)


class TestUrlIsRoot(unittest.TestCase):

	def test_root_urls(self):
		from secator.output_types import Url
		for url in [
			'http://example.com',
			'https://example.com/',
			'https://example.com:8443/',
			'http://example.com:8080',
			'http://127.0.0.1:8000/',
		]:
			self.assertTrue(Url(url).is_root, url)

	def test_non_root_urls(self):
		from secator.output_types import Url
		for url in [
			'https://example.com/login',
			'https://example.com:8443/api/',
			'http://example.com:8080/?q=1',
			'http://example.com/#top',
		]:
			self.assertFalse(Url(url).is_root, url)


class TestTagRich(unittest.TestCase):

	def test_none_value_renders_without_type_error(self):
		from rich.text import Text
		from secator.output_types import Tag
		tag = Tag(name='missing-value', value=None, match='https://example.com')
		markup = tag.__rich__()
		plain = Text.from_markup(markup).plain
		self.assertIn('missing-value', plain)
		self.assertIn('https://example.com', plain)
		self.assertNotIn('None', plain)

	def test_none_value_and_none_match_renders_cleanly(self):
		from rich.text import Text
		from secator.output_types import Tag
		tag = Tag(name='empty-tag', value=None, match=None)
		plain = Text.from_markup(tag.__rich__()).plain
		self.assertIn('empty-tag', plain)
		self.assertNotIn('found @', plain)

	def test_short_and_long_values(self):
		from secator.output_types import Tag
		short_tag = Tag(name='aws-key', value='AKIA123', match='http://a.com', category='secret')
		self.assertIn('AKIA123', short_tag.__rich__())
		self.assertIn('found @', short_tag.__rich__())

		long_val = 'x' * 120
		long_tag = Tag(name='whois', value=long_val, match='example.com')
		self.assertIn('value', long_tag.__rich__())
		self.assertIn(long_val, long_tag.__rich__())


class TestCertificateExtraData(unittest.TestCase):

	def test_load_without_extra_data(self):
		from secator.output_types import Certificate
		cert = Certificate.load({'_type': 'certificate', 'host': 'example.com', 'fingerprint_sha256': 'ab' * 32})
		self.assertEqual(cert.extra_data, {})
		self.assertEqual(cert.toDict()['extra_data'], {})

	def test_load_with_extra_data_round_trip(self):
		from secator.output_types import Certificate
		extra = {'tls_version': 'tls13', 'cipher': 'TLS_AES_128_GCM_SHA256'}
		cert = Certificate(host='example.com', fingerprint_sha256='ab' * 32, extra_data=extra)
		loaded = Certificate.load(cert.toDict())
		self.assertEqual(loaded.extra_data, extra)
		self.assertEqual(loaded, cert)
		self.assertEqual(Certificate.load({**cert.toDict(), 'extra_data': {}}), cert)  # not part of identity

	def test_rich_shows_extra_data(self):
		from secator.output_types import Certificate
		cert = Certificate(host='example.com', extra_data={'tls_version': 'tls13'})
		plain = Text.from_markup(cert.__rich__()).plain
		self.assertIn('tls_version: tls13', plain)
		bare = Text.from_markup(Certificate(host='example.com').__rich__()).plain
		self.assertNotIn('tls_version', bare)

	def test_httpx_puts_tls_handshake_in_extra_data(self):
		from types import SimpleNamespace
		from secator.output_types import Certificate
		from secator.tasks.httpx import httpx
		fake = SimpleNamespace(
			_preprocess_url=lambda item: {'url': item['url']},
			_techs={},
			add_result=lambda *a, **kw: None,
			_create_subdomain_from_tls_cert=lambda *a: iter(()),
		)
		item = {
			'url': 'https://example.com',
			'tls': {'host': 'example.com', 'tls_version': 'tls13', 'cipher': 'TLS_AES_128_GCM_SHA256', 'jarm_hash': ''},
		}
		certs = [r for r in httpx.on_json_loaded(fake, item) if isinstance(r, Certificate)]
		self.assertEqual(len(certs), 1)
		self.assertEqual(certs[0].extra_data, {'tls_version': 'tls13', 'cipher': 'TLS_AES_128_GCM_SHA256'})


class TestNamesAreNotMarkup(unittest.TestCase):

	def test_bracketed_names_print_as_written(self):
		"""A name holding brackets or a trailing backslash prints literally, and the line keeps its styles."""
		from secator.output_types import Exploit
		for name in ('Server [/ecp] token leak', 'Server [bold] x', 'a [/] b', 'ends with \\'):
			for item in (Vulnerability(name=name, id='CVE-2026-0001', matched_at='https://app.example.com', severity='critical'),
			             Exploit(name=name, provider='p', id='E-1', matched_at='https://app.example.com')):
				text = Text.from_markup(item.__rich__())
				self.assertIn(name, text.plain)
				self.assertIn('bold red', [span.style for span in text.spans])
