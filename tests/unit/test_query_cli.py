"""Unit tests for the `secator query` command and its dispatch helpers."""

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner

WS = 'query_ws'
CRIT = {
	'_type': 'vulnerability', 'name': 'SQLi', 'severity': 'critical',
	'matched_at': 'http://x/login', 'is_false_positive': False,
	'_context': {'workspace_id': WS, 'workspace_duplicate': False},
}
MED = {
	'_type': 'vulnerability', 'name': 'XSS', 'severity': 'medium',
	'matched_at': 'http://x/search', 'is_false_positive': False,
	'_context': {'workspace_id': WS, 'workspace_duplicate': False},
}


class TestLooksLikeQueryExpr(unittest.TestCase):

	def _check(self, value):
		from secator.cli import _looks_like_query_expr
		return _looks_like_query_expr(value)

	def test_expressions_are_detected(self):
		exprs = [
			"vulnerability.severity == 'high'",
			"vulnerability.severity_nb < 2",
			"port.port > 1000",
			"vulnerability.name ~= 'SQL'",
			"a == 1 && b == 2",
			"a == 1 || b == 2",
			"vulnerability.severity == 'high' and vulnerability.confidence == 'high'",
			"severity in ['high', 'critical']",
			"extra_data.published",
			# bare output type names
			"url",
			"vulnerability",
			"domain",
			"port",
			# search terms
			"severity:high",
			"-severity:info nginx",
			"port:>1000",
			'name:"admin panel"',
			'response_headers.Server:nginx',
			'url:https://example.com',
		]
		for expr in exprs:
			with self.subTest(expr=expr):
				self.assertTrue(self._check(expr))

	def test_natural_language_is_not_detected(self):
		phrases = [
			"Analyze my workspace data",
			"critical_vulns",
			"show me the most exploitable hosts",
			# Plain English containing 'in'/'and'/'or' must not be read as a query expression.
			"What's in my workspace ?",
			"subdomains and ips",
			"show me urls or vulnerabilities",
			"note: summarize the findings",
			"what ports are open on https://example.com",
			"is example.com:8080 vulnerable?",
			"",
		]
		for phrase in phrases:
			with self.subTest(phrase=phrase):
				self.assertFalse(self._check(phrase))


class TestRunAiChat(unittest.TestCase):

	def test_run_ai_chat_invokes_ai_task_command(self):
		from secator.cli import cli

		runner = CliRunner()
		# Patch the registered `ai` task command's callback so no LLM runs.
		ai_cmd = cli.commands['task'].commands['ai']
		with mock.patch.object(ai_cmd, 'callback') as mock_cb:
			result = runner.invoke(cli, ['query', '-ws', 'myws', 'Analyze my workspace data'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		mock_cb.assert_called_once()
		_, kwargs = mock_cb.call_args
		self.assertEqual(kwargs.get('prompt'), 'Analyze my workspace data')
		self.assertEqual(kwargs.get('mode'), 'chat')
		self.assertEqual(kwargs.get('workspace'), 'myws')


class TestQueryDispatch(unittest.TestCase):

	def setUp(self):
		self.cli_runner = CliRunner()
		self.temp_dir = tempfile.mkdtemp()
		task_dir = Path(self.temp_dir) / WS / 'tasks' / '1'
		task_dir.mkdir(parents=True)
		with open(task_dir / 'report.json', 'w') as f:
			json.dump({'info': {'name': 't'}, 'results': {'vulnerability': [CRIT.copy(), MED.copy()]}}, f)

	def tearDown(self):
		shutil.rmtree(self.temp_dir)

	def _invoke(self, args):
		from secator.cli import cli
		captured = {}

		def capture_send(report_self):
			captured['results'] = report_self.data['results']

		with mock.patch('secator.query.json.CONFIG') as mock_cfg, \
			mock.patch('secator.report.Report.send', capture_send):
			mock_cfg.dirs.reports = Path(self.temp_dir)
			result = self.cli_runner.invoke(cli, args)
		return result, captured

	def test_named_query(self):
		from secator.config import CONFIG
		with mock.patch.dict(CONFIG.queries, {'crit': "vulnerability.severity == 'critical'"}, clear=False):
			result, captured = self._invoke(['query', 'crit', '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		vulns = captured.get('results', {}).get('vulnerability', [])
		self.assertEqual(sorted(v['name'] for v in vulns), ['SQLi'])

	def test_raw_expression(self):
		result, captured = self._invoke(
			['query', "vulnerability.severity == 'medium'", '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		vulns = captured.get('results', {}).get('vulnerability', [])
		self.assertEqual(sorted(v['name'] for v in vulns), ['XSS'])

	def test_search_terms(self):
		result, captured = self._invoke(['query', 'type:vulnerability sev:med', '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		vulns = captured.get('results', {}).get('vulnerability', [])
		self.assertEqual(sorted(v['name'] for v in vulns), ['XSS'])

	def test_search_syntax_error_is_reported(self):
		result, captured = self._invoke(['query', 'sevrity:high', '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		output = re.sub(r'\x1b\[[0-9;]*m', '', result.output)  # colors on a terminal
		self.assertIn('Did you mean "severity"?', output)
		self.assertNotIn('results', captured)

	def test_empty_arg_with_report_filter(self):
		"""secator q -rf tasks/1 should return all results without requiring an ARG."""
		result, captured = self._invoke(['query', '-rf', 'tasks/1', '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		vulns = captured.get('results', {}).get('vulnerability', [])
		self.assertEqual(sorted(v['name'] for v in vulns), ['SQLi', 'XSS'])

	def test_empty_arg_with_workspace(self):
		"""secator q -ws myws should return all results for the workspace without requiring an ARG."""
		result, captured = self._invoke(['query', '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		vulns = captured.get('results', {}).get('vulnerability', [])
		self.assertEqual(sorted(v['name'] for v in vulns), ['SQLi', 'XSS'])

	def test_empty_arg_no_filter_shows_all(self):
		"""bare secator q (no args) should succeed and return the current workspace's results."""
		from secator.config import CONFIG
		# bare `secator q` (no -ws) reads the CURRENT workspace; point current at the
		# seeded workspace so the test doesn't depend on the dev/CI-configured one.
		with mock.patch.object(CONFIG.workspaces, 'current', WS):
			result, captured = self._invoke(['query', '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		vulns = captured.get('results', {}).get('vulnerability', [])
		self.assertEqual(sorted(v['name'] for v in vulns), ['SQLi', 'XSS'])


class TestShowAll(unittest.TestCase):
	"""Tests for the --show-all flag on `secator q`."""

	def setUp(self):
		self.cli_runner = CliRunner()
		self.temp_dir = tempfile.mkdtemp()
		task_dir = Path(self.temp_dir) / WS / 'tasks' / '1'
		task_dir.mkdir(parents=True)
		rich_vuln = {
			'_type': 'vulnerability',
			'name': 'Log4Shell',
			'severity': 'critical',
			'matched_at': 'https://victim.example/api',
			'epss_score': 0.975,
			'description': 'Remote code execution via JNDI lookup in log4j2.',
			'remediation': 'Upgrade log4j2 to 2.17.1 or later.',
			'impact': 'Full system compromise.',
			'poc': 'https://github.com/example/log4shell-poc',
			'is_false_positive': False,
			'_context': {'workspace_id': WS, 'workspace_duplicate': False},
		}
		with open(task_dir / 'report.json', 'w') as f:
			import json as _json
			_json.dump({'info': {'name': 't'}, 'results': {'vulnerability': [rich_vuln]}}, f)

	def tearDown(self):
		shutil.rmtree(self.temp_dir)

	def _invoke(self, args):
		from secator.cli import cli
		captured = {}

		def capture_send(report_self):
			captured['results'] = report_self.data['results']
			captured['show_all'] = report_self.show_all

		with mock.patch('secator.query.json.CONFIG') as mock_cfg, \
			mock.patch('secator.report.Report.send', capture_send):
			mock_cfg.dirs.reports = Path(self.temp_dir)
			result = self.cli_runner.invoke(cli, args)
		return result, captured

	def test_show_all_flag_sets_report_attribute(self):
		"""--show-all is forwarded to the Report instance as show_all=True."""
		result, captured = self._invoke(
			['query', 'vulnerability', '-ws', WS, '--driver', 'local', '--show-all'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		self.assertTrue(captured.get('show_all'), 'report.show_all must be True when --show-all is passed')

	def test_default_show_all_is_false(self):
		"""Without --show-all, report.show_all defaults to False."""
		result, captured = self._invoke(
			['query', 'vulnerability', '-ws', WS, '--driver', 'local'])
		self.assertIsNone(result.exception, str(result.exception))
		self.assertEqual(result.exit_code, 0)
		self.assertFalse(captured.get('show_all', False), 'report.show_all must be False by default')

	def test_console_exporter_prints_extra_fields(self):
		"""ConsoleExporter prints epss_score/description/remediation/impact/poc with show_all=True."""
		from secator.exporters.console import ConsoleExporter
		from secator.output_types import Vulnerability
		from unittest.mock import patch, MagicMock

		vuln = Vulnerability(
			name='Log4Shell', severity='critical',
			matched_at='https://victim.example/api',
			epss_score=0.975, description='RCE via JNDI.',
			remediation='Upgrade log4j2.', impact='Full compromise.',
			poc='https://example.com/poc',
		)
		report = MagicMock()
		report.show_all = True
		report.data = {'results': {'vulnerability': [vuln]}}

		printed_lines = []
		with patch('secator.exporters.console.console_stdout') as mock_console:
			mock_console.print.side_effect = lambda *a, **kw: printed_lines.append(' '.join(str(x) for x in a))
			ConsoleExporter(report).send()

		joined = '\n'.join(printed_lines)
		self.assertIn('Epss Score', joined)
		self.assertIn('0.975', joined)
		self.assertIn('Description', joined)
		self.assertIn('RCE via JNDI', joined)
		self.assertIn('Remediation', joined)
		self.assertIn('Impact', joined)
		self.assertIn('Poc', joined)

	def test_console_exporter_omits_extra_fields_when_not_show_all(self):
		"""ConsoleExporter does NOT print extra fields when show_all is False."""
		from secator.exporters.console import ConsoleExporter
		from secator.output_types import Vulnerability
		from unittest.mock import patch, MagicMock

		vuln = Vulnerability(
			name='Log4Shell', severity='critical',
			matched_at='https://victim.example/api',
			epss_score=0.975, description='RCE via JNDI.',
			remediation='Upgrade log4j2.', impact='Full compromise.',
			poc='https://example.com/poc',
		)
		report = MagicMock()
		report.show_all = False
		report.data = {'results': {'vulnerability': [vuln]}}

		printed_lines = []
		with patch('secator.exporters.console.console_stdout') as mock_console:
			mock_console.print.side_effect = lambda *a, **kw: printed_lines.append(' '.join(str(x) for x in a))
			ConsoleExporter(report).send()

		joined = '\n'.join(printed_lines)
		self.assertNotIn('Epss Score', joined)
		self.assertNotIn('Description', joined)

	def test_table_exporter_adds_extra_columns_with_show_all(self):
		"""TableExporter appends extra vulnerability columns when show_all=True."""
		from secator.exporters.table import TableExporter, _VULN_SHOW_ALL_FIELDS
		from secator.output_types import Vulnerability
		from unittest.mock import patch, MagicMock

		vuln = Vulnerability(
			name='Log4Shell', severity='critical',
			matched_at='https://victim.example/api',
			epss_score=0.975, description='RCE via JNDI.',
			remediation='Upgrade log4j2.', impact='Full compromise.',
			poc='https://example.com/poc',
		)
		report = MagicMock()
		report.show_all = True
		report.title = ''
		report.data = {'results': {'vulnerability': [vuln]}}

		captured_fields = {}

		def fake_build_table(items, output_fields=None, sort_by=None):
			captured_fields['output_fields'] = list(output_fields or [])
			from rich.table import Table
			return Table()

		with patch('secator.exporters.table.build_table', fake_build_table), \
			patch('secator.exporters.table.console'):
			TableExporter(report).send()

		for f in _VULN_SHOW_ALL_FIELDS:
			self.assertIn(f, captured_fields.get('output_fields', []),
				f'{f!r} should be in table columns when --show-all is active')


class TestShowAllFormatters(unittest.TestCase):
	"""The --show-all table columns must render finding text literally (escaped)
	and show a blank cell for a zero EPSS score (CodeRabbit #1510)."""

	def test_epss_score_blank_when_zero(self):
		from secator.rich import FORMATTERS
		self.assertEqual(FORMATTERS['epss_score'](0.0), '')
		self.assertEqual(FORMATTERS['epss_score'](0.42), '0.42')

	def test_free_text_fields_escape_markup(self):
		from secator.rich import FORMATTERS
		for field_name in ('description', 'remediation', 'impact', 'poc'):
			self.assertEqual(FORMATTERS[field_name](''), '')
			out = FORMATTERS[field_name]('bad [/] tag [red]x')
			# Brackets are backslash-escaped so Rich renders them literally.
			self.assertIn(r'\[/]', out)
			self.assertIn(r'\[red]', out)
