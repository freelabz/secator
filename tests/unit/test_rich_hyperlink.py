import os
import unittest
from unittest import mock

from secator import rich as secator_rich
from secator.output_types import Exploit, Vulnerability
from secator.rich import hyperlink, supports_hyperlinks

URL = 'https://example.com/advisory/1'
HYPERLINK_ENV = (
	'SECATOR_FORCE_HYPERLINKS', 'FORCE_HYPERLINK', 'SECATOR_NO_HYPERLINKS', 'NO_HYPERLINK',
	'WT_SESSION', 'KITTY_WINDOW_ID', 'DOMTERM', 'TERM_PROGRAM', 'VTE_VERSION',
)


def clean_env(**extra):
	env = {k: v for k, v in os.environ.items() if k not in HYPERLINK_ENV}
	env.update(extra)
	return mock.patch.dict(os.environ, env, clear=True)


def terminal(is_terminal):
	return mock.patch.object(
		type(secator_rich.console), 'is_terminal', new_callable=mock.PropertyMock, return_value=is_terminal)


class TestSupportsHyperlinks(unittest.TestCase):

	def test_force_on_and_off(self):
		with terminal(False), clean_env(SECATOR_FORCE_HYPERLINKS='1'):
			self.assertTrue(supports_hyperlinks())
		with terminal(True), clean_env(SECATOR_FORCE_HYPERLINKS='0', TERM_PROGRAM='WezTerm'):
			self.assertFalse(supports_hyperlinks())
		with terminal(False), clean_env(FORCE_HYPERLINK='true'):
			self.assertTrue(supports_hyperlinks())

	def test_opt_out(self):
		with terminal(True), clean_env(SECATOR_NO_HYPERLINKS='1', TERM_PROGRAM='WezTerm'):
			self.assertFalse(supports_hyperlinks())
		with terminal(True), clean_env(NO_HYPERLINK='1', WT_SESSION='x'):
			self.assertFalse(supports_hyperlinks())

	def test_not_a_terminal(self):
		with terminal(False), clean_env(TERM_PROGRAM='WezTerm'):
			self.assertFalse(supports_hyperlinks())

	def test_stdout_piped(self):
		# stderr is a hyperlink terminal but stdout is redirected: the URL must stay visible
		stdout = mock.Mock(is_terminal=False)
		with terminal(True), mock.patch.object(secator_rich, 'console_stdout', stdout), clean_env(TERM_PROGRAM='WezTerm'):
			self.assertFalse(supports_hyperlinks())
			self.assertEqual(hyperlink(URL, label='x'), URL)

	def test_known_terminals(self):
		for env in (
			{'WT_SESSION': 'x'},
			{'KITTY_WINDOW_ID': '1'},
			{'TERM_PROGRAM': 'iTerm.app'},
			{'TERM_PROGRAM': 'vscode'},
			{'VTE_VERSION': '7600'},
		):
			with self.subTest(env=env), terminal(True), clean_env(**env):
				self.assertTrue(supports_hyperlinks())

	def test_unknown_terminals(self):
		for env in ({}, {'TERM_PROGRAM': 'Apple_Terminal'}, {'VTE_VERSION': '4205'}, {'VTE_VERSION': 'abc'}):
			with self.subTest(env=env), terminal(True), clean_env(**env):
				self.assertFalse(supports_hyperlinks())


class TestHyperlink(unittest.TestCase):

	def test_empty(self):
		self.assertEqual(hyperlink(''), '')
		self.assertEqual(hyperlink(None), '')

	def test_supported(self):
		with clean_env(SECATOR_FORCE_HYPERLINKS='1'):
			self.assertEqual(hyperlink(URL, 'x'), f'[link={URL}]x[/link]')
			self.assertEqual(hyperlink(URL), f'[link={URL}]{URL}[/link]')

	def test_fallback_to_url(self):
		with clean_env(SECATOR_FORCE_HYPERLINKS='0'):
			self.assertEqual(hyperlink(URL, 'x'), URL)


class TestReferenceRendering(unittest.TestCase):

	def test_vulnerability_reference(self):
		vuln = Vulnerability(name='Test vuln', id='TEST-1', reference=URL, matched_at='example.com')
		with clean_env(SECATOR_FORCE_HYPERLINKS='0'):
			rendered = vuln.__rich__()
			self.assertIn(URL, rendered)
			self.assertNotIn('[link=', rendered)
		with clean_env(SECATOR_FORCE_HYPERLINKS='1'):
			self.assertIn(f'[link={URL}]🡕[/link]', vuln.__rich__())

	def test_exploit_reference(self):
		exploit = Exploit(name='Test exploit', provider='test', id='EXP-1', reference=URL)
		with clean_env(SECATOR_FORCE_HYPERLINKS='0'):
			rendered = exploit.__rich__()
			self.assertIn(URL, rendered)
			self.assertNotIn('[link=', rendered)
		with clean_env(SECATOR_FORCE_HYPERLINKS='1'):
			self.assertIn(f'[link={URL}]🡕[/link]', exploit.__rich__())
