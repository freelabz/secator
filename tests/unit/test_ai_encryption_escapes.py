"""SensitiveDataEncryptor finds values next to backslash escapes of serialized (JSON) text.

Tool results are serialized before they are encrypted, so a newline in a command's output
reaches the encryptor as the two characters ``\\n``. Its ``n`` must not hide the value after it.
"""
import json
import unittest

from secator.ai.encryption import SensitiveDataEncryptor


class TestEncryptAfterEscapes(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def _check(self, raw, value, pii_type):
		"""Serialize ``raw`` like a tool result, encrypt it, and check ``value`` is masked."""
		text = json.dumps({"content": raw})
		out = self.enc.encrypt(text, serialized=True)
		self.assertNotIn(value, out)
		self.assertIn(self.enc._hash_value(value, pii_type), out)
		self.assertEqual(self.enc.decrypt(out), text)
		return out

	def test_ipv4_after_newline_repeated(self):
		# Multi-line command output: the same IP on every line, each after an escaped newline.
		ph = self.enc._hash_value("203.0.113.10", "ipv4")
		raw = "203.0.113.10     a.example.com\n---\n203.0.113.10     b.example.com\n---\n203.0.113.10  c"
		out = self.enc.encrypt(json.dumps({"content": raw}))
		self.assertNotIn("203.0.113.10", out)
		self.assertEqual(out.count(ph), 3)
		self.assertEqual(json.loads(self.enc.decrypt(out))["content"], raw)

	def test_every_escape_before_value(self):
		values = [
			("203.0.113.10", "ipv4"),
			("2001:db8::10", "ipv6"),
			("api.example.com", "host"),
			("alice@example.com", "email"),
		]
		for esc in ("\n", "\r", "\t", "\b", "\f", "\u00e9", "\\"):
			for value, pii_type in values:
				with self.subTest(escape=repr(esc), value=value):
					out = self._check(f"x{esc}{value}{esc}{value}", value, pii_type)
					# The escape's letter is never glued to the value: one placeholder per value.
					self.assertEqual(len(set(self.enc.pii_map.values()) - {v for v, _ in values}), 0, out)

	def test_secrets_after_newline(self):
		token = "ghp_" + "A" * 36
		self._check(f"ok\n{token}", token, "secret")
		self._check("ok\npassword=hunter2xyz", "hunter2xyz", "password")
		self._check("ok\nAuthorization: Bearer opaque-value-1", "opaque-value-1", "secret")
		self._check("\u00e9password=hunter2xyz", "hunter2xyz", "password")
		# A token whose prefix starts with an escape letter, after a newline or a raw backslash.
		npm = "npm_" + "B" * 36
		self._check(f"ok\n{npm}", npm, "secret")
		self.assertNotIn(npm, self.enc.encrypt(f"C:\\{npm}"))

	def test_values_in_escaped_quotes(self):
		# JSON inside a serialized tool result: its quotes reach the encryptor as \"...\".
		self._check('{"password": "hunter2 xyz"}', "hunter2 xyz", "password")
		self._check('PASS="s3cr3t-value"; password="s3cr3t-value"', "s3cr3t-value", "password")
		self._check('curl -H "Authorization: Bearer opaque-value-2" x', "opaque-value-2", "secret")
		self._check('{"Authorization": "Bearer opaque-value-3"}', "opaque-value-3", "secret")

	def test_escaped_backslash_then_letter(self):
		# ``\\n`` is a backslash followed by the letter n, not a newline: the n is the host's.
		self.enc.encrypt(json.dumps({"content": "C:\\napi.example.com"}))
		self.assertEqual(list(self.enc.pii_map.values()), ["napi.example.com"])

	def test_ipv4_after_underscore(self):
		self._check("ip_203.0.113.10", "203.0.113.10", "ipv4")
		self._check("203.0.113.10_x", "203.0.113.10", "ipv4")
		# A letter still makes it part of a word, like a version string.
		self.assertEqual(self.enc.encrypt("release v1.2.3.4"), "release v1.2.3.4")

	def test_escapes_inside_secret_values_kept(self):
		# Escapes inside a secret are part of it, serialized or raw.
		self._check('{"password": "abc\ndef"}', "abc\\ndef", "password")
		self._check("password=p\u00e4ssw\u00f6rd1 next", "p\\u00e4ssw\\u00f6rd1", "password")
		for raw, secret in (("password=abc\\tdef", "abc\\tdef"), ('password="abc\\ndef"', "abc\\ndef")):
			with self.subTest(raw=raw):
				out = self.enc.encrypt(raw)
				self.assertEqual(out, raw.replace(secret, self.enc._hash_value(secret, "password")))

	def test_unquoted_secret_ends_at_line_break(self):
		# A serialized newline ends an unquoted value: the next line is not part of the secret.
		for raw in ("password=hunter2xyz\nnext line", "secret_key: hunter2xyz\r\nnext", "password=hunter2xyz\n[x]"):
			with self.subTest(raw=raw):
				out = self._check(raw, "hunter2xyz", "password" if raw.startswith("password") else "secret")
				self.assertIn("\\n", out)
		# ``\\n`` is a backslash then the letter n: it stays inside the value.
		self._check("password=ab\\ncd next", "ab\\\\ncd", "password")
		# ... also when it opens the value: the leading pair is one escape, not a line break.
		for raw, kind in (("password=\\nS3cur3Value", "password"), ("password=\\rS3cur3Value", "password"),
		                  ("api_key: \\nS3cur3Value", "secret")):
			with self.subTest(raw=raw):
				self._check(raw, "\\\\" + raw[-12:], kind)

	def test_raw_text_keeps_a_backslash_n_inside_the_value(self):
		# Text that is not serialized (a user message): a backslash then n is part of the secret.
		for raw, secret, kind in (("password=\\nS3cur3Value", "\\nS3cur3Value", "password"),
		                          ("api_key: ab\\ncd", "ab\\ncd", "secret")):
			with self.subTest(raw=raw):
				self.assertEqual(self.enc.encrypt(raw), raw.replace(secret, self.enc._hash_value(secret, kind)))

	def test_escaped_quote_inside_escaped_quotes(self):
		# JSON in JSON: an escaped quote inside the value is ``\\\\\\"`` and does not close it.
		inner = json.dumps({"password": 'ab"cd xyz'})
		self._check(inner, 'ab\\\\\\"cd xyz', "password")


if __name__ == "__main__":
	unittest.main()
