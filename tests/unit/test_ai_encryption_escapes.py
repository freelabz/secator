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
		out = self.enc.encrypt(text)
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

	def test_values_in_escaped_quotes(self):
		# JSON inside a serialized tool result: its quotes reach the encryptor as \"...\".
		self._check('{"password": "hunter2 xyz"}', "hunter2 xyz", "password")
		self._check('PASS="s3cr3t-value"; password="s3cr3t-value"', "s3cr3t-value", "password")
		self._check('curl -H "Authorization: Bearer opaque-value-2" x', "opaque-value-2", "secret")

	def test_escaped_backslash_then_letter(self):
		# ``\\n`` is a backslash followed by the letter n, not a newline: the n stays readable.
		out = self._check("C:\\n203.0.113.10", "203.0.113.10", "ipv4")
		self.assertIn("\\\\n[IPV4:", out)

	def test_ipv4_after_letter_or_underscore(self):
		for raw in ("ip_203.0.113.10", "host203.0.113.10", "x=203.0.113.10;"):
			with self.subTest(raw=raw):
				self._check(raw, "203.0.113.10", "ipv4")


if __name__ == "__main__":
	unittest.main()
