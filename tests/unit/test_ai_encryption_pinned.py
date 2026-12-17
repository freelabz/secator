"""Placeholders stored in existing sessions must keep resolving: token format, hash recipe and salt are fixed."""
import unittest

from secator.ai.encryption import SensitiveDataEncryptor

# value -> text sent to the model, with the default salt
PINNED = {
	"admin@example.com": "[EMAIL:6c650522d256]",
	"10.0.0.1": "[IPV4:62f4f135aa58]",
	"example.com": "[HOST:37df2fd8b504]",
	"2001:db8::1": "[IPV6:4c78166db22c]",
	"password=hunter2": "password=[PASSWORD:381d93ef75a6]",
}


class TestPinnedPlaceholders(unittest.TestCase):

	def test_known_values_mint_the_same_placeholders(self):
		enc = SensitiveDataEncryptor()
		for value, expected in PINNED.items():
			with self.subTest(value=value):
				self.assertEqual(enc.encrypt(value), expected)
				self.assertEqual(enc.decrypt(expected), value)

	def test_maps_keep_their_shape(self):
		enc = SensitiveDataEncryptor()
		enc.encrypt("example.com")
		self.assertEqual(enc.pii_map, {"[HOST:37df2fd8b504]": "example.com"})
		self.assertEqual(enc.hash_map, {"37df2fd8b504": "example.com"})

	def test_bare_forms_decrypt(self):
		enc = SensitiveDataEncryptor()
		enc.encrypt("example.com")
		self.assertEqual(enc.decrypt("HOST:37df2fd8b504 37df2fd8b504"), "example.com example.com")

	def test_placeholder_missing_its_closing_bracket_decrypts_whole(self):
		enc = SensitiveDataEncryptor()
		enc.encrypt("example.com")
		self.assertEqual(enc.decrypt('curl "https://[HOST:37df2fd8b504$p"'), 'curl "https://example.com$p"')
		self.assertEqual(enc.decrypt("[HOST:37df2fd8b504x"), "[HOST:37df2fd8b504x")  # part of a longer token

	def test_custom_placeholder_of_a_stored_map_decrypts(self):
		enc = SensitiveDataEncryptor()
		enc.pii_map["[CUSTOM_0:286e358a9dfb]"] = "ACME-42"
		enc.hash_map["286e358a9dfb"] = "ACME-42"
		self.assertEqual(enc.decrypt("ticket [CUSTOM_0:286e358a9dfb] / CUSTOM_0:286e358a9dfb"), "ticket ACME-42 / ACME-42")
		# an already minted custom placeholder is never matched into
		self.assertEqual(enc.encrypt("see [CUSTOM_0:286e358a9dfb]"), "see [CUSTOM_0:286e358a9dfb]")


class TestNullEncryptor(unittest.TestCase):

	def test_same_interface_as_the_real_one(self):
		from secator.ai.encryption import NullEncryptor
		public = {n for n in vars(SensitiveDataEncryptor) if not n.startswith("_")}
		self.assertEqual(public - set(dir(NullEncryptor)), set())

	def test_text_passes_through_and_nothing_is_stored(self):
		from secator.ai.encryption import NullEncryptor
		enc = NullEncryptor()
		finding = {"_type": "tag", "category": "secret", "value": "hunter2"}
		self.assertEqual(enc.encrypt("admin@example.com"), "admin@example.com")
		self.assertEqual(enc.encrypt_known("password=hunter2"), "password=hunter2")
		self.assertEqual(enc.decrypt("[HOST:37df2fd8b504]"), "[HOST:37df2fd8b504]")
		self.assertIs(enc.encrypt_finding(finding), finding)
		self.assertEqual((enc.pii_map, enc.hash_map, enc.enabled), ({}, {}, False))
