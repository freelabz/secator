"""Placeholders stored in existing sessions must keep resolving: the token format, hash recipe and default salt are fixed."""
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

	def test_custom_placeholder_of_a_stored_map_decrypts(self):
		enc = SensitiveDataEncryptor()
		enc.pii_map["[CUSTOM_0:286e358a9dfb]"] = "ACME-42"
		enc.hash_map["286e358a9dfb"] = "ACME-42"
		self.assertEqual(enc.decrypt("ticket [CUSTOM_0:286e358a9dfb] / CUSTOM_0:286e358a9dfb"), "ticket ACME-42 / ACME-42")
		# an already minted custom placeholder is never matched into
		self.assertEqual(enc.encrypt("see [CUSTOM_0:286e358a9dfb]"), "see [CUSTOM_0:286e358a9dfb]")
