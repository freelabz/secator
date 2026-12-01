"""SensitiveDataEncryptor replaces whole matched values only, never part of a longer value."""
import re
import unittest

from secator.ai.encryption import SensitiveDataEncryptor

PH_RE = re.compile(r"\[(?:EMAIL|IPV4|IPV6|HOST|CUSTOM_\d+):[0-9a-f]{12}\]")


def _strip(text):
	"""Return text with every placeholder removed, to check nothing leaked around them."""
	return PH_RE.sub("", text)


class TestEncryptWholeValues(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def test_ip_prefix_of_another_ip(self):
		text = "hosts 10.10.0.1 and 10.10.0.12 are up"
		out = self.enc.encrypt(text)
		ph_short = self.enc._hash_value("10.10.0.1", "ipv4")
		ph_long = self.enc._hash_value("10.10.0.12", "ipv4")
		self.assertEqual(out, f"hosts {ph_short} and {ph_long} are up")
		self.assertNotIn(f"{ph_short}2", out)

	def test_ip_prefix_order_reversed(self):
		out = self.enc.encrypt("10.10.0.12 then 10.10.0.1")
		ph_short = self.enc._hash_value("10.10.0.1", "ipv4")
		ph_long = self.enc._hash_value("10.10.0.12", "ipv4")
		self.assertEqual(out, f"{ph_long} then {ph_short}")

	def test_host_suffix_of_another_host(self):
		text = "example.com redirects to api.example.com"
		out = self.enc.encrypt(text)
		ph_apex = self.enc._hash_value("example.com", "host")
		ph_sub = self.enc._hash_value("api.example.com", "host")
		self.assertEqual(out, f"{ph_apex} redirects to {ph_sub}")
		self.assertNotIn("api.", out)
		self.assertNotEqual(ph_apex, ph_sub)

	def test_same_value_repeated(self):
		out = self.enc.encrypt("10.0.0.5, 10.0.0.5 and again 10.0.0.5")
		ph = self.enc._hash_value("10.0.0.5", "ipv4")
		self.assertEqual(out, f"{ph}, {ph} and again {ph}")
		self.assertEqual(len(self.enc.pii_map), 1)

	def test_existing_placeholder_not_reencrypted(self):
		once = self.enc.encrypt("target 10.0.0.1")
		self.assertEqual(self.enc.encrypt(once), once)

	def test_round_trip(self):
		text = (
			"admin@example.com owns example.com, api.example.com and www.example.com; "
			"ips 10.10.0.1 10.10.0.12 10.10.0.123 and 192.168.1.1/24; "
			"file d41d8cd98f00b204e9800998ecf8427e.json stays"
		)
		out = self.enc.encrypt(text)
		self.assertNotIn("example", _strip(out))
		self.assertNotIn("10.10", _strip(out))
		self.assertIn("d41d8cd98f00b204e9800998ecf8427e.json", out)
		self.assertEqual(self.enc.decrypt(out), text)


class TestEncryptIPv6(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def test_ipv6_forms_encrypted_whole(self):
		for ip in ("2001:db8::1", "2001:db8:0:0:0:0:0:12", "fe80::1ff:fe23:4567:890a", "::1", "::ffff:10.0.0.1"):
			with self.subTest(ip=ip):
				out = self.enc.encrypt(f"target {ip} is up")
				self.assertEqual(out, f"target {self.enc._hash_value(ip, 'ipv6')} is up")
				self.assertEqual(self.enc.decrypt(out), f"target {ip} is up")

	def test_ipv6_prefix_of_another(self):
		out = self.enc.encrypt("2001:db8::1 and 2001:db8::12")
		ph_short = self.enc._hash_value("2001:db8::1", "ipv6")
		ph_long = self.enc._hash_value("2001:db8::12", "ipv6")
		self.assertEqual(out, f"{ph_short} and {ph_long}")

	def test_ipv6_in_brackets_url_and_cidr(self):
		text = "curl http://[2001:db8::1]:8080/ and scan 2001:db8::/32"
		out = self.enc.encrypt(text)
		self.assertNotIn("2001", _strip(out))
		self.assertIn("http://[[IPV6:", out)
		self.assertIn("]:8080/", out)
		self.assertTrue(out.endswith("/32"))
		self.assertEqual(self.enc.decrypt(out), text)

	def test_not_ipv6_left_alone(self):
		for text in ("at 12:30:45 today", "mac aa:bb:cc:dd:ee:ff", "std::string", "a :: b", "dead:beef:cafe"):
			with self.subTest(text=text):
				self.assertEqual(self.enc.encrypt(text), text)
				self.assertEqual(self.enc.pii_map, {})

	def test_ipv6_and_ipv4_round_trip(self):
		text = "dual-stack host 10.0.0.1 / 2001:db8::a and ::ffff:192.168.1.1"
		out = self.enc.encrypt(text)
		self.assertNotIn("2001", _strip(out))
		self.assertNotIn("10.0.0.1", _strip(out))
		self.assertNotIn("192.168", _strip(out))
		self.assertEqual(self.enc.decrypt(out), text)


class TestEncryptIPv4Boundaries(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def test_ipv4_in_common_forms(self):
		ph = self.enc._hash_value("10.0.0.5", "ipv4")
		for text in ("http://10.0.0.5:8080/", "10.0.0.5:443", "10.0.0.5/24", "[10.0.0.5]", "a,10.0.0.5,b",
		             "Nmap scan report for 10.0.0.5", "(10.0.0.5)", "end 10.0.0.5."):
			with self.subTest(text=text):
				self.assertEqual(self.enc.encrypt(text), text.replace("10.0.0.5", ph))

	def test_ipv4_with_a_trailing_port_number(self):
		out = self.enc.encrypt("IP 10.0.0.5.443 > 10.0.0.6.51234: Flags")
		ph5, ph6 = self.enc._hash_value("10.0.0.5", "ipv4"), self.enc._hash_value("10.0.0.6", "ipv4")
		self.assertEqual(out, f"IP {ph5}.443 > {ph6}.51234: Flags")

	def test_version_with_four_numbers_is_an_ipv4(self):
		self.assertEqual(self.enc.encrypt("version 1.2.3.4"), f"version {self.enc._hash_value('1.2.3.4', 'ipv4')}")

	def test_longer_dotted_numbers_left_alone(self):
		for text in ("phone: 06.12.34.56.78", "oid 1.3.6.1.4.1.311", "010.0.0.1", "1.2.3.4.123456", "v9.1.2.3.4.5"):
			with self.subTest(text=text):
				self.assertEqual(self.enc.encrypt(text), text)
				self.assertEqual(self.enc.pii_map, {})


class TestDecryptWholeTokens(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")
		self.ph = self.enc._hash_value("10.0.0.1", "ipv4")
		self.hash = self.ph[1:-1].split(":")[1]

	def test_bare_hash_only_on_word_boundary(self):
		text = f"sha {self.hash}ff and x{self.hash} stay, {self.hash} restores"
		self.assertEqual(
			self.enc.decrypt(text),
			f"sha {self.hash}ff and x{self.hash} stay, 10.0.0.1 restores")

	def test_bare_hash_next_to_underscore_or_punctuation(self):
		self.assertEqual(self.enc.decrypt(f"out_{self.hash}.txt"), "out_10.0.0.1.txt")
		self.assertEqual(self.enc.decrypt(f"/{self.hash}/"), "/10.0.0.1/")

	def test_bracket_stripped_and_full_forms(self):
		stripped = self.ph[1:-1]
		self.assertEqual(self.enc.decrypt(f"{self.ph} / {stripped}"), "10.0.0.1 / 10.0.0.1")

	def test_restored_value_not_rescanned(self):
		# A restored value containing another token's hash must not be decrypted again,
		# whatever order the map entries were added in.
		other_hash = SensitiveDataEncryptor(salt="test")._hash_value("10.0.0.2", "ipv4")[1:-1].split(":")[1]
		enc = SensitiveDataEncryptor(salt="test")
		enc.hash_map["deadbeef0000"] = f"value-{other_hash}"
		enc._hash_value("10.0.0.2", "ipv4")
		self.assertEqual(enc.decrypt("deadbeef0000"), f"value-{other_hash}")

	def test_decrypt_sees_maps_updated_externally(self):
		self.assertEqual(self.enc.decrypt(self.ph), "10.0.0.1")
		self.enc.pii_map["[HOST:aaaaaaaaaaaa]"] = "h.example.com"
		self.assertEqual(self.enc.decrypt("[HOST:aaaaaaaaaaaa]"), "h.example.com")

	def test_empty(self):
		self.assertEqual(self.enc.decrypt(""), "")
		self.assertIsNone(self.enc.decrypt(None))
		self.assertEqual(SensitiveDataEncryptor().decrypt("[HOST:abc]"), "[HOST:abc]")


class TestEncryptKnown(unittest.TestCase):
	"""encrypt_known also masks the known secret / password values that no pattern catches."""

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")
		self.enc.encrypt("app.example.com 203.0.113.1")
		self.pw = self.enc._hash_value("s3cret-synthetic", "password")

	def test_masks_known_password_in_prose_and_round_trips(self):
		text = "log in to 203.0.113.1 with s3cret-synthetic"
		out = self.enc.encrypt_known(text)
		self.assertEqual(out, f"log in to {self.enc._hash_value('203.0.113.1', 'ipv4')} with {self.pw}")
		self.assertEqual(self.enc.decrypt(out), text)

	def test_known_host_never_masked_inside_a_longer_value(self):
		out = self.enc.encrypt_known("mail bob@app.example.com, see dev.app.example.com and s3cret-synthetics")
		self.assertNotIn("bob@", out)
		self.assertNotIn("dev.", out)
		self.assertNotIn(self.pw, out)  # not a whole value

	def test_known_secret_holding_a_host_is_masked_whole(self):
		ph = self.enc._hash_value("vault.example.com/opaque-tail", "secret")
		out = self.enc.encrypt_known("token is vault.example.com/opaque-tail here")
		self.assertEqual(out, f"token is {ph} here")

	def test_longest_known_value_wins_across_types(self):
		self.enc._hash_value("s3cret", "secret")
		self.assertEqual(self.enc.encrypt_known("use s3cret-synthetic now"), f"use {self.pw} now")

	def test_short_values_and_empty(self):
		self.enc._hash_value("ab", "secret")
		self.assertEqual(self.enc.encrypt_known("ab cd"), "ab cd")
		self.assertEqual(self.enc.encrypt_known(""), "")


if __name__ == "__main__":
	unittest.main()
