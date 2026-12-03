"""SensitiveDataEncryptor encrypts card numbers, IBANs, international phone numbers and MAC addresses."""
import re
import unittest

import pytest

from secator.ai.encryption import SensitiveDataEncryptor
from tests.unit.test_ai_encryption_secrets import _execute, _tool_call

NEW_PH_RE = re.compile(r"\[(?:CARD|IBAN|PHONE|MAC):[0-9a-f]{12}\]")

ENCRYPTED = {
	"card": (
		"4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444",
		"2223003122003222", "378282246310005", "3782 822463 10005", "6011111111111117", "4222222222222",
	),
	"iban": (
		"GB82 WEST 1234 5698 7654 32", "GB82WEST12345698765432", "DE89 3704 0044 0532 0130 00",
		"FR14 2004 1010 0505 0001 3M02 606",
	),
	"phone": (
		"+33 6 12 34 56 78", "+33 (0)6 12 34 56 78", "+33.6.12.34.56.78", "+1 (415) 555-0132",
		"+1-202-555-0143", "+44 20 7946 0958", "+14155550123", "+1.2025550143", "+49 30 901820",
		"+81 3-1234-5678", "+34 912 345 678",
	),
	"mac": ("00:1A:2B:3C:4D:5E", "aa:bb:cc:dd:ee:ff", "00-1a-2b-3c-4d-5e", "001a.2b3c.4d5e"),
}

LEFT_ALONE = (
	"card 4111111111111112",  # Luhn check fails
	"card 1234567812345670",  # passes Luhn, no card scheme starts with 12
	"card 4111 11111 1111 111",  # not a card grouping
	"id 94111111111111111 and 41111111111111110",  # part of a longer number
	"iban GB83 WEST 1234 5698 7654 32",  # mod-97 check fails
	"iban GB82 WEST 1234 5698 7654",  # wrong length for the country
	"call 06 12 34 56 78 or 06.12.34.56.78 or (555) 010-0199",  # no country code
	"offset +1234 tz +01:00 UTC+0200 delta +12 ms",
	"no such numbering plan +1 (555) 010-0199 +1.5550100199 +33 1 23 +999 1234 5678",
	"ports +1 8080 +443 22 range +1000-2000 count +12345678",
	"at 12:34:56 then 12:34:56.789 and 2021-12-01T12:34:56+01:00",
	"mac 00:1A:2B:3C:4D:5E:6F is too long, broadcast ff:ff:ff:ff:ff:ff, mixed 00:1a-2b:3c-4d:5e",
	"fingerprint AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
	"md5 d41d8cd98f00b204e9800998ecf8427e sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"uuid 123e4567-e89b-12d3-a456-426614174000",
	"CVE-2021-44228 cpe:/a:apache:http_server:2.4.49 cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*",
	"epoch 1700000000000 size 1234567890123 bytes, float 0.4111111111111111",
	"PORT     STATE SERVICE VERSION\n22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)\n"
	"80/tcp   open  http    Apache httpd 2.4.41\nService detection performed. 1 IP address scanned in 12.34 seconds",
	"https://example.test:443 [200] [Apache/2.4.41] [text/html] [10918] [12345678] [1.2.3]",
)


class TestEncryptNewTypes(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def test_each_value_becomes_one_placeholder_of_its_type(self):
		for pii_type, values in ENCRYPTED.items():
			for value in values:
				with self.subTest(value=value):
					ph = self.enc._hash_value(value, pii_type)
					self.assertEqual(self.enc.encrypt(f"value: {value}."), f"value: {ph}.")
					self.assertEqual(self.enc.decrypt(ph), value)

	def test_ordinary_data_left_alone(self):
		for text in LEFT_ALONE:
			with self.subTest(text=text):
				self.assertEqual(NEW_PH_RE.findall(self.enc.encrypt(text)), [])

	def test_dotted_phone_without_country_code_is_not_an_ipv4(self):
		text = "phone: 06.12.34.56.78"
		self.assertEqual(self.enc.encrypt(text), text)
		self.assertEqual(self.enc.pii_map, {})

	def test_mac_is_not_taken_from_an_ipv6(self):
		out = self.enc.encrypt("2001:db8:aa:bb:cc:dd:ee:ff")
		self.assertEqual(out, self.enc._hash_value("2001:db8:aa:bb:cc:dd:ee:ff", "ipv6"))

	def test_values_in_serialized_text(self):
		text = '{"out": "card\\n4111111111111111\\tphone +33 6 12 34 56 78"}'
		out = self.enc.encrypt(text)
		self.assertEqual(len(NEW_PH_RE.findall(out)), 2)
		self.assertEqual(self.enc.decrypt(out), text)


@pytest.mark.shell_parser
class TestNewTypesInToolArguments(unittest.TestCase):

	def setUp(self):
		from secator.ai.actions import ActionContext
		self.enc = SensitiveDataEncryptor(salt="test")
		self.ctx = ActionContext(targets=["10.0.0.5"], model="gpt-4", dry_run=True, encryptor=self.enc,
		                         tools={"run_shell"})

	def test_placeholders_decrypted_before_execution(self):
		values = [values[0] for values in ENCRYPTED.values()]
		seen_by_model = self.enc.encrypt(", ".join(values))
		placeholders = NEW_PH_RE.findall(seen_by_model)
		self.assertEqual(len(placeholders), 4)
		items, out = _execute([_tool_call("run_shell", {"command": "echo " + " ".join(placeholders)})], self.ctx)
		self.assertEqual(out.ran[0]["command"], "echo " + " ".join(values))

	def test_invented_placeholders_rejected(self):
		for pii_type in ("CARD", "IBAN", "PHONE", "MAC"):
			with self.subTest(pii_type=pii_type):
				ph = f"[{pii_type}:0123456789ab]"
				items, out = _execute([_tool_call("run_shell", {"command": f"echo {ph}"})], self.ctx)
				self.assertEqual(out.ran, [])
				self.assertEqual([r.kind for r in out.results], ["placeholder"])
				self.assertIn(ph, out.results[0].content)


if __name__ == "__main__":
	unittest.main()


def test_stylesheet_file_name_is_not_a_host():
	from secator.ai.encryption import SensitiveDataEncryptor
	assert SensitiveDataEncryptor().encrypt('stylesheet nmap.xsl') == 'stylesheet nmap.xsl'


def test_dotted_names_without_a_host_suffix_are_not_hosts():
	from secator.ai.encryption import SensitiveDataEncryptor
	enc = SensitiveDataEncryptor()
	for text in ('system.uptime', 'report.json', 'org.example.Main', 'os.path'):
		assert enc.encrypt(text) == text
	for text in ('api.example.com', 'dc01.corp', 'x.localhost'):
		assert enc.encrypt(text).startswith('[HOST:')


def test_target_with_an_unknown_suffix_and_its_subdomains_are_encrypted():
	from secator.ai.encryption import SensitiveDataEncryptor
	enc = SensitiveDataEncryptor()
	enc.add_hosts(['srv.acme'])
	for text in ('srv.acme', 'a.srv.acme', 'http://b.a.srv.acme:8080/x'):
		encrypted = enc.encrypt(text)
		assert 'acme' not in encrypted
		assert enc.decrypt(encrypted) == text
	assert enc.encrypt('srv.acmex') == 'srv.acmex'


def test_long_dotted_run_is_encrypted_in_linear_time():
	import time
	from secator.ai.encryption import SensitiveDataEncryptor
	start = time.monotonic()
	SensitiveDataEncryptor().encrypt('x.atlasv1.' * 40000)
	assert time.monotonic() - start < 2


def test_underscore_labels_are_part_of_the_host():
	from secator.ai.encryption import SensitiveDataEncryptor
	enc = SensitiveDataEncryptor()
	for text in ('_dmarc.example.com', '_sip._tcp.example.com'):
		assert enc.encrypt(text).startswith('[HOST:') and enc.encrypt(text).endswith(']')
