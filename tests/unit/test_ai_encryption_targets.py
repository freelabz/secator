"""The hosts of the run's targets are encrypted even where the host pattern misses them (single-label names)."""
import json
import socket
import unittest
from unittest import mock

from secator.ai.encryption import NullEncryptor, SensitiveDataEncryptor, _decrypt_dict
from secator.definitions import ADDONS_ENABLED

HOSTS = ("localhost", "dc01", "fileserver")


def _ph(value):
	"""The placeholder of a host value with the default salt."""
	return SensitiveDataEncryptor()._hash_value(value, "host")


class TestTargetHosts(unittest.TestCase):

	def _enc(self, *targets):
		enc = SensitiveDataEncryptor()
		enc.add_hosts(targets or HOSTS)
		return enc

	def test_single_label_targets_are_encrypted(self):
		enc = self._enc()
		for host in HOSTS:
			ph = _ph(host)
			cases = {
				f"scan {host} now": f"scan {ph} now",
				f"http://{host}:8080/": f"http://{ph}:8080/",
				f"ssh admin@{host}": f"ssh admin@{ph}",
				f'"{host}"': f'"{ph}"',
				f"{host}:22 open": f"{ph}:22 open",
				f"found on {host}.": f"found on {ph}.",
			}
			for text, expected in cases.items():
				with self.subTest(text=text):
					self.assertEqual(enc.encrypt(text), expected)

	def test_case_insensitive(self):
		self.assertEqual(self._enc().encrypt("LocalHost up"), f"{_ph('LocalHost')} up")

	def test_longer_names_are_untouched(self):
		enc = self._enc()
		for text in ("localhostname", "mylocalhost", "sub-localhost", "dc01_backup"):
			with self.subTest(text=text):
				self.assertEqual(enc.encrypt(text), text)
		# a dotted name holding a target is the host pattern's: one placeholder, of the whole name
		self.assertEqual(enc.encrypt("localhost.example.com"), _ph("localhost.example.com"))

	def test_host_of_url_and_port_targets(self):
		enc = self._enc("http://dc01:8080/admin", "fileserver:445", "https://user@intranet/")
		self.assertEqual(enc.hosts, {"dc01", "fileserver", "intranet"})
		expected = " ".join(_ph(h) for h in ("dc01", "fileserver", "intranet"))
		self.assertEqual(enc.encrypt("dc01 fileserver intranet"), expected)

	def test_hosts_the_patterns_cover_are_left_to_them(self):
		enc = self._enc("10.0.0.1", "10.0.0.0/24", "example.com", "http://example.com/x", "2001:db8::1")
		self.assertEqual(enc.hosts, set())

	def test_common_word_target_only_as_a_standalone_token(self):
		enc = self._enc("api")
		self.assertEqual(enc.encrypt("the api is up"), f"the {_ph('api')} is up")
		for text in ("api_version", "rapid", "my-api", "api2"):
			with self.subTest(text=text):
				self.assertEqual(enc.encrypt(text), text)

	def test_path_segment_is_not_a_host(self):
		enc = self._enc("api")
		for text in ("GET /api/v1", "/srv/api"):
			with self.subTest(text=text):
				self.assertEqual(enc.encrypt(text), text)
		self.assertTrue(enc.encrypt("http://10.0.0.1:8080/api/v1").endswith("/api/v1"))
		self.assertEqual(enc.encrypt("http://api/v1"), f"http://{_ph('api')}/v1")
		self.assertEqual(enc.encrypt("\\\\api\\share"), f"\\\\{_ph('api')}\\share")

	def test_tool_arguments_decrypt(self):
		enc = self._enc()
		args = json.loads(enc.encrypt(json.dumps({"command": "curl http://localhost:8080/", "targets": ["dc01"]})))
		self.assertNotIn("localhost", json.dumps(args))
		self.assertEqual(_decrypt_dict(args, enc), {"command": "curl http://localhost:8080/", "targets": ["dc01"]})

	def test_placeholder_is_stable_across_instances(self):
		self.assertEqual(self._enc().encrypt("dc01"), self._enc().encrypt("dc01"))
		other = SensitiveDataEncryptor(salt="other")
		other.add_hosts(["dc01"])
		self.assertNotEqual(other.encrypt("dc01"), self._enc().encrypt("dc01"))

	def test_hosts_are_in_the_map_from_the_start(self):
		self.assertEqual(self._enc("dc01").pii_map, {_ph("dc01"): "dc01"})

	def test_placeholder_text_is_never_matched_into(self):
		enc = self._enc("host")
		self.assertEqual(enc.encrypt("[HOST:37df2fd8b504] host"), f"[HOST:37df2fd8b504] {_ph('host')}")

	def test_null_encryptor_ignores_hosts(self):
		enc = NullEncryptor()
		enc.add_hosts(HOSTS)
		self.assertEqual(enc.encrypt("http://localhost:8080/"), "http://localhost:8080/")
		self.assertEqual(enc.pii_map, {})


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestTargetHostsWiring(unittest.TestCase):

	def _run(self, targets, **opts):
		from secator.tasks.ai import ai as AiTask
		task = AiTask(targets, prompt='x', mode='scan', model='gpt-4o', sync=True, print_item=False, print_line=False,
		              print_cmd=False, **opts)
		return task._wire()[0]

	def test_run_targets_and_scope(self):
		with mock.patch('socket.getaddrinfo', side_effect=socket.gaierror):  # scope names are resolved once
			run = self._run(['localhost'], sensitive=True, in_scope=['localhost', 'dc01'])
		self.assertEqual(run.encryptor.hosts, {'localhost', 'dc01'})

	def test_subagent_inherits_the_parents_hosts(self):
		run = self._run(['app.example.com'], sensitive=True, subagent=True, pii_map={_ph('dc01'): 'dc01'})
		self.assertEqual(run.encryptor.encrypt('dc01 up'), f"{_ph('dc01')} up")

	def test_resumed_session_restores_the_hosts(self):
		from secator.ai.agent import Agent
		from secator.ai.session import Session
		run = self._run(['app.example.com'], sensitive=True)
		Agent(run)._restore(Session(pii_map={_ph('dc01'): 'dc01', _ph('example.com'): 'example.com'}))
		self.assertEqual(run.encryptor.hosts, {'dc01'})

	def test_sensitive_off(self):
		run = self._run(['localhost'], sensitive=False)
		self.assertEqual(run.encryptor.encrypt('localhost'), 'localhost')


if __name__ == "__main__":
	unittest.main()
