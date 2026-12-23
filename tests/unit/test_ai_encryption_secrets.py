"""SensitiveDataEncryptor encrypts secrets, URL credentials and auth headers, and nothing else."""
import pytest
import json
import re
import types
import unittest

from secator.ai.encryption import PII_PATTERNS, SensitiveDataEncryptor, find_placeholders

PH_RE = re.compile(r"\[(?:EMAIL|IPV4|IPV6|HOST|SECRET|PASSWORD|CUSTOM_\d+):[0-9a-f]{12}\]")

JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PEM_BODY = "\nMIIEpAIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjM9Oi+ZKlCyNCI0gUlNM4z6JxFGPnz\nk9rOUi0Mu+aB4cZQf2nm4lJJV6s0/w==\n"


def _strip(text):
	return PH_RE.sub("", text)


def _tool_call(name, arguments, call_id="call_1"):
	"""A tool call as a provider returns it."""
	return types.SimpleNamespace(id=call_id, function=types.SimpleNamespace(name=name, arguments=json.dumps(arguments)))


def _execute(tool_calls, ctx):
	"""Drain ``pipeline.execute``: the items it yields and its ``Outcome``."""
	from secator.ai.tools.pipeline import execute
	items, steps = [], execute(tool_calls, ctx)
	while True:
		try:
			items.append(next(steps))
		except StopIteration as stop:
			return items, stop.value


class TestEncryptSecrets(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def assertEncrypted(self, text, secret, ph_type):
		out = self.enc.encrypt(text)
		self.assertNotIn(secret, out)
		self.assertIn(self.enc._hash_value(secret, ph_type), out)
		self.assertEqual(self.enc.decrypt(out), text)
		return out

	def test_api_tokens(self):
		# Fake tokens, split so they are not token-shaped literals in the source.
		tokens = [
			"AKIA" + "IOSFODNN7EXAMPLE",
			"ASIA" + "Y34FZKBOKMUTVV7A",
			"ghp_" + "A1b2C3d4E5" * 4,
			"gho_" + "z" * 36,
			"ghs_" + "0" * 36,
			"github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123",
			"xoxb-" + "123456789012-1234567890123-abcdefghijklmnop",
			"xoxp-" + "1234567890-abcdef",
			"AIza" + "SyA-1234567890abcdefghijklmnopqrstu",
			"sk_live_" + "51H8abcdefghijklmnop",
			"xoxe-" + "1-My0xLTEyMzQ1Njc4OTAxMi0xMjM0NTY3",
			"xoxe.xoxp-" + "1-Mi0yLTEyMzQ1Njc4OTAxMi0xMjM0",
			"glpat-" + "aB3dE5fG7hJ9kL1mN3pQ",
			"glpat-" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9.01.0z1a2b3c4",
			"gldt-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm",
			"npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
			"sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34_Op56-Qr78",
			"sk-svcacct-" + "Ab12Cd34Ef56Gh78Ij90Kl12",
			"sk-" + "Ab12Cd34Ef56Gh78Ij90" + "T3BlbkFJ" + "Kl12Mn34Op56Qr78St90",
			"sk-" + "aB3dE5fG7h" * 4 + "J9kL1mN3",
			"sk-ant-api03-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34",
			"rk_live_" + "0123456789abcdef",
			JWT,
		]
		for token in tokens:
			with self.subTest(token=token[:12]):
				out = self.assertEncrypted(f"found {token} in app.js", token, "secret")
				self.assertTrue(out.startswith("found [SECRET:"))

	def test_provider_token_formats(self):
		# Fake values of the right shape, one or two per family, built so no literal looks like a live key.
		hex64 = "0123456789abcdef" * 4
		alnum = "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv" * 10
		tokens = [
			"ABIA" + "IOSFODNN7EXAMPLE", "ABSK" + alnum[:120], "LTAI" + alnum[:20],
			"abc8Q~" + alnum[:32], "dop_v1_" + hex64, "dapi" + hex64[:32], "HRKU-AA" + alnum[:58],
			"fo1_" + alnum[:43], "hvs." + alnum[:95], "abcdefghij1234.atlasv1." + alnum[:64],
			"pul-" + hex64[:40], "dp.pt." + alnum[:43], "dt0c01." + alnum[:24] + "." + alnum[:64],
			"pscale_tkn_" + alnum[:40], "glsa_" + alnum[:32] + "_0a1b2c3d", "NRAK-" + alnum[:27],
			"AGE-SECRET-KEY-1" + "QPZRY9X8GF" * 5 + "2TVDW0S3", "A3-ABC123-DEF456GHI78-JKL90-MNO12-PQR34",
			"sntryu_" + hex64, "glft-" + alnum[:20], "glcbt-12_" + alnum[:20], "GR1348941" + alnum[:20],
			"ATATT3" + alnum[:186], "sgp_" + hex64[:16] + "_" + hex64[:40], "xapp-1-A0123456789-1234567890-abcdef",
			"https://hooks.slack.com/services/" + "T00000000/B00000000/" + "X" * 24,
			"shpat_" + hex64[:32], "sq0atp-" + alnum[:22], "shippo_live_" + hex64[:40], "EZAK" + alnum[:54],
			"SK" + hex64[:32], "SG." + alnum[:22] + "." + alnum[:43], "xkeysib-" + hex64 + "-" + alnum[:16],
			"ntn_" + "12345678901" + alnum[:35], "lin_api_" + alnum[:40], "PMAK-" + hex64[:24] + "-" + hex64[:34],
			"pypi-AgEIcHlwaS5vcmc" + alnum[:60], "rubygems_" + hex64[:48], "CLOJARS_" + alnum[:60],
			"AKCp" + alnum[:69], "pplx-" + alnum[:48], "hf_" + "abcdefghijklmnopq" * 2, "pnu_" + alnum[:36],
		]
		for token in tokens:
			with self.subTest(token=token[:12]):
				self.assertEncrypted(f"found {token} in config", token, "secret")

	def test_token_formats_have_no_groups(self):
		# A group would make the substitution encrypt only that group (see _sub_outside_placeholders).
		self.assertEqual(PII_PATTERNS["token"].groups, 0)

	def test_jwt_not_split_by_host_rule(self):
		out = self.assertEncrypted(f"cookie session={JWT}; path=/", JWT, "secret")
		self.assertNotIn("[HOST:", out)

	def test_private_key_block(self):
		text = f"leak:\n-----BEGIN RSA PRIVATE KEY-----{PEM_BODY}-----END RSA PRIVATE KEY-----\nend"
		out = self.assertEncrypted(text, PEM_BODY, "secret")
		self.assertIn("-----BEGIN RSA PRIVATE KEY-----[SECRET:", out)
		for kind in ("", "EC ", "OPENSSH ", "ENCRYPTED "):
			with self.subTest(kind=kind):
				block = f"-----BEGIN {kind}PRIVATE KEY-----{PEM_BODY}-----END {kind}PRIVATE KEY-----"
				self.assertEncrypted(block, PEM_BODY, "secret")

	def test_public_key_and_certificate_left_alone(self):
		for kind in ("PUBLIC KEY", "CERTIFICATE"):
			text = f"-----BEGIN {kind}-----{PEM_BODY}-----END {kind}-----"
			self.assertEqual(self.enc.encrypt(text), text)

	def test_key_value_pairs_encrypt_value_only(self):
		cases = [
			("password=hunter2", "hunter2", "password"),
			("DB_PASSWORD=hunter2", "hunter2", "password"),
			("--passwd=hunter2", "hunter2", "password"),
			("secret = 'my secret'", "my secret", "secret"),
			("client_secret=abc123", "abc123", "secret"),
			("/cb?access_token=abc123&state=1", "abc123", "secret"),
			("api_key=abc123", "abc123", "secret"),
			("X-Api-Key=abc123", "abc123", "secret"),
			("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI/K7MDENG", "secret"),
			('{"password": "p@ss w0rd"}', "p@ss w0rd", "password"),
			('{"api_key": "abc123"}', "abc123", "secret"),
		]
		for text, secret, ph_type in cases:
			with self.subTest(text=text):
				out = self.assertEncrypted(text, secret, ph_type)
				key = re.split(r"[\"'\s:=]", text.lstrip('/cb?-{"'))[0]
				self.assertIn(key, out)

	def test_key_value_forms(self):
		# The value is fully encrypted (nothing of it left after the placeholder) and the key stays.
		cases = [
			("[22][ssh] login: root password: toor", "toor", "password"),
			('password: "hunter2"', "hunter2", "password"),
			("secret_key: abcd1234", "abcd1234", "secret"),
			("X-Api-Key: abc123", "abc123", "secret"),
			('{"accessToken":"abc123xyz"}', "abc123xyz", "secret"),
			('{"clientSecret":"s3cr"}', "s3cr", "secret"),
			('{"dbPassword":"p4ss"}', "p4ss", "password"),
			('{"password": "it\'s-secret"}', "it's-secret", "password"),
			('{"password": "a\\"bcd"}', 'a\\"bcd', "password"),
			("password=abc,def", "abc,def", "password"),
		]
		for text, secret, ph_type in cases:
			with self.subTest(text=text):
				out = self.enc.encrypt(text)
				ph = self.enc._hash_value(secret, ph_type)
				self.assertIn(ph, out)
				self.assertEqual(out, text.replace(secret, ph, 1))
				self.assertEqual(self.enc.decrypt(out), text)

	def test_short_values_and_words_of_prose_are_not_secrets(self):
		"""A value too short or opening on a common word is left as is: it would be masked wherever it stands."""
		for text in ("token=1", "api_key: 7", '{"password": 1}', '"secret": "the"', "secret=null",
		             "Token: the one you generated", "Authorization: the header is missing", "status 200 secret: 200",
		             'password="\t\t\t\t"'):
			with self.subTest(text=text):
				self.assertEqual(self.enc.encrypt(text), text)
		self.assertEqual(self.enc.pii_map, {})
		self.assertIn("[SECRET:", self.enc.encrypt("api_key: 1234"))

	def test_key_value_not_matched(self):
		for text in (
			"if (password == confirm)",
			"password=\nnext_line",
			"tokenType=bearer",
			"mytoken=abc",
			"the password policy: strict",
			"SECRET:0123456789ab",
		):
			with self.subTest(text=text):
				self.assertEqual(self.enc.encrypt(text), text)

	def test_short_password_labels(self):
		for text, pw in (
			("login?user=admin&pass=Hunter2!", "Hunter2!"),
			("PASS=Hunter2! ./run.sh", "Hunter2!"),
			("db_pass=Hunter2!", "Hunter2!"),
			("mysql -h db --pwd=Hunter2!", "Hunter2!"),
			("MYSQL_PWD=Hunter2! mysql -u root", "Hunter2!"),
			("cfg dbPwd='Hunter2!'", "Hunter2!"),
		):
			with self.subTest(text=text):
				out = self.assertEncrypted(text, pw, "password")
				self.assertIn("[PASSWORD:", out)

	def test_url_credentials(self):
		text = "mongodb://admin:s3cr3t@db.example.com:27017/app"
		out = self.assertEncrypted(text, "s3cr3t", "password")
		host_ph = self.enc._hash_value("db.example.com", "host")
		self.assertEqual(out, f"mongodb://admin:{self.enc._hash_value('s3cr3t', 'password')}@{host_ph}:27017/app")

	def test_url_credentials_with_dots_and_ip(self):
		text = "ftp://root:p.a.ss@10.0.0.5/"
		out = self.assertEncrypted(text, "p.a.ss", "password")
		self.assertNotIn("10.0.0.5", out)
		self.assertNotIn("[HOST:", out)

	def test_url_credentials_empty_user_and_at_in_password(self):
		out = self.assertEncrypted("redis://:s3cret@10.0.0.1:6379", "s3cret", "password")
		self.assertTrue(out.startswith("redis://:[PASSWORD:"))
		out = self.assertEncrypted("http://u:p@ss@host.example.com/x", "p@ss", "password")
		self.assertNotIn("[EMAIL:", out)

	def test_private_key_without_end_line(self):
		# A key body cut off by output truncation must still be encrypted.
		text = f"-----BEGIN RSA PRIVATE KEY-----{PEM_BODY}(truncated)"
		out = self.enc.encrypt(text)
		self.assertNotIn("MIIEpAIBAAKCAQEA", out)
		self.assertEqual(self.enc.decrypt(out), text)

	def test_auth_header_without_scheme(self):
		for text, value in (
			("Authorization: rawtoken123", "rawtoken123"),
			("Authorization: AWS4-HMAC-SHA256 Credential=AKID/2026, Signature=abc",
				"AWS4-HMAC-SHA256 Credential=AKID/2026, Signature=abc"),
		):
			with self.subTest(text=text):
				out = self.assertEncrypted(text, value, "secret")
				self.assertEqual(out, f"Authorization: {self.enc._hash_value(value, 'secret')}")
		text = "Access-Control-Allow-Headers: Authorization, Content-Type"
		self.assertEqual(self.enc.encrypt(text), text)

	def test_auth_headers(self):
		for text, value in (
			("Authorization: Bearer abcdef123456", "abcdef123456"),
			("authorization: basic YWRtaW46cGFzc3dvcmQ=", "YWRtaW46cGFzc3dvcmQ="),
			("Proxy-Authorization: Basic YWRtaW46cGFzcw==", "YWRtaW46cGFzcw=="),
			('{"Authorization": "Bearer abc.def.ghi"}', "abc.def.ghi"),
			(f"curl -H 'Authorization: Bearer {JWT}' https://x.test", JWT),
		):
			with self.subTest(text=text):
				out = self.assertEncrypted(text, value, "secret")
				self.assertRegex(out, r"(?i)authorization")

	def test_email_tld_class_has_no_pipe(self):
		self.assertEqual(self.enc.encrypt("a@b.c|m"), "a@b.c|m")
		self.assertIn("[EMAIL:", self.enc.encrypt("admin@example.com"))

	def test_email_leading_punctuation_kept_outside(self):
		out = self.enc.encrypt("see ...admin@example.com")
		self.assertEqual(out, f"see ...{self.enc._hash_value('admin@example.com', 'email')}")

	def test_placeholders_recognized(self):
		out = self.enc.encrypt("password=hunter2 token=ghp_" + "a" * 36)
		self.assertEqual(len(find_placeholders(out)), 2)
		self.assertEqual(find_placeholders(self.enc.decrypt(out)), [])


class TestNoFalsePositives(unittest.TestCase):

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def test_ordinary_data_left_alone(self):
		for text in (
			"sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709",
			"md5 d41d8cd98f00b204e9800998ecf8427e",
			"sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"git commit 8b1b2a68c0ffee0123456789abcdef0123456789",
			"uuid 123e4567-e89b-12d3-a456-426614174000",
			"blob SGVsbG8gV29ybGQhIFRoaXMgaXMgYSB0ZXN0IGJsb2IgdGhhdCBpcyBsb25n==",
			"blob aGVsbG8vd29ybGQrZm9vL2Jhcg/c29tZXRoaW5nZWxzZQ==",
			"etag W/\"5e1f-AKIAnotakeyhere\"",
			"the password policy requires 12 chars and a token is issued",
			"Basic authentication is enabled; use a Bearer token",
			"token_type=bearer password_policy=strict",
			"PWD=/home/user SHELL=/bin/bash",
			"https://example.test:8443/path?x=1",
			"ghp_short sk_test_abcdefghijklmnop",
			"version 1.2.3 and file report.json",
			"PWD=/home/user OLDPWD=/tmp",
			"env: HOME=/root PWD=/var/www LOGNAME=root",
			"bypass=1 compass=north passphrase_len=12 tests pass: 42",
			"sk-learn sk-test-1234 sk-" + "a" * 47 + " sk-" + "a" * 49,
			"npm_short glpat-short xoxe-short",
			"CVE-2021-44228 GHSA-jfh8-c2jp-5v3q sha512 " + "cf83e1357eefb8bd" * 8,
			"api key SK1234 dapi_docs hf_hub_download pul-request ntn_short shippo_test_" + "0" * 40,
			"cert serial 4b1d0123456789abcdef SG.example.com hvs.short EZAK-1 A3-short",
			"blob QUJTSzEyMzQ1Njc4OTBBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWg==/TFRBSXh4eHg=",
		):
			with self.subTest(text=text):
				out = self.enc.encrypt(text)
				self.assertNotIn("[SECRET:", out)
				self.assertNotIn("[PASSWORD:", out)


class TestLinearTime(unittest.TestCase):
	"""Long runs with no match must not trigger a per-position rescan (tool outputs can be large)."""

	def test_long_runs(self):
		import time
		for text in (
			"a-" * 200_000, "pass" * 100_000, "_PWD" * 100_000, "sk-" * 100_000, "glpat-" * 60_000,
			"xoxb-" * 80_000, "-----BEGIN RSA PRIVATE KEY-----\n" * 12_000, "Z" * 400_000,
			"ABSK+" * 80_000, "sntrys_eyJpYXQiO" * 25_000, "abc0Q~" * 60_000,
		):
			with self.subTest(text=text[:10]):
				start = time.perf_counter()
				SensitiveDataEncryptor().encrypt(text)
				self.assertLess(time.perf_counter() - start, 5)


class TestSecretFindings(unittest.TestCase):
	"""A secret finding's value is encrypted whatever its format, and round-trips."""

	def setUp(self):
		self.enc = SensitiveDataEncryptor(salt="test")

	def _finding(self, value, **extra):
		return {
			"_type": "tag", "category": "secret", "name": "generic_api_key", "value": value,
			"match": "src/config.js:12:5", "extra_data": extra, "_uuid": "u1",
		}

	def test_unprefixed_secret_value_encrypted(self):
		secret = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
		item = self._finding(secret, line=f"const KEY = '{secret}';", entropy=3.9, nested=[{"raw": secret}])
		out = self.enc.encrypt_finding(item)
		self.assertEqual(item["value"], secret)  # original untouched
		ph = self.enc._hash_value(secret, "secret")
		self.assertEqual(out["value"], ph)
		self.assertEqual(out["extra_data"]["line"], f"const KEY = '{ph}';")
		self.assertEqual(out["extra_data"]["nested"][0]["raw"], ph)
		self.assertEqual(out["extra_data"]["entropy"], 3.9)
		self.assertEqual(out["_uuid"], "u1")
		text = self.enc.encrypt(json.dumps(out))
		self.assertNotIn(secret, text)
		self.assertEqual(json.loads(self.enc.decrypt(text)), item)

	def test_user_pass_value(self):
		out = self.enc.encrypt_finding(self._finding("admin:tomcat"))
		self.assertTrue(PH_RE.fullmatch(out["value"]))
		self.assertEqual(self.enc.decrypt(out["value"]), "admin:tomcat")

	def test_short_value_only_replaced_as_whole_field(self):
		out = self.enc.encrypt_finding(self._finding("ab1", line="tab1 cab1", other="ab1"))
		self.assertEqual(out["extra_data"], {"line": "tab1 cab1", "other": out["value"]})

	def test_non_secret_findings_untouched(self):
		for item in (
			{"_type": "tag", "category": "general", "value": "x" * 20},
			{"_type": "vulnerability", "category": "secret", "value": "x" * 20},
			self._finding(""),
			"not a dict",
		):
			with self.subTest(item=item):
				self.assertIs(self.enc.encrypt_finding(item), item)

	def test_tool_result_path_encrypts_secret_finding(self):
		from unittest import mock
		from secator.ai.actions import ActionContext
		from secator.ai.tools import TOOLS_BY_NAME
		secret = "Zk3P9qLm2Xv8Rt6Yw4"
		finding = self._finding(secret, line=f"key={secret}")

		def run(tool, call, ctx):
			yield dict(finding)

		ctx = ActionContext(targets=["example.com"], model="test-model", encryptor=self.enc,
		                    tools={"query_workspace", "run_task"})
		calls = {
			"query_workspace": {"query": {"_type": "tag"}},
			"run_task": {"name": "httpx", "targets": ["example.com"], "description": "probe"},
		}
		for name, args in calls.items():
			with self.subTest(tool=name):
				with mock.patch.object(type(TOOLS_BY_NAME[name]), "run", run):
					items, out = _execute([_tool_call(name, args)], ctx)
				self.assertEqual([r.kind for r in out.results], ["ok"])
				content = out.results[0].content
				self.assertNotIn(secret, content)
				self.assertIn(self.enc._hash_value(secret, "secret"), content)
				self.assertIn(secret, self.enc.decrypt(content))
				# The item that answers the call carries the same encrypted text.
				self.assertEqual(items[-1].ai_type, "tool_result")
				self.assertEqual(items[-1].message["content"], content)


class TestToolArgsDecryptToCommand(unittest.TestCase):
	"""A credential the model only saw as a placeholder is restored in the shell command it runs."""

	def setUp(self):
		from secator.ai.actions import ActionContext
		self.enc = SensitiveDataEncryptor(salt="test")
		self.ctx = ActionContext(targets=["10.0.0.5"], model="gpt-4", dry_run=True, encryptor=self.enc,
		                         tools={"run_shell"})

	@pytest.mark.shell_parser
	def test_placeholders_decrypted_before_execution(self):
		from secator.ai.tools.pipeline import dispatch

		tool_output = f"found ftp://admin:S3cr.t!@10.0.0.5/ and Authorization: Bearer {JWT}"
		seen_by_model = self.enc.encrypt(tool_output)
		self.assertNotIn("S3cr.t!", seen_by_model)
		self.assertNotIn(JWT, seen_by_model)
		pw, ip, tok = PH_RE.findall(seen_by_model)

		# The model reuses the placeholders in a tool call.
		args = {"command": f"curl -H 'Authorization: Bearer {tok}' ftp://admin:{pw}@{ip}/"}
		items, out = _execute([_tool_call("run_shell", args)], self.ctx)
		expected = f"curl -H 'Authorization: Bearer {JWT}' ftp://admin:S3cr.t!@10.0.0.5/"
		self.assertEqual(len(out.ran), 1)
		self.assertEqual(find_placeholders(out.ran[0]), [])
		self.assertEqual(out.ran[0]["command"], expected)

		results = list(dispatch(out.ran[0], self.ctx))
		self.assertEqual(results[-1].message, f"[DRY RUN] Would run: {expected}")

	def test_unknown_placeholder_is_rejected_before_execution(self):
		items, out = _execute([_tool_call("run_shell", {"command": "curl http://[HOST:0123456789ab]/"})], self.ctx)
		self.assertEqual(out.ran, [])
		self.assertEqual([r.kind for r in out.results], ["placeholder"])
		self.assertIn("unknown sensitive-data placeholder(s) [HOST:0123456789ab]", out.results[0].content)
		self.assertEqual(items[0].extra_data["reason"], "unresolved placeholder(s): [HOST:0123456789ab]")


@pytest.mark.parametrize("command, secret, kept", [
	("curl -u admin:demo-pass https://example.com", "demo-pass", "curl -u admin:"),
	('curl -u "admin:pass with spaces" https://example.com', "pass with spaces", 'curl -u "admin:'),
	("hydra --password 'pass with spaces' ssh://example.com", "pass with spaces", "hydra --password '"),
	("mysql --password=s3cr3t-pw -h example.com", "s3cr3t-pw", "mysql --password="),
	("curl --proxy-user bob:hunter22 https://example.com", "hunter22", "--proxy-user bob:"),
])
def test_command_line_credentials_are_masked(command, secret, kept):
	from secator.ai.encryption import SECRET_MASK, mask_secrets
	encrypted = SensitiveDataEncryptor(salt="test").encrypt(command)
	assert secret not in encrypted and "[PASSWORD:" in encrypted
	masked = mask_secrets(command)
	assert secret not in masked and kept + SECRET_MASK in masked


@pytest.mark.parametrize("command", [
	"ffuf -u https://example.com/FUZZ -w words.txt",
	'sqlmap -u "http://example.com/?id=1" --batch',
	"ps -u root",
])
def test_a_url_or_a_bare_user_after_u_is_no_credential(command):
	from secator.ai.encryption import mask_secrets
	assert mask_secrets(command) == command
	assert "[PASSWORD:" not in SensitiveDataEncryptor(salt="test").encrypt(command)


def test_mask_secrets_leaves_placeholders_it_did_not_mint():
	from secator.ai.encryption import mask_secrets
	text = "curl -u admin:[PASSWORD:0123456789ab] https://example.com password=abcdefgh123"
	assert mask_secrets(text) == "curl -u admin:[PASSWORD:0123456789ab] https://example.com password=[REDACTED]"


def test_mask_secrets_masks_secret_environment_values(monkeypatch):
	from secator.ai.encryption import mask_secrets
	monkeypatch.setenv("SOME_API_TOKEN", "s3cr3t-value")
	monkeypatch.setenv("SHORT_TOKEN", "abc")
	assert mask_secrets("X-Key: s3cr3t-value abc") == "X-Key: [REDACTED] abc"


if __name__ == "__main__":
	unittest.main()
