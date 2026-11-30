# secator/ai/encryption.py
"""Sensitive data encryption for AI prompts."""
import hashlib
import ipaddress
import re
from typing import Any, Dict, List, Optional

# Key names whose value is a credential in ``key=value`` / ``key: value`` pairs. The key may
# carry a prefix (``db_password``, ``client_secret``, ``AWS_SECRET_ACCESS_KEY``, camelCase
# ``accessToken``) but must END with one of these, so ``token_type`` or ``password_policy`` are
# not matched. The match starts at the key word itself (no prefix scan), which keeps it linear.
_KV_PASSWORD_KEYS = r"(?:password|passwd)"
_KV_SECRET_KEYS = r"(?:secret[_-]?key|secret|token|api[_-]?key|access[_-]?key)"
# An escape of serialized (JSON) text right before: ``\npassword=``, ``\u00e9password=``.
_AFTER_ESCAPE = r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9A-Fa-f]{4}))"
# Key start: not inside a word, after an escape, or a camelCase hump (``dbPassword``).
_KV_START = r"(?:(?<![A-Za-z0-9])|" + _AFTER_ESCAPE + r"|(?-i:(?<=[a-z])(?=[A-Z])))"
# A quoted value, honouring backslash escapes; the closing quote must match the opening one.
# ``\"...\"`` is a value quoted inside serialized (JSON) text, e.g. JSON in a tool result; a
# quote inside it is ``\\\"``.
_KV_QUOTED = (r"(?:\"(?P<{0}>(?:[^\"\\\r\n]|\\.)+)\"|'(?P<{1}>(?:[^'\\\r\n]|\\.)+)'"
	r"|\\\"(?P<{2}>(?:[^\"\\\r\n]|\\\\\\\"|\\[^\"\r\n])+)\\\")")


# Short password labels, ``key=value`` form only (``user=x&pass=y``, ``mysql_pwd=x``). The bare
# upper-case ``PWD`` is the shell's working directory in env dumps (``PWD=/home/user``), so
# ``PWD`` only counts with a prefix (``MYSQL_PWD``, ``DB_PWD``); ``pwd`` / ``Pwd`` always count.
_KV_PASSWORD_EQ_KEYS = r"(?:pass|(?-i:pwd|Pwd|(?<=_)PWD))"


def _kv_pattern(keys: str, eq_only_keys: Optional[str] = None) -> re.Pattern:
	"""Build a ``key=value`` / ``key: value`` pattern; the value is one of the groups ``v1``..``v9``.

	``eq_only_keys`` are matched in the ``key=value`` form only (labels too short or common to
	trust after a colon, e.g. ``pass: 3 tests``).
	"""
	def _eq(a, b, c, d):
		# key=value (query strings, env files, CLI flags); `==` is a comparison, not a value
		return (r"[ \t]*=(?!=)[ \t]*(?:" + _KV_QUOTED.format(a, b, d)
			+ r"|(?P<" + c + r">[^\s\"'&;,<>=][^\s\"'&;<>]*))")
	body = (
		keys + r"(?:" + _eq("v1", "v2", "v3", "v10")
		# key: value / "key": "value" (JSON, YAML, headers, tool output like `login: x password: y`).
		# A bare 12-hex value is a bracket-stripped placeholder hash, never re-encrypted.
		+ r"|(?:\\?[\"'])?[ \t]*:[ \t]*(?:" + _KV_QUOTED.format("v4", "v5", "v11")
		+ r"|(?![0-9a-f]{12}(?![0-9A-Za-z]))(?P<v6>[^\s\"'&;,<>]+))"
		r")"
	)
	if eq_only_keys:
		body = r"(?:" + body + r"|" + eq_only_keys + _eq("v7", "v8", "v9", "v12") + r")"
	return re.compile(_KV_START + body, re.IGNORECASE)


# PII patterns - order matters (specific before general): each pass skips the placeholders
# of earlier ones. Secrets and URL credentials run before email/ip/host, so a token holding
# dots (JWT) or a ``user:pass@host`` URL is never split by the host or email rule.
# A built-in pattern with named groups ``v``/``v1``... encrypts only the group that matched (the
# key name or header stays readable); otherwise the whole match is encrypted.
PII_PATTERNS = {
	# PEM / PGP private key blocks: the body is encrypted, the BEGIN/END lines stay readable. The
	# body stops at the next `-----` (so a scan can't run past it) and needs no END line, so a
	# block cut short by truncation is still encrypted.
	"private_key": re.compile(
		r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?P<v>(?:[^-]|-(?!----)){16,16384})"
	),
	# Authorization / Proxy-Authorization header values, with or without a scheme (Bearer, Basic,
	# ...): the rest of the header up to the end of line or closing quote (``\"`` in serialized text).
	"auth_header": re.compile(
		r"(?:\b|" + _AFTER_ESCAPE + r")authorization(?:\\?[\"'])?[ \t]*[:=][ \t]*(?:\\?[\"'])?"
		r"(?:(?:bearer|basic|token|negotiate|ntlm)[ \t]+)?"
		r"(?P<v>[^\s\"'](?:[^\r\n\"']*[^\s\"'\\])?)",
		re.IGNORECASE,
	),
	# Password in a URL userinfo: scheme://[user]:PASS@host (an `@` in the password is kept with
	# it). The user stays readable; the host is left to the host rule.
	"url_password": re.compile(
		r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@?#\"'<>]*:(?P<v>[^\s/?#\"'<>]+)@"
	),
	# Well-known API key / token formats. Fixed prefixes only, so hashes, UUIDs and random
	# base64 blobs are never matched.
	"token": re.compile(
		r"(?:(?<![A-Za-z0-9_-])|" + _AFTER_ESCAPE + r")(?:"
		r"(?:AKIA|ASIA)[0-9A-Z]{16}"                   # AWS access key id
		r"|gh[opsur]_[A-Za-z0-9]{36,}"                  # GitHub tokens
		r"|github_pat_[A-Za-z0-9_]{22,}"                # GitHub fine-grained PAT
		r"|xox[abeprs]-[A-Za-z0-9-]{10,}"               # Slack (incl. xoxe- refresh tokens)
		r"|xoxe\.xox[bp]-[A-Za-z0-9-]{10,}"             # Slack rotating tokens
		r"|gl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*"  # GitLab (PAT, deploy, runner, trigger)
		r"|npm_[A-Za-z0-9]{36}"                         # npm access token
		r"|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"  # OpenAI project / service / admin keys
		r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"   # OpenAI legacy key (fixed marker)
		r"|sk-[A-Za-z0-9]{48}"                          # OpenAI legacy key (exactly 48 chars)
		r"|sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{20,}"    # Anthropic keys
		r"|AIza[0-9A-Za-z_-]{35}"                       # Google API key
		r"|(?:sk|rk)_live_[0-9A-Za-z]{10,}"             # Stripe live keys
		r"|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"  # JWT (incl. unsigned)
		r")(?![A-Za-z0-9_-])"
	),
	"kv_password": _kv_pattern(_KV_PASSWORD_KEYS, _KV_PASSWORD_EQ_KEYS),
	"kv_secret": _kv_pattern(_KV_SECRET_KEYS),
	# Starts only at the beginning of a run of local-part chars (not at every \b inside it), so a
	# long run with no ``@`` is scanned once instead of once per word boundary. Leading
	# punctuation is trimmed from the match before encryption.
	"email": re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
	# IPv6 candidates (incl. compressed `::` and IPv4-embedded forms); each match is checked
	# with ipaddress before it is encrypted, so times, MACs and the like are left alone.
	# Runs before ipv4 so `::ffff:10.0.0.1` is encrypted whole.
	"ipv6": re.compile(
		r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}"
		r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}|[0-9A-Fa-f]{0,4})"
		r"(?![0-9A-Za-z:])"
	),
	# Not inside a word or number; ``_`` does not count (``ip_10.0.0.1``), unlike a word boundary.
	"ipv4": re.compile(
		r"(?<![0-9A-Za-z])(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
		r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?![0-9A-Za-z])"
	),
	"host": re.compile(
		r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
	),
}

# Placeholder type minted for each pattern (default: the pattern name). Kept to a few types
# so the model can still tell a password from another secret.
PII_TYPES = {
	"private_key": "secret",
	"auth_header": "secret",
	"url_password": "password",
	"token": "secret",
	"kv_password": "password",
	"kv_secret": "secret",
}

# File extensions that are never TLDs — prevents hex hash filenames (e.g. sha1.txt) from
# being treated as hostnames by the host pattern.
_FAKE_HOST_EXTENSIONS = frozenset({
	'txt', 'json', 'xml', 'html', 'htm', 'log', 'csv', 'md',
	'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf',
	'py', 'js', 'ts', 'sh', 'bash', 'rb', 'php', 'go', 'rs', 'java', 'c', 'h', 'cpp',
	'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'pdf',
	'zip', 'tar', 'gz', 'bz2', 'xz', 'mp3', 'mp4',
})


def _is_ipv6(value: str) -> bool:
	"""Return True if ``value`` is a real IPv6 address with at least one hex digit (not a bare ``::``)."""
	if not re.search(r"[0-9A-Fa-f]", value):
		return False
	try:
		ipaddress.IPv6Address(value)
	except ValueError:
		return False
	return True


def _is_hash_filename(hostname: str) -> bool:
	"""Return True if the matched hostname looks like a hash filename rather than a real host.

	Prevents false-positive encryption of paths like:
	  fefdc75b8092569ffdaaf5c91522f10d063a93d2.txt   (SHA-1 hash from httpx)
	  d41d8cd98f00b204e9800998ecf8427e.json          (MD5 hash)
	"""
	dot_idx = hostname.rfind('.')
	if dot_idx < 0:
		return False
	label = hostname[:dot_idx].lower()
	ext = hostname[dot_idx + 1:].lower()
	# Only skip if TLD is a known file extension and the label is a pure hex string
	# of a length typical for cryptographic hashes (MD5=32, SHA1=40, SHA256=64, etc.)
	if ext in _FAKE_HOST_EXTENSIONS and re.fullmatch(r'[0-9a-f]{8,}', label):
		return True
	return False


# Placeholder types minted by SensitiveDataEncryptor (built-in PII_TYPES + custom patterns).
_PH_TYPES = r"(?:EMAIL|IPV4|IPV6|HOST|SECRET|PASSWORD|CUSTOM_\d+)"


# A placeholder minted by SensitiveDataEncryptor._hash_value: ``[HOST:1a2b3c4d5e6f]``. Matched
# loosely (any alphanumeric hash) so a model-garbled token like ``[HOST:shhfurirind]`` is caught
# too; the bracket-stripped form is only matched with the exact 12-hex hash to avoid false hits.
_PLACEHOLDER_RE = re.compile(
	r"\[" + _PH_TYPES + r":[A-Za-z0-9]+\]"
	r"|\b" + _PH_TYPES + r":[0-9a-f]{12}\b"
)


# A placeholder exactly as minted by SensitiveDataEncryptor._hash_value. encrypt() never
# matches into these, so a later pattern cannot rewrite part of an earlier placeholder.
_MINTED_PLACEHOLDER_RE = re.compile(r"\[" + _PH_TYPES + r":[0-9a-f]{12}\]")


# Every token shape decrypt() restores, longest first: full placeholder, bracket-stripped form,
# bare hash. Bare forms must not touch a letter or digit, so a hash inside a longer token is
# kept. Unknown tokens are left as-is.
_DECRYPT_TOKEN_RE = re.compile(
	r"\[" + _PH_TYPES + r":[0-9a-f]{12}\]"
	r"|(?<![0-9A-Za-z])" + _PH_TYPES + r":[0-9a-f]{12}(?![0-9A-Za-z])"
	r"|(?<![0-9A-Za-z])[0-9a-f]{12}(?![0-9A-Za-z])"
)


# Backslash escapes as JSON serialization writes them (tool results are serialized before they
# are encrypted). ``\\`` is matched first so ``\\n`` stays a backslash plus ``n``.
_ESCAPE_RE = re.compile(r"\\(?:u[0-9A-Fa-f]{4}|[bfnrt\\])")
# Patterns whose values never hold a backslash: they match on _unescaped_view, so the letter
# of an escape (``n`` of ``\n``) is never read as part of the value after it. The others match
# on the text and accept an escape right before (``_AFTER_ESCAPE``): key/value secrets keep
# escapes inside their values (``"a\nb"``), and a token prefix may start with an escape
# letter (``C:\npm_...``).
_ESCAPE_SEPARATED = frozenset({"email", "ipv6", "ipv4", "host"})


def _unescaped_view(text: str) -> str:
	"""Return ``text`` with each backslash escape (but ``\\\\``) replaced by same-length spaces.

	Match positions in the view are the same as in ``text``, so a match found on the view is
	replaced in ``text`` by its span.
	"""
	if "\\" not in text:
		return text
	return _ESCAPE_RE.sub(lambda m: m.group() if m.group() == "\\\\" else " " * len(m.group()), text)


# A secret finding's value shorter than this is not replaced inside other fields (too likely
# to hit unrelated text); it is still replaced where it is the whole field.
_MIN_INLINE_SECRET_LEN = 4


def find_placeholders(value) -> list:
	"""Return every sensitive-data placeholder left in ``value`` (str / dict / list, recursive).

	Run on tool-call arguments AFTER decryption: anything still matching is a placeholder the
	session's map can't resolve (unknown, garbled, or from a map that was not restored). Such a
	call must never run as-is — it would hit e.g. ``http://[HOST:...]`` literally.
	"""
	found = []
	if isinstance(value, str):
		found.extend(m.group() for m in _PLACEHOLDER_RE.finditer(value))
	elif isinstance(value, dict):
		for v in value.values():
			found.extend(find_placeholders(v))
	elif isinstance(value, (list, tuple)):
		for v in value:
			found.extend(find_placeholders(v))
	return list(dict.fromkeys(found))


def maybe_encrypt(text, encryptor):
	"""Encrypt text if encryptor is available, otherwise return as-is."""
	return encryptor.encrypt(text) if encryptor else text


class SensitiveDataEncryptor:
	"""Encrypt sensitive data using SHA-256 hashing with salt.

	This class provides reversible encryption of sensitive data (PII) in text
	by replacing matches with hashed placeholders. The original values can be
	restored using the decrypt method.

	Attributes:
		salt: Salt string used for hashing to ensure unique placeholders.
		pii_map: Mapping of placeholders to original values.
		hash_map: Mapping of bare hashes to original values.
		custom_patterns: List of compiled regex patterns for custom PII types.
	"""

	def __init__(
		self,
		salt: str = "secator_pii_salt",
		custom_patterns: Optional[List[str]] = None
	) -> None:
		"""Initialize the encryptor with optional salt and custom patterns.

		Args:
			salt: Salt string used for hashing. Defaults to "secator_pii_salt".
			custom_patterns: Optional list of regex patterns or literal strings
				to match as custom PII types. Lines starting with '#' are ignored.
		"""
		self.salt = salt
		self.pii_map: Dict[str, str] = {}  # placeholder -> original
		self.hash_map: Dict[str, str] = {}  # bare hash -> original
		self.custom_patterns: List[re.Pattern] = []

		if custom_patterns:
			for pattern in custom_patterns:
				pattern = pattern.strip()
				if not pattern or pattern.startswith("#"):
					continue
				try:
					self.custom_patterns.append(re.compile(pattern))
				except re.error:
					self.custom_patterns.append(re.compile(re.escape(pattern)))

	def _hash_value(self, value: str, pii_type: str) -> str:
		"""Hash a sensitive value and return a placeholder."""
		hash_input = f"{self.salt}:{pii_type}:{value}"
		hash_value = hashlib.sha256(hash_input.encode()).hexdigest()[:12]
		placeholder = f"[{pii_type.upper()}:{hash_value}]"
		self.pii_map[placeholder] = value
		self.hash_map[hash_value] = value
		return placeholder

	def _sub_outside_placeholders(self, text: str, pattern: re.Pattern, pii_type: str) -> str:
		"""Replace each whole match of ``pattern`` in ``text`` with its placeholder.

		Replacement is by match span (never a substring replace), so a value is only ever
		replaced where it matched in full: ``10.10.0.1`` never rewrites part of ``10.10.0.12``.
		Placeholders already in ``text`` are left untouched and never matched into.
		"""
		value_groups = [] if pii_type not in PII_PATTERNS else [
			g for g in pattern.groupindex if g == "v" or (g[:1] == "v" and g[1:].isdigit())]

		def _repl(match):
			original = text[match.start():match.end()]
			if not original:
				return original
			if pii_type == "host" and _is_hash_filename(original):
				return original
			if pii_type == "ipv6" and not _is_ipv6(original):
				return original
			if pii_type == "email":
				value = original.lstrip("._%+-")
				return original[:len(original) - len(value)] + self._hash_value(value, "email")
			ph_type = PII_TYPES.get(pii_type, pii_type)
			if not value_groups:
				return self._hash_value(original, ph_type)
			# Encrypt only the value group; the key name / header around it stays readable.
			group = next((g for g in value_groups if match.group(g)), None)
			if group is None:
				return original
			start, end = match.start(group) - match.start(), match.end(group) - match.start()
			return original[:start] + self._hash_value(original[start:end], ph_type) + original[end:]

		def _sub_range(start, end):
			# Match on the full string bounded by pos/endpos (not a slice), so anchors and
			# lookbehinds still see the real surrounding text.
			last = start
			for match in pattern.finditer(view, start, end):
				out.append(text[last:match.start()])
				out.append(_repl(match))
				last = match.end()
			out.append(text[last:end])

		view = _unescaped_view(text) if pii_type in _ESCAPE_SEPARATED else text
		out = []
		last = 0
		for ph in _MINTED_PLACEHOLDER_RE.finditer(text):
			_sub_range(last, ph.start())
			out.append(ph.group())
			last = ph.end()
		_sub_range(last, len(text))
		return "".join(out)

	def encrypt(self, text: str) -> str:
		"""Encrypt all sensitive data in text."""
		if not text:
			return text

		result = text

		# Custom patterns first, then built-ins; later passes skip earlier placeholders.
		for i, pattern in enumerate(self.custom_patterns):
			result = self._sub_outside_placeholders(result, pattern, f"custom_{i}")
		for pii_type, pattern in PII_PATTERNS.items():
			result = self._sub_outside_placeholders(result, pattern, pii_type)

		return result

	def encrypt_finding(self, item):
		"""Encrypt the secret value of a secret finding, whatever its format; return a new item.

		Secret scanners report many secrets with no recognizable prefix (generic API keys,
		``user:pass`` pairs, matched lines), which the text patterns can't tell from other
		data. A ``tag`` finding with ``category`` ``secret`` carries the secret in its ``value``,
		so that value is always replaced by a ``[SECRET:…]`` placeholder, and so is every other
		occurrence of it in the finding (e.g. the matched line in ``extra_data``). The item is
		copied, never modified in place. Anything else is returned as-is; the text patterns
		still run on the serialized result afterwards.
		"""
		if not isinstance(item, dict) or item.get("_type") != "tag" or item.get("category") != "secret":
			return item
		secret = item.get("value")
		if not isinstance(secret, str) or not secret.strip():
			return item
		placeholder = self._hash_value(secret, "secret")

		def _replace(obj):
			# Values too short to be specific are only replaced where they are the whole field.
			if isinstance(obj, str):
				if obj == secret:
					return placeholder
				return obj.replace(secret, placeholder) if len(secret) >= _MIN_INLINE_SECRET_LEN else obj
			if isinstance(obj, dict):
				return {k: _replace(v) for k, v in obj.items()}
			if isinstance(obj, (list, tuple)):
				return [_replace(v) for v in obj]
			return obj

		out = {k: (v if k.startswith("_") else _replace(v)) for k, v in item.items()}
		out["value"] = placeholder
		return out

	def encrypt_known(self, text: str) -> str:
		"""Encrypt ``text``, also masking the known secret and password values the patterns miss.

		For text rebuilt from decrypted tool arguments and handed to another model: a password
		in prose or a secret from a finding has no pattern to catch it again. Those values are
		masked first, whole (never inside a longer word, host or email), longest first and in
		one pass, then the patterns run on the rest.
		"""
		known = {}  # value -> placeholder type
		for ph, value in list(self.pii_map.items()):  # copy: another thread may mint meanwhile
			ph_type = ph[1:].split(":", 1)[0].lower()
			if ph_type in ("secret", "password") and len(value) >= _MIN_INLINE_SECRET_LEN:
				known[value] = ph_type
		if text and known:
			alternation = "|".join(re.escape(v) for v in sorted(known, key=len, reverse=True))
			pattern = re.compile(
				_MINTED_PLACEHOLDER_RE.pattern
				+ r"|(?<![\w.@-])(?:" + alternation + r")(?![\w@-]|\.\w)")
			text = pattern.sub(
				lambda m: m.group() if m.group() not in known else self._hash_value(m.group(), known[m.group()]),
				text)
		return self.encrypt(text)

	def decrypt(self, text: str) -> str:
		"""Restore original sensitive values from placeholders.

		Handles full placeholders ``[TYPE:hash]``, their bracket-stripped form ``TYPE:hash`` and
		bare hashes. Done in a single pass (restored values are never re-scanned), longest token
		first, and bare forms only when not touching a letter or digit, so a hash inside a longer
		token is kept.
		"""
		if not text:
			return text

		def _restore(match):
			token = match.group()
			if token in self.pii_map:
				return self.pii_map[token]
			if f"[{token}]" in self.pii_map:
				return self.pii_map[f"[{token}]"]
			return self.hash_map.get(token.strip("[]").rsplit(":", 1)[-1], token)

		return _DECRYPT_TOKEN_RE.sub(_restore, text)


def _decrypt_dict(d: Dict, encryptor: Any) -> Dict:
	"""Recursively decrypt all string values in a dict.

	Args:
		d: Dictionary to decrypt
		encryptor: SensitiveDataEncryptor instance

	Returns:
		Decrypted dictionary
	"""
	# Backstop: callers should pass a dict, but a non-dict (e.g. an LLM that
	# stringified an object arg) must not raise `.items()` here — return it
	# unchanged rather than crash the whole action.
	if not isinstance(d, dict):
		return d
	result = {}
	for k, v in d.items():
		if isinstance(v, str):
			result[k] = encryptor.decrypt(v)
		elif isinstance(v, dict):
			result[k] = _decrypt_dict(v, encryptor)
		elif isinstance(v, list):
			result[k] = [
				encryptor.decrypt(i) if isinstance(i, str)
				else _decrypt_dict(i, encryptor) if isinstance(i, dict)
				else i
				for i in v
			]
		else:
			result[k] = v
	return result
