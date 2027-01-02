"""Placeholders for sensitive values in what the `ai` task sends to a model."""
import hashlib
import ipaddress
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

import phonenumbers
import tldextract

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
# Credential flags of a command line (`curl -u user:pass`, `--password pass`). A `-u` value with `://` is a URL.
_CLI_USER_FLAG = r"(?:^|(?<=\s))(?:-u|--user|--proxy-user|-U)\s+"
_CLI_PASS_FLAG = r"(?:^|(?<=\s))--pass(?:word)?(?:=|\s+)"


def _kv_pattern(keys: str, eq_only_keys: Optional[str] = None, serialized: bool = False) -> re.Pattern:
	"""Build a ``key=value`` / ``key: value`` pattern; the value is one of the groups ``v1``..``v12``.

	In ``serialized`` (JSON) text an unquoted value also ends at an escaped line break (``\\n``, not ``\\\\n``):
	elsewhere a backslash then ``n`` is part of the value."""
	# A serialized backslash pair is consumed as one escape, so ``\\n`` never reads as a line break.
	rest = r"(?:\\\\|\\(?![nr])|[^\s\"'&;<>\\])" if serialized else r"[^\s\"'&;<>]"

	def _eq(a, b, c, d):
		# key=value (query strings, env files, CLI flags); `==` is a comparison, not a value
		return (r"[ \t]*=(?!=)[ \t]*(?:" + _KV_QUOTED.format(a, b, d)
			+ r"|(?P<" + c + r">" + rest.replace("<>", ",<>=") + rest + r"*))")
	body = (
		keys + r"(?:" + _eq("v1", "v2", "v3", "v10")
		# key: value / "key": "value" (JSON, YAML, headers, tool output like `login: x password: y`).
		# A bare 12-hex value is a bracket-stripped placeholder hash, never re-encrypted.
		+ r"|(?:\\?[\"'])?[ \t]*:[ \t]*(?:" + _KV_QUOTED.format("v4", "v5", "v11")
		+ r"|(?![0-9a-f]{12}(?![0-9A-Za-z]))(?P<v6>" + rest.replace("<>", ",<>") + r"+))"
		r")"
	)
	if eq_only_keys:
		body = r"(?:" + body + r"|" + eq_only_keys + _eq("v7", "v8", "v9", "v12") + r")"
	return re.compile(_KV_START + body, re.IGNORECASE)


def _token_formats() -> str:
	"""The alternation of the API key and token formats listed in ``token_formats.txt``."""
	lines = (Path(__file__).parent / "token_formats.txt").read_text().splitlines()
	return "|".join(line.split(None, 1)[1] for line in lines if line.strip() and not line.startswith("#"))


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
	# Well-known API key / token formats (token_formats.txt), not inside a longer token. The start
	# is _AFTER_ESCAPE or a non-token char, as one lookbehind: one assertion per position is faster.
	"token": re.compile(
		r"(?<![A-Za-z0-9_-](?<!\\[bfnrt])(?<!\\u[0-9A-Fa-f]{4}))(?:" + _token_formats() + r")(?![A-Za-z0-9_-])"
	),
	"kv_password": _kv_pattern(_KV_PASSWORD_KEYS, _KV_PASSWORD_EQ_KEYS),
	"kv_secret": _kv_pattern(_KV_SECRET_KEYS),
	# Command line credentials: the password of `-u user:pass`, the value of `--password`, quoted or not. The quote
	# groups are unnamed (\1, \4): only the value groups are named.
	"cli_password": re.compile(
		_CLI_USER_FLAG + r"(?:([\"'])[^:\"'/]*:(?!//)(?P<v1>[^\"']+)\1|[^:\s\"'/]+:(?!//)(?P<v2>\S+))"
		r"|" + _CLI_PASS_FLAG + r"(?:([\"'])(?P<v3>[^\"']+)\4|(?P<v4>[^\s\"']\S*))"
	),
	# Starts only at the beginning of a run of local-part chars (not at every \b inside it), so a
	# long run with no ``@`` is scanned once instead of once per word boundary. Leading
	# punctuation is trimmed from the match before encryption.
	"email": re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
	# IBAN, card and phone numbers, MAC addresses: shapes ports, versions, sizes and timestamps do
	# not take, then a checksum or table check in _VALID. They run before ipv4 so a dotted phone
	# number is never half-matched as an address.
	"iban": re.compile(
		r"(?<![0-9A-Za-z])[A-Z]{2}[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)(?![0-9A-Za-z])"
	),
	"card": re.compile(
		r"(?<![0-9A-Za-z_.,:/+-])(?<![0-9][ -])[0-9](?:[ -]?[0-9]){12,18}(?![0-9A-Za-z_])(?![ .,:-]?[0-9])"
	),
	# International form only (``+`` and a country code): local formats look like ports, versions and sizes.
	# A candidate is then checked against its country's numbering plan (_is_phone).
	"phone": re.compile(
		r"(?<![0-9A-Za-z_+])\+[1-9][0-9]{0,2}(?:[ .-]?\([0-9]{1,4}\))?[ .-]?[0-9]{1,14}(?:[ .-][0-9]{1,6})*"
		r"(?![0-9A-Za-z_])(?![ .-]?[0-9])"
	),
	# Six hex pairs with one separator throughout, or the dotted ``aabb.ccdd.eeff`` form; not part of a
	# longer colon/dash/dot run (IPv6 address, certificate fingerprint).
	"mac": re.compile(
		r"(?<![0-9A-Za-z:.-])(?:[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}"
		r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Za-z:]|[.-][0-9A-Za-z])"
	),
	# IPv6 candidates (incl. compressed `::` and IPv4-embedded forms); each match is checked
	# with ipaddress before it is encrypted, so times, MACs and the like are left alone.
	# Runs before ipv4 so `::ffff:10.0.0.1` is encrypted whole.
	"ipv6": re.compile(
		r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}"
		r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}|[0-9A-Fa-f]{0,4})"
		r"(?![0-9A-Za-z:])"
	),
	# Not inside a word or a longer dotted number (``06.12.34.56.78``); ``_`` does not count
	# (``ip_10.0.0.1``), unlike a word boundary. One trailing ``.port`` is allowed (``10.0.0.5.443``,
	# packet capture logs). An octet has no leading zero.
	"ipv4": re.compile(
		r"(?<![0-9A-Za-z])(?<![0-9]\.)(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
		r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9A-Za-z])(?!\.[0-9]+\.[0-9])(?!\.[0-9]{6})"
	),
	# A match starts only where a dotted run starts: restarting at every label is quadratic on long runs.
	"host": re.compile(
		r"(?<![A-Za-z0-9_-])(?<![A-Za-z0-9_-]\.)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[a-zA-Z]{2,}\b"),
}
# The patterns of serialized (JSON) text, i.e. tool results: there a key/value secret ends at an escaped line break.
_SERIALIZED_PATTERNS = {**PII_PATTERNS, "kv_password": _kv_pattern(_KV_PASSWORD_KEYS, _KV_PASSWORD_EQ_KEYS, True),
                        "kv_secret": _kv_pattern(_KV_SECRET_KEYS, serialized=True)}

# Placeholder type minted for each pattern (default: the pattern name). Kept to a few types
# so the model can still tell a password from another secret.
PII_TYPES = {
	"private_key": "secret",
	"auth_header": "secret",
	"url_password": "password",
	"token": "secret",
	"kv_password": "password",
	"kv_secret": "secret",
	"cli_password": "password",
	"target": "host",  # a run target the host pattern misses, matched literally (add_hosts)
}

# File extensions that are never TLDs — prevents hex hash filenames (e.g. sha1.txt) from
# being treated as hostnames by the host pattern.
_FAKE_HOST_EXTENSIONS = frozenset({
	'txt', 'json', 'xml', 'xsl', 'xslt', 'html', 'htm', 'log', 'csv', 'md',
	'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf',
	'py', 'js', 'ts', 'sh', 'bash', 'rb', 'php', 'go', 'rs', 'java', 'c', 'h', 'cpp',
	'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'pdf',
	'zip', 'tar', 'gz', 'bz2', 'xz', 'mp3', 'mp4',
})


# Suffixes of private networks and test names (RFC 2606, 6761, 6762, 8375, ICANN .internal, common directory
# domains): no public suffix list has them, yet a name under one is a host.
PRIVATE_SUFFIXES = frozenset({
	'local', 'internal', 'lan', 'corp', 'home', 'intranet', 'localdomain', 'localhost', 'test', 'example', 'invalid',
	'arpa',
})
# The public suffix list bundled with the package: a check never fetches it, nor writes a cache.
_PUBLIC_SUFFIXES = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


# The patterns of credentials: what mask_secrets masks.
SECRET_TYPES = ("private_key", "auth_header", "url_password", "token", "kv_password", "kv_secret", "cli_password")
SECRET_MASK = "[REDACTED]"
# Environment variables whose value is a secret: named like one, or a URL with credentials.
_SECRET_ENV_NAMES = ("KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE")
_URL_CREDENTIALS_RE = re.compile(r"://[^\s:/@]+:[^\s@/]+@")


def has_host_suffix(name: str) -> bool:
	"""Whether a dotted name ends in a public suffix or a private-use one, as a host name does."""
	return name.rsplit('.', 1)[-1].lower() in PRIVATE_SUFFIXES or bool(_PUBLIC_SUFFIXES(name).suffix)


def _is_ipv6(value: str) -> bool:
	"""Whether ``value`` is an IPv6 address with at least one hex digit (not a bare ``::``)."""
	try:
		ipaddress.IPv6Address(value)
	except ValueError:
		return False
	return bool(re.search(r"[0-9A-Fa-f]", value))


def _is_hash_filename(hostname: str) -> bool:
	"""Whether a host match is a hash-named file (``d41d8cd98f00b204e9800998ecf8427e.json``), not a host."""
	label, _, ext = hostname.lower().rpartition('.')
	return ext in _FAKE_HOST_EXTENSIONS and bool(re.fullmatch(r'[0-9a-f]{8,}', label))


# Card schemes: (first digits from, to), lengths. Visa, Mastercard, Amex, Diners Club, Discover, JCB, UnionPay.
_CARD_SCHEMES = (
	((4, 4), (13, 16, 19)), ((51, 55), (16,)), ((2221, 2720), (16,)), ((34, 34), (15,)), ((37, 37), (15,)),
	((300, 305), (14,)), ((36, 36), (14,)), ((38, 39), (14, 16)), ((6011, 6011), (16, 19)), ((644, 649), (16, 19)),
	((65, 65), (16, 19)), ((3528, 3589), (16, 19)), ((62, 62), (16, 17, 18, 19)),
)

# IBAN length by country: the SEPA countries and the other common IBAN countries. A country left out
# is not encrypted; the table keeps the 1-in-97 checksum chance from reaching random upper-case tokens.
_IBAN_LENGTHS = {
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
	"CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
	"FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21,
	"HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MT": 31, "MU": 30, "NL": 18,
	"NO": 15, "PK": 24, "PL": 28, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19,
	"SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "XK": 20,
}


def _is_card(value: str) -> bool:
	"""Whether ``value`` is a card number: usual grouping, a scheme's prefix and length, Luhn checksum."""
	groups = re.split(r"[ -]", value)
	sizes = [len(g) for g in groups]
	grouped = len(groups) == 1 or sizes in ([4, 6, 4], [4, 6, 5]) or (set(sizes[:-1]) == {4} and sizes[-1] <= 4)
	if not grouped or len(set(re.findall(r"[ -]", value))) > 1:
		return False
	digits = "".join(groups)
	if not any(lo <= int(digits[:len(str(lo))]) <= hi and len(digits) in lengths for (lo, hi), lengths in _CARD_SCHEMES):
		return False
	doubled = (d * 2 - 9 if d > 4 else d * 2 for d in map(int, digits[-2::-2]))
	return (sum(map(int, digits[::-2])) + sum(doubled)) % 10 == 0


def _is_iban(value: str) -> bool:
	"""Whether ``value`` is an IBAN: the country's length and the mod-97 checksum."""
	iban = value.replace(" ", "")
	if _IBAN_LENGTHS.get(iban[:2]) != len(iban):
		return False
	return int("".join(str(int(c, 36)) for c in iban[4:] + iban[:4])) % 97 == 1


def _is_phone(value: str) -> bool:
	"""Whether ``value`` is a valid number in the numbering plan of its country code."""
	try:
		return phonenumbers.is_valid_number(phonenumbers.parse(value, None))
	except phonenumbers.NumberParseException:
		return False


def _is_mac(value: str) -> bool:
	"""Whether ``value`` is a MAC address: not one byte repeated (null, broadcast), a hex letter unless colon-separated."""
	octets = re.findall(r"[0-9A-Fa-f]{2}", value)
	return len(set(map(str.lower, octets))) > 1 and (":" in value or bool(re.search(r"[A-Fa-f]", value)))


# Words that follow a secret's key in prose or config ("Token: the one you made", "password: none"), not values.
_NOT_SECRETS = frozenset((
	"a an and are as at be by for in is it no not of on or set the to this that these those there here your "
	"yours their from with what which when will would have been "
	"none null true false undefined empty missing required optional unset hidden redacted"
).split())


def _is_secret_value(value):
	"""Whether a key or header value can be a credential: not short, and not opening on a common word.

	A short value ("1", "the") would be masked wherever it stands, numbers and words of prose included."""
	value = value.strip("\"' ").strip()
	return len(value) >= _MIN_INLINE_SECRET_LEN and value.split(None, 1)[0].lower() not in _NOT_SECRETS


# Checks a whole match must pass to be encrypted.
_VALID = {
	"host": lambda value: has_host_suffix(value) and not _is_hash_filename(value), "ipv6": _is_ipv6,
	"card": _is_card, "iban": _is_iban, "phone": _is_phone, "mac": _is_mac,
	"auth_header": _is_secret_value, "kv_password": _is_secret_value, "kv_secret": _is_secret_value,
	"cli_password": _is_secret_value,
}

# Placeholder types: the ones minted today, plus the custom types found in maps of older sessions.
_PH_TYPES = r"(?:EMAIL|IPV4|IPV6|HOST|SECRET|PASSWORD|IBAN|CARD|PHONE|MAC|CUSTOM_\d+)"

# A placeholder as a model may write it back: ``[HOST:1a2b3c4d5e6f]``, with any alphanumeric hash
# so a garbled one (``[HOST:shhfurirind]``) is caught too, or bracket-stripped with an exact hash.
_PLACEHOLDER_RE = re.compile(
	r"\[" + _PH_TYPES + r":[A-Za-z0-9]+\]"
	r"|\b" + _PH_TYPES + r":[0-9a-f]{12}\b"
)

# A placeholder exactly as minted. encrypt() never matches into one, so a later pattern cannot
# rewrite part of an earlier placeholder.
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
_ESCAPE_SEPARATED = frozenset({"email", "iban", "card", "phone", "mac", "ipv6", "ipv4", "host", "target"})


def _unescaped_view(text: str) -> str:
	r"""Return ``text`` with each backslash escape (but ``\\``) replaced by same-length spaces."""
	if "\\" not in text:
		return text
	return _ESCAPE_RE.sub(lambda m: m.group() if m.group() == "\\\\" else " " * len(m.group()), text)


# Characters a hostname can hold: a host value is replaced only where none of them touches it.
_HOSTNAME_CHAR = r"[A-Za-z0-9_-]"


def _missed_host(target: str) -> Optional[str]:
	"""The host of a target (name, ``host:port``, URL) when no pattern would encrypt it (``localhost``), else None."""
	try:
		ipaddress.ip_network(target, strict=False)
		return None
	except ValueError:
		pass
	try:
		host = urlsplit(target if "://" in target else f"//{target}").hostname
	except ValueError:
		return None
	if not host or not re.fullmatch(_HOSTNAME_CHAR + r"+(?:\." + _HOSTNAME_CHAR + r"+)*", host):
		return None
	if PII_PATTERNS["ipv4"].fullmatch(host) or (PII_PATTERNS["host"].fullmatch(host) and _VALID["host"](host)):
		return None
	return host


# A secret shorter than this is not replaced inside other text: too likely to hit unrelated text.
_MIN_INLINE_SECRET_LEN = 4


def find_placeholders(value) -> list:
	"""The placeholders left in decrypted tool arguments: ones the map cannot resolve, never to run as is."""
	if isinstance(value, str):
		return list(dict.fromkeys(_PLACEHOLDER_RE.findall(value)))
	children = value.values() if isinstance(value, dict) else value if isinstance(value, (list, tuple)) else ()
	return list(dict.fromkeys(ph for child in children for ph in find_placeholders(child)))


class SensitiveDataEncryptor:
	"""Replace sensitive values in text with ``[TYPE:hash]`` placeholders, and restore them."""

	enabled = True

	def __init__(self, salt: str = "secator_pii_salt") -> None:
		self.salt = salt
		self.pii_map: Dict[str, str] = {}  # placeholder -> original
		self.hash_map: Dict[str, str] = {}  # bare hash -> original
		self.hosts: set = set()  # host values encrypted wherever they stand alone, whatever the patterns say
		self._hosts_re: Optional[re.Pattern] = None

	def add_hosts(self, targets: Iterable[str]) -> None:
		"""Encrypt the hosts of these targets that the patterns miss, as whole host tokens, case-insensitive."""
		hosts = {host for host in map(_missed_host, map(str, targets)) if host} - self.hosts
		if not hosts:
			return
		for host in hosts:  # minted now, so a subagent gets them with the map
			self._hash_value(host, "host")
		self.hosts |= hosts
		alternation = "|".join(re.escape(h) for h in sorted(self.hosts, key=len, reverse=True))
		# A name after a single "/" is a path segment ("/api/v1"), not a host; "//" opens an authority.
		self._hosts_re = re.compile(
			r"(?<![A-Za-z0-9._-])(?:(?<=//)|(?<!/))(?:" + _HOSTNAME_CHAR + r"+\.)*(?:" + alternation + r")"
			r"(?!" + _HOSTNAME_CHAR + r"|\." + _HOSTNAME_CHAR + r")",
			re.IGNORECASE)

	def _hash_value(self, value: str, pii_type: str) -> str:
		"""Mint (and record) the placeholder of a value. Stored sessions depend on this exact recipe."""
		hash_value = hashlib.sha256(f"{self.salt}:{pii_type}:{value}".encode()).hexdigest()[:12]
		placeholder = f"[{pii_type.upper()}:{hash_value}]"
		self.pii_map[placeholder] = value
		self.hash_map[hash_value] = value
		return placeholder

	def _sub_outside_placeholders(self, text: str, pattern: re.Pattern, pii_type: str) -> str:
		"""Replace each match of ``pattern`` by its placeholder, by span, never inside an earlier placeholder."""
		view = _unescaped_view(text) if pii_type in _ESCAPE_SEPARATED else text
		out = []

		def placeholder(match):
			start, end = match.span()
			value_start, value_end = start, end
			if pattern.groupindex:
				# Only the value group is encrypted: the key name or header around it stays readable.
				group = next((g for g in pattern.groupindex if match.group(g)), None)
				if group is None:
					return text[start:end]
				value_start, value_end = match.span(group)
			elif pii_type == "email":
				value_start = end - len(text[start:end].lstrip("._%+-"))
			value = text[value_start:value_end]
			if not value or not _VALID.get(pii_type, bool)(value):
				return text[start:end]
			return text[start:value_start] + self._hash_value(value, PII_TYPES.get(pii_type, pii_type)) + text[value_end:end]

		def sub_range(start, end):
			# Match on the full string bounded by pos/endpos (not a slice), so anchors and
			# lookbehinds still see the real surrounding text.
			last = start
			for match in pattern.finditer(view, start, end):
				out.extend((text[last:match.start()], placeholder(match)))
				last = match.end()
			out.append(text[last:end])

		last = 0
		for minted in _MINTED_PLACEHOLDER_RE.finditer(text):
			sub_range(last, minted.start())
			out.append(minted.group())
			last = minted.end()
		sub_range(last, len(text))
		return "".join(out)

	def encrypt(self, text: str, serialized: bool = False) -> str:
		"""Encrypt all sensitive data in text; ``serialized`` when it is JSON text, like a tool result."""
		if not text:
			return text
		if self._hosts_re:
			text = self._sub_outside_placeholders(text, self._hosts_re, "target")
		for pii_type, pattern in (_SERIALIZED_PATTERNS if serialized else PII_PATTERNS).items():
			text = self._sub_outside_placeholders(text, pattern, pii_type)
		return text

	def encrypt_finding(self, item):
		"""A copy of a secret finding (``tag`` of category ``secret``) with its value replaced everywhere in it."""
		if not isinstance(item, dict) or item.get("_type") != "tag" or item.get("category") != "secret":
			return item
		secret = item.get("value")
		if not isinstance(secret, str) or not secret.strip():
			return item
		placeholder = self._hash_value(secret, "secret")
		# A value too short to be specific is only replaced where it is the whole field.
		inline = len(secret) >= _MIN_INLINE_SECRET_LEN

		def _replace(obj):
			if isinstance(obj, str):
				return placeholder if obj == secret else obj.replace(secret, placeholder) if inline else obj
			if isinstance(obj, dict):
				return {k: _replace(v) for k, v in obj.items()}
			if isinstance(obj, (list, tuple)):
				return [_replace(v) for v in obj]
			return obj

		out = {k: (v if k.startswith("_") else _replace(v)) for k, v in item.items()}
		out["value"] = placeholder
		return out

	def encrypt_known(self, text: str) -> str:
		"""Encrypt text rebuilt from decrypted values: known secrets and passwords are masked first, whole."""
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
		"""Restore the values of ``[TYPE:hash]``, ``TYPE:hash`` and bare-hash tokens, in one pass."""
		if not text:
			return text

		def _restore(match):
			bare = match.group().strip("[]")
			if f"[{bare}]" in self.pii_map:
				return self.pii_map[f"[{bare}]"]
			return self.hash_map.get(bare.rsplit(":", 1)[-1], match.group())

		return _DECRYPT_TOKEN_RE.sub(_restore, text)


class NullEncryptor:
	"""The encryptor of a run with ``sensitive`` off: same interface, text passes through, the maps stay empty."""

	enabled = False

	def __init__(self) -> None:
		self.pii_map: Dict[str, str] = {}
		self.hash_map: Dict[str, str] = {}

	def encrypt(self, text, serialized=False):
		return text

	encrypt_known = encrypt_finding = decrypt = encrypt

	def add_hosts(self, targets):
		pass


def mask_secrets(text: str, types: Iterable[str] = SECRET_TYPES) -> str:
	"""``text`` with credentials replaced by ``SECRET_MASK``, for good: the secret values of the environment, and
	the matches of the ``types`` patterns (the value only: a key name, a user or a host stays readable)."""
	if not text:
		return text
	for name, value in os.environ.items():
		named = any(word in name.upper() for word in _SECRET_ENV_NAMES)
		if len(value) >= 8 and (named or _URL_CREDENTIALS_RE.search(value)):
			text = text.replace(value, SECRET_MASK)
	masker = SensitiveDataEncryptor()
	for pii_type in types:
		text = masker._sub_outside_placeholders(text, PII_PATTERNS[pii_type], pii_type)
	return _MINTED_PLACEHOLDER_RE.sub(lambda m: SECRET_MASK if m.group() in masker.pii_map else m.group(), text)


def _decrypt_dict(d: Dict, encryptor: Any) -> Dict:
	"""Decrypt every string of a dict, keys and nested containers included; a non-dict (a stringified argument) is returned as is."""  # noqa: E501
	def decrypt(value):
		if isinstance(value, str):
			return encryptor.decrypt(value)
		if isinstance(value, dict):
			return {decrypt(k): decrypt(v) for k, v in value.items()}
		if isinstance(value, (list, tuple)):
			return type(value)(decrypt(v) for v in value)
		return value

	return decrypt(d) if isinstance(d, dict) else d
