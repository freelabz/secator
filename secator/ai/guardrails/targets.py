"""Network targets: canonical forms, classification, and extraction from a parsed shell command."""
import fnmatch
import ipaddress
import os
import re
import socket
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from secator import utils
from secator.ai.encryption import PII_PATTERNS
from secator.scope import target_host

URL_RE = re.compile(r'https?://[^\s\'"]+')

# Code hosts are tooling, not targets: allowed ahead of every deny rule and scope (owner decision).
ALWAYS_ALLOWED_HOSTS = (
	'github.com', '*.github.com', 'raw.githubusercontent.com', 'codeload.github.com', 'gist.github.com',
	'objects.githubusercontent.com', 'gitlab.com', '*.gitlab.com', 'bitbucket.org', '*.bitbucket.org',
)

# A target only known at run time or listed in a file: never in scope, always put to the user.
UNVERIFIED = '<unverified target'
EXPANSION_MARKER = UNVERIFIED + ' '
_SHELL_EXPANSION_RE = re.compile(r'`|\$[^0-9@*#]')
_TARGET_FILE_RE = re.compile(r'(?:^|\s)(?:-iL|--target-file)(?:=|\s)')
_TARGET_FILE_FLAGS = {'curl': ('-K', '--config'), 'wget': ('-i', '--input-file')}

# Commands that connect out: a file- or code-looking argument is still a possible host for them.
NETWORK_CMDS = frozenset({
	'curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'tftp', 'ssh', 'scp', 'sftp', 'rsync', 'ping',
	'ping6', 'traceroute', 'mtr', 'dig', 'host', 'nslookup', 'whois', 'nmap', 'masscan', 'rustscan', 'zmap', 'httpx',
	'httprobe', 'nuclei', 'nikto', 'sqlmap', 'gobuster', 'feroxbuster', 'ffuf', 'dirb', 'dirsearch', 'wfuzz', 'hydra',
	'medusa', 'wpscan', 'amass', 'subfinder', 'openssl', 'redis-cli', 'mysql', 'psql', 'mongosh', 'smbclient',
	'crackmapexec', 'nxc', 'impacket-smbclient', 'evil-winrm', 'kubectl', 'aws', 'rpcclient', 'smbmap', 'smbget',
	'smbcacls', 'nmblookup', 'enum4linux', 'enum4linux-ng',
})
# Pseudo command: its arguments are values a script may connect to.
REACHES = '<reaches>'
NETWORK_CMDS |= {REACHES}
# Commands whose plain argument is a host, so a single-label name counts (`ssh fileserver`).
HOST_ARG_CMDS = frozenset({
	'curl', 'wget', 'ssh', 'sftp', 'telnet', 'ftp', 'tftp', 'nc', 'ncat', 'netcat', 'ping', 'ping6', 'traceroute',
	'mtr', 'nmap', 'masscan', 'dig', 'host', 'nslookup', 'whois',
})
# For these a `//host/share` argument is a share; for every other command it is a local path.
UNC_CMDS = frozenset({
	'smbclient', 'impacket-smbclient', 'rpcclient', 'smbmap', 'smbget', 'smbcacls', 'nmblookup', 'enum4linux',
	'enum4linux-ng', 'crackmapexec', 'nxc', 'mount.cifs',
})
CONTAINER_CLIS = ('docker', 'podman')

# File names that look like hosts and may even resolve (their extension is also a TLD).
NON_TARGET_EXTS = (
	'.py', '.sh', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.vue', '.go', '.rs', '.rb', '.php', '.java', '.kt',
	'.c', '.cc', '.cpp', '.h', '.hpp', '.cs', '.swift', '.lua', '.pl', '.r', '.scala', '.clj', '.ex', '.exs', '.dart',
	'.txt', '.md', '.rst', '.json', '.jsonl', '.yaml', '.yml', '.xml', '.csv', '.tsv', '.log', '.conf', '.cfg',
	'.ini', '.toml', '.env', '.lock', '.sql', '.html', '.htm', '.css', '.scss', '.less', '.properties', '.gradle',
	'.bat', '.ps1', '.ipynb', '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war', '.pdf',
	'.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.mp4', '.mov', '.woff', '.woff2', '.ttf', '.map',
	'.min', '.bak', '.tmp', '.swp', '.pyc', '.class', '.so', '.dll', '.bin', '.dat', '.lst', '.list', '.out',
	'.pcap', '.nmap', '.gnmap', '.db', '.key', '.pem', '.crt', '.cer', '.csr', '.pub', '.nse', '.rc',
)
_CODE_MEMBER_RE = re.compile(r'^[A-Z][A-Za-z0-9]*\.[a-z][A-Za-z0-9_]*$')
_CIDR_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$')
_SINGLE_LABEL_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_-]*')
_HOST_LABEL_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_-]+)*\.?$')
_SCHEME_RE = re.compile(r'^([A-Za-z][A-Za-z0-9+.-]*)://')
_HOME_RE = re.compile(r'^\$(HOME\b|\{HOME\})')
_IP_INT_RE = re.compile(r'0[xX][0-9a-fA-F]+|0[oO][0-7]+|\d+')
_DOTTED_ODD_RE = re.compile(r'(?:0[xX][0-9a-fA-F]+|0[0-7]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|0[0-7]+|\d+)){3}')
_TRAILING_ALWAYS = '；;,\'">'
_TRAILING_CLOSERS = {')': '(', ']': '[', '}': '{'}


def is_always_allowed(value):
	"""True when the target's host is a code host."""
	host = target_host(value)
	return bool(host) and any(fnmatch.fnmatch(host, pattern) for pattern in ALWAYS_ALLOWED_HOSTS)


def strip_trailing_delims(value):
	"""Drop the shell or sentence punctuation an extracted URL may end with (an unbalanced closer included)."""
	while value:
		last = value[-1]
		if last not in _TRAILING_ALWAYS and not (
				last in _TRAILING_CLOSERS and value.count(last) > value.count(_TRAILING_CLOSERS[last])):
			break
		value = value[:-1]
	return value


def normalize_ip(candidate):
	"""The address a string encodes (decimal, hex or octal integer, dotted hex / octal, mapped IPv6), else None."""
	text = candidate.strip()
	if text.startswith('[') and text.endswith(']'):
		text = text[1:-1]
	try:
		ip = ipaddress.ip_address(text)
	except ValueError:
		try:
			if _IP_INT_RE.fullmatch(text):
				ip = ipaddress.ip_address(int(text, 0) if text[:2].lower() in ('0x', '0o') else int(text))
			elif _DOTTED_ODD_RE.fullmatch(text):
				octets = [int(p, 0) if p[:2].lower() == '0x' else int(p, 8) if p.startswith('0') and len(p) > 1 else int(p)
				          for p in text.split('.')]
				ip = ipaddress.ip_address('.'.join(str(o) for o in octets))
			else:
				return None
		except ValueError:
			return None
	if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
		return ip.ipv4_mapped
	return ip


def canonical_authority(authority):
	"""Canonical ``host``, ``host:port``, ``[v6]`` or ``[v6]:port`` of an authority (userinfo dropped), else None."""
	authority = authority.rsplit('@', 1)[-1]
	if authority.startswith('['):
		inner, closed, rest = authority[1:].partition(']')
		if not closed or not _is_ipv6(inner) or (rest and not re.fullmatch(r':\d{1,5}', rest)):
			return None
		return f'[{inner}]{rest}'
	if authority.count(':') > 1:
		return authority if _is_ipv6(authority) else None
	host, sep, port = authority.partition(':')
	if (sep and not re.fullmatch(r'\d{1,5}', port)) or not _HOST_LABEL_RE.match(host):
		return None
	host = host.rstrip('.').lower()
	return f'{host}{sep}{port}' if host else None


def _is_ipv6(text):
	try:
		ipaddress.IPv6Address(text.split('%', 1)[0])
		return True
	except ValueError:
		return False


def bare_host(authority):
	"""A canonical authority without its port (a bare IPv6 literal stays whole)."""
	if authority.startswith('['):
		return authority[:authority.index(']') + 1]
	return authority.split(':', 1)[0] if authority.count(':') == 1 else authority


def authority_form_host(value):
	"""Authority of a UNC or non-HTTP ``scheme://`` token ('' when it has no valid host), None for any other token."""
	value = value.strip()
	if value.startswith('\\\\'):
		rest = re.sub(r'\\+', '/', value.lstrip('\\'))
	elif is_slash_unc(value):
		rest = value[2:]
	else:
		scheme = _SCHEME_RE.match(value)
		if not scheme or scheme.group(1).lower() in ('http', 'https'):
			return None
		rest = value[scheme.end():]
	return canonical_authority(re.split(r'[/?#]', rest, maxsplit=1)[0]) or ''


def normalize_target(value):
	"""The form a target is shown, approved and checked in: UNC and non-HTTP URLs collapse to their authority."""
	value = (value or '').strip()
	scheme = _SCHEME_RE.match(value)
	if scheme and scheme.group(1).lower() in ('http', 'https'):
		return scheme.group().lower() + value[scheme.end():]
	return authority_form_host(value) or value


def target_forms(value):
	"""Every spelling a target is looked up as, most specific first; [] when no host can be read from a URL."""
	value = normalize_target(value)
	if not value.startswith(('http://', 'https://')):
		canon = canonical_authority(value)
		return list(dict.fromkeys([value] + ([canon, bare_host(canon)] if canon else [])))
	url = strip_trailing_delims(value)
	forms = [url] if target_host(url) else []
	try:
		parsed = urlparse(url)
		host = parsed.hostname
	except ValueError:
		return forms
	if host:
		forms.append(host)
		try:
			forms += [f'{host}:{parsed.port}'] if parsed.port else []
		except ValueError:  # a malformed port: the host is still scoped
			pass
	return forms


def is_ip_literal(value):
	"""True for an IPv4 or IPv6 literal, optionally bracketed and / or with a port."""
	host = value[1:].split(']', 1)[0] if value.startswith('[') else bare_host(value)
	try:
		ipaddress.ip_address(host.split('%', 1)[0])
		return True
	except ValueError:
		return False


def is_loopback(value):
	"""True when a host, authority or HTTP(S) URL names ``localhost`` or a loopback address."""
	value = strip_trailing_delims((value or '').strip())
	if value.lower().startswith(('http://', 'https://')):
		try:
			host = urlparse(value).hostname
		except ValueError:
			return False
	else:
		canon = canonical_authority(value)
		host = bare_host(canon).strip('[]') if canon else None
	if not host:
		return False
	host = host.lower().rstrip('.')
	if host == 'localhost':
		return True
	try:
		return ipaddress.ip_address(host.split('%', 1)[0]).is_loopback
	except ValueError:
		return False


def sandbox_has_private_loopback():
	"""True when the shell sandbox has its own network namespace, so its loopback is not the worker's."""
	network = os.environ.get('SECATOR_AI_SANDBOX_NETWORK', '').strip().lower()
	return not (network == 'host' or network.startswith('container:'))


def expand_home(path):
	"""A path with a leading ``$HOME`` written as ``~``."""
	return _HOME_RE.sub('~', path)


def is_file_path(value, cwd=''):
	"""True when a token is a local path: an explicit path prefix, or a file (or its folder) that exists."""
	value = expand_home(value)
	if value.startswith(('http://', 'https://', 'ftp://')):
		return False
	if value.startswith(('/', '~/', './', '../')) or value in ('~', '.', '..'):
		return True
	try:
		# After a `cd` the file may be in either directory: both count.
		return any(path.exists() or ('/' in value and path.parent.exists()) for path in {Path(cwd, value), Path(value)})
	except (OSError, ValueError):
		return False


def is_scopable(form):
	"""True when a looked-up form is something a scope can name: a network host, address or range."""
	if form.startswith(UNVERIFIED):
		return False
	return bool(target_host(form)) or utils.classify_target(form, resolve=False).type == utils.CIDR_RANGE


def is_target_value(value, single_label=True):
	"""True when a value handed to a runner is a network target (a single-label name included, when asked)."""
	kind = utils.classify_target(value, resolve=False).type
	if kind in utils.NETWORK_TYPES or authority_form_host(value):
		return True
	return single_label and kind == utils.SLUG and bool(_SINGLE_LABEL_RE.fullmatch(value))


def is_network_target(value):
	"""True when a token is shaped like an IP, CIDR, host, host:port or URL."""
	if ' ' in value.strip() or not any(ch in value for ch in './:'):
		return False
	return utils.classify_target(value, resolve=False).type in utils.NETWORK_TYPES


@lru_cache(maxsize=256)
def resolves(hostname):
	"""True when a hostname resolves."""
	try:
		socket.gethostbyname(hostname)
		return True
	except (socket.gaierror, UnicodeError):
		return False


def is_slash_unc(arg):
	"""True for a ``//x`` token: a share for SMB tools, a path for everything else."""
	arg = arg.strip()
	return arg.startswith('//') and not arg.startswith('///')


def cmd_basename(cmd):
	"""Last path segment of a command token, lowercased."""
	return cmd.rsplit('/', 1)[-1].lower()


def structural_target(arg, network, base=''):
	"""Target carried by a UNC or non-HTTP scheme argument, or None."""
	host = authority_form_host(arg)
	if not host:
		return None
	if network and (base in UNC_CMDS or not is_slash_unc(arg)):
		return host
	bare = target_host(host) or host
	if is_ip_literal(host) or bare.lower() == 'localhost' or '.' in bare.strip('.'):
		return host
	return None


def is_path_free_target(arg, base):
	"""True when an argument is a target that can never be a local path."""
	if not structural_target(arg, base in NETWORK_CMDS, base):
		return False
	return base in UNC_CMDS or not is_slash_unc(arg)


def _user_host(arg):
	"""Host of an ``user@host[:port|:/path]`` argument."""
	host = arg.rsplit('@', 1)[1]
	if host.startswith('[') and ']' in host:
		end = host.index(']') + 1
		return host if re.fullmatch(r'(?::\d{1,5})?', host[end:]) else host[:end]
	if host.count(':') > 1 and canonical_authority(host):
		return host
	head, sep, tail = host.partition(':')
	return head if sep and not re.fullmatch(r'\d{1,5}', tail) else host


def _arg_target(arg, base, network, parsed):
	"""The target one command argument names, or None."""
	if arg.startswith('-'):
		return None
	structural = structural_target(arg, network, base)
	if structural or authority_form_host(arg) == '':  # a scheme with no host (`file:///x`) names no target
		return structural
	url = URL_RE.search(arg)
	if url:
		return strip_trailing_delims(url.group())
	if is_file_path(arg) or arg in parsed.names:
		return None
	file_like = arg.lower().endswith(NON_TARGET_EXTS) or bool(_CODE_MEMBER_RE.match(arg))
	if (file_like and not network) or any(arg in path for path, _ in parsed.paths):
		return None
	if _CIDR_RE.match(arg):
		return arg
	if '@' in arg and '://' not in arg:
		host = _user_host(arg)
		if is_network_target(host):
			arg = host
		elif network and canonical_authority(host):
			return canonical_authority(host)
	if not is_network_target(arg):
		return None
	# A name that does not resolve is still a target for a command that connects out, unless it is a file name.
	if is_ip_literal(arg) or resolves(arg.rsplit(':', 1)[0]) or (network and not file_like):
		return arg
	return None


def _hidden_targets(tokens, literal):
	"""Targets of a network command only known at run time, or written as one integer."""
	for prev, arg in zip(tokens, tokens[1:]):
		# Next to a literal host, an argument after a flag is taken as that flag's value.
		if literal and (prev.startswith('-') or arg.startswith('-')):
			continue
		host = re.sub(r'^\w+://', '', arg).split('/')[0].rsplit('@', 1)[-1]
		if _SHELL_EXPANSION_RE.search(host):
			yield f'{EXPANSION_MARKER}{arg}>'
		elif _IP_INT_RE.fullmatch(arg) and 1 << 24 <= int(normalize_ip(arg) or 0) < 1 << 32:
			yield arg


def _single_label_host(tokens, parsed):
	"""The single-label host a command with no other target is given, or None."""
	candidates = [
		(prev, arg) for prev, arg in zip(tokens, tokens[1:])
		if _SINGLE_LABEL_RE.fullmatch(arg) and not arg.isdigit() and not is_file_path(arg)
		and not any(arg in path for path, _ in parsed.paths)]
	positional = [arg for prev, arg in candidates if not prev.startswith('-')]
	if positional:
		return positional[0]
	after_flag = [arg for prev, arg in candidates if not prev.startswith('--') and not arg.isupper()]
	return after_flag[-1] if after_flag else None


def _command_arg_targets(cmd, parsed):
	"""Targets named by the arguments of one command."""
	base = cmd_basename(cmd.tokens[0])
	if base in CONTAINER_CLIS and not cmd.contained:
		return []
	if cmd.wrapper:  # `xargs CMD` feeds CMD arguments nobody can read here
		return [f'{UNVERIFIED}s from xargs input>'] if base == 'xargs' and cmd.runs in NETWORK_CMDS else []
	network = base in NETWORK_CMDS
	found = [t for t in (_arg_target(arg, base, network, parsed) for arg in cmd.tokens[1:]) if t]
	if network:
		found += list(_hidden_targets(cmd.tokens, bool(found)))
	if not found and base in HOST_ARG_CMDS:
		found += filter(None, [_single_label_host(cmd.tokens, parsed)])
	for flag in _TARGET_FILE_FLAGS.get(base, ()):
		if any(arg == flag or arg.startswith(flag + '=') for arg in cmd.tokens[1:]):
			found.append(f'{UNVERIFIED}s from {flag} file>')
	return found


def _outside(match, spans):
	return not any(start <= match.start() and match.end() <= end for start, end in spans)


def command_targets(parsed):
	"""Targets (IPs, hosts, URLs) a parsed shell command reaches, in order of appearance."""
	command = parsed.raw
	found = [t for cmd in parsed.commands for t in _command_arg_targets(cmd, parsed)]
	# Image names and published ports of a container command name local resources, not targets.
	local = [(m.start(), m.end()) for token in set(parsed.local) if token for m in re.finditer(re.escape(token), command)]
	if not parsed.exact:
		found += [m.group() for m in PII_PATTERNS['host'].finditer(command)
		          if _outside(m, local) and resolves(m.group())]
	# A URL or an IPv4 anywhere in the command is a target, wherever it sits (code strings, other schemes).
	found += [strip_trailing_delims(m.group()) for m in URL_RE.finditer(command) if _outside(m, local)]
	for match in PII_PATTERNS['ipv4'].finditer(command):
		ip = match.group()
		if _outside(match, local) and not any(ip in t for t in found) and not any(ip in p for p, _ in parsed.paths):
			found.append(ip)
	if _TARGET_FILE_RE.search(command):
		found.append(f'{UNVERIFIED}s from -iL file>')
	return list(dict.fromkeys(found))
