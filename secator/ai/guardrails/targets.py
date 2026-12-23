"""Network targets: the forms a target is matched under, and the target an argument names."""
import fnmatch
import ipaddress
import os
import posixpath
import re
from urllib.parse import urlparse

from secator import utils
from secator.ai.encryption import has_host_suffix
from secator.scope import target_host

URL_RE = re.compile(r'https?://[^\s\'"]+')

# Code hosts are tooling, not targets: allowed unless a deny rule or an out-of-scope entry names them.
CODE_HOSTS = (
	'github.com', '*.github.com', '*.githubusercontent.com', 'gitlab.com', '*.gitlab.com', 'bitbucket.org',
	'*.bitbucket.org',
)

# A value only known at run time or listed in a file: never in scope, put to the user, approved for one action.
UNVERIFIED = '<unverified '

# File names that look like hosts (their extension is also a TLD).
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
_HOST_LABEL_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_-]+)*\.?$')
_SCHEME_RE = re.compile(r'^([A-Za-z][A-Za-z0-9+.-]*)://')
_IP_INT_RE = re.compile(r'0[xX][0-9a-fA-F]+|0[oO][0-7]+|\d+')
_DOTTED_ODD_RE = re.compile(r'(?:0[xX][0-9a-fA-F]+|0[0-7]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|0[0-7]+|\d+)){3}')
_URL_PARTS_RE = re.compile(r'(https?://[^/?#]*)([^?#]*)(.*)', re.S)
_ENCODED_DOT_RE = re.compile(r'%2e', re.I)
_ENCODED_SLASH_RE = re.compile(r'%2f|%5c|\\', re.I)
_ARG_PARTS_RE = re.compile(r'([^/?#]*)([/?#]?)(.*)', re.S)
_TRAILING_ALWAYS = '；;,\'">'
_TRAILING_CLOSERS = {')': '(', ']': '[', '}': '{'}


def unverified(what):
	"""The value standing for something the check cannot read."""
	return f'{UNVERIFIED}{what}>'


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


def _is_ipv6(text):
	try:
		ipaddress.IPv6Address(text.split('%', 1)[0])
		return True
	except ValueError:
		return False


def authority(text):
	"""Canonical ``host``, ``host:port``, ``[v6]`` or ``[v6]:port`` of an authority (userinfo dropped), else None."""
	text = text.rsplit('@', 1)[-1]
	if text.startswith('['):
		inner, closed, rest = text[1:].partition(']')
		if not closed or not _is_ipv6(inner) or (rest and not re.fullmatch(r':\d{1,5}', rest)):
			return None
		return f'[{inner}]{rest}'
	if text.count(':') > 1:
		return text if _is_ipv6(text) else None
	host, sep, port = text.partition(':')
	if (sep and not re.fullmatch(r'\d{1,5}', port)) or not _HOST_LABEL_RE.match(host):
		return None
	host = host.rstrip('.').lower()
	return f'{host}{sep}{port}' if host else None


def host_of(canonical):
	"""A canonical authority without its port (a bare IPv6 literal stays whole)."""
	if canonical.startswith('['):
		return canonical[:canonical.index(']') + 1]
	return canonical.split(':', 1)[0] if canonical.count(':') == 1 else canonical


def _scheme_authority(value):
	"""Authority of a UNC or non-HTTP ``scheme://`` token ('' when it has no valid host), None for any other token."""
	if value.startswith('\\\\'):
		rest = re.sub(r'\\+', '/', value.lstrip('\\'))
	elif is_share(value):
		rest = value[2:]
	else:
		scheme = _SCHEME_RE.match(value)
		if not scheme or scheme.group(1).lower() in ('http', 'https'):
			return None
		rest = value[scheme.end():]
	return authority(re.split(r'[/?#]', rest, maxsplit=1)[0]) or ''


def is_share(arg):
	"""True for a ``//x`` token: a share for SMB tools, a path for everything else."""
	return arg.startswith('//') and not arg.startswith('///')


def _debracket_authority(url):
	"""Strip an UNBALANCED ``[``/``]`` from an http(s) URL's authority. A stray bracket (e.g. a model that
	wrote ``https://[host/path``) makes the whole target unparseable, which hides the real host from the
	scope check; a valid ``[IPv6]`` authority is balanced, so it is left untouched."""
	match = re.match(r'(https?://)([^/?#]*)(.*)', url, re.I)
	if not match:
		return url
	scheme, authority, rest = match.groups()
	if authority.count('[') == authority.count(']'):
		return url
	return scheme + authority.replace('[', '').replace(']', '') + rest


def normalize_target(value):
	"""The form a target is shown, approved and checked in: UNC and non-HTTP URLs collapse to their authority."""
	value = (value or '').strip()
	scheme = _SCHEME_RE.match(value)
	if scheme and scheme.group(1).lower() in ('http', 'https'):
		return _debracket_authority(scheme.group().lower() + value[scheme.end():])
	return _scheme_authority(value) or value


def _normal_url(url):
	"""An HTTP(S) URL with the dot segments of its path resolved, as a client sends it."""
	origin, path, rest = _URL_PARTS_RE.match(url).groups()
	decoded = _ENCODED_SLASH_RE.sub('/', _ENCODED_DOT_RE.sub('.', path))
	if not re.search(r'(?:^|/)\.{1,2}(?:/|$)|//', decoded):
		return url
	resolved = '/' + posixpath.normpath(decoded).lstrip('/')
	return origin + resolved + ('/' if decoded.endswith('/') and resolved != '/' else '') + rest


def target_forms(value):
	"""Every spelling a target is looked up as, most specific first; [] when no host can be read from a URL."""
	value = normalize_target(value)
	if not value.startswith(('http://', 'https://')):
		canon = authority(value)
		return list(dict.fromkeys([value] + ([canon, host_of(canon)] if canon else [])))
	url = _normal_url(strip_trailing_delims(value))
	if re.search(r'[\\\s]', _URL_PARTS_RE.match(url).group(1)):  # clients disagree on where such a host ends
		return []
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


def is_loopback(value):
	"""True when a host, authority or HTTP(S) URL names ``localhost`` or a loopback address."""
	for form in target_forms(value):
		host = '' if '://' in form else host_of(authority(form) or '').strip('[]').split('%', 1)[0]
		ip = normalize_ip(host) if host else None
		if host == 'localhost' or (ip is not None and ip.is_loopback):
			return True
	return False


def is_code_host(form):
	"""True when a looked-up form is on a code host."""
	host = target_host(form)
	return bool(host) and any(fnmatch.fnmatch(host, pattern) for pattern in CODE_HOSTS)


def sandbox_has_private_loopback():
	"""True when the shell sandbox has its own network namespace, so its loopback is not the worker's."""
	network = os.environ.get('SECATOR_AI_SANDBOX_NETWORK', '').strip().lower()
	return not (network == 'host' or network.startswith('container:'))


def is_scopable(form):
	"""True when a looked-up form is something a scope can name: a network host, address or range."""
	if form.startswith(UNVERIFIED):
		return False
	return bool(target_host(form)) or utils.classify_target(form, resolve=False).type == utils.CIDR_RANGE


def is_path(text):
	"""True when an argument is written as a path."""
	return text.startswith(('/', './', '../', '~')) or text in ('.', '..')


def is_file_name(text):
	"""True when a dotted name reads as a file or a code member rather than a host."""
	return text.lower().endswith(NON_TARGET_EXTS) or bool(_CODE_MEMBER_RE.match(text))


def arg_target(text, labels=False):
	"""The target an argument names when read as a host: a URL, ``host[:port]``, ``user@host``, ``host:path``,
	``host/path``, an address in any encoding, a range. None when it is not one (a single label counts on request)."""
	scheme = _SCHEME_RE.match(text)
	if scheme and scheme.group(1).lower() in ('http', 'https'):
		return strip_trailing_delims(text)
	if scheme or text.startswith('\\\\'):
		return _scheme_authority(text) or None
	text = text.rsplit('@', 1)[-1]
	if _IP_INT_RE.fullmatch(text):
		return text if (1 << 24) <= int(normalize_ip(text) or 0) < (1 << 32) else None
	head, sep, rest = _ARG_PARTS_RE.match(text).groups()
	canon = authority(head)
	if canon is None and ':' in head:  # `host:path`, `host::module`, `[v6]:path`
		canon, sep = authority(head[:head.find(']') + 1] or head.split(':', 1)[0]), ''
	if canon is None:
		return None
	host = host_of(canon)
	numeric = host.replace('.', '').isdigit()
	if (numeric and normalize_ip(host) is None) or not (labels or numeric or '.' in host or ':' in host):
		return None
	if sep == '/' and rest.isdigit():  # a range: never reduced to its first host
		return text
	return f'http://{text}' if sep else canon


def loose_target(text, known=()):
	"""The target an argument of unknown role names: a URL, a UNC path, an address, or a dotted name that is not a
	file name and has a public or private-use suffix, or is a ``known`` host or under one (any suffix when None)."""
	target = arg_target(text)
	if target is None or '://' in text or text.startswith('\\\\'):
		return target
	host = target_host(target) or target.split('/', 1)[0]
	if normalize_ip(host) is not None or ':' in host:
		return target
	last = host.rsplit('.', 1)[-1]
	if not last.isalpha() or len(last) < 2 or is_file_name(text):
		return None
	named = known is None or has_host_suffix(host)
	return target if named or any(host == name or host.endswith(f'.{name}') for name in known) else None
