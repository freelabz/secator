"""Shell commands: what a command line runs, reaches, reads, writes and references."""
import fnmatch
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from shutil import which
from urllib.parse import urlparse

from secator.ai.encryption import PII_PATTERNS
from secator.ai.guardrails import grammar, syntax, targets
from secator.ai.guardrails.grammar import (  # noqa: F401
	CONTAINER_CLIS, EXEC_WRAPPERS, SHELLS, arguments, exec_wrappers, spec_for)
from secator.ai.guardrails.syntax import resolve_path, tail, word  # noqa: F401
from secator.ai.guardrails.targets import unverified

_MAX_NESTING = 8
_SCRIPT_FLAG_RE = re.compile(r'-[a-z]*c[a-z]*')
_SHORT_FLAGS_RE = re.compile(r'-[A-Za-z]+')
_OPTION_RE = re.compile(r'-[A-Za-z]+|--.+', re.S)
_GLOB_RE = re.compile(r'[*?\[]')
_ASSIGNMENT_RE = re.compile(r'[A-Za-z_]\w*=', re.A)
_NUMBERS_RE = re.compile(r'[\d,\-]*')
_URL_ORIGIN_RE = re.compile(r'https?://[^/?#\s]+/')
_PIECE_RE = re.compile(r'\[[^\]]*\]|[^:,]+')
_FORM_FILE_RE = re.compile(r'[^=@<]*(?:=[@<]|@)([^;,]+)')   # curl -F: name=@file / name=<file / @file
_URLENCODE_FILE_RE = re.compile(r'[^=@]*@(.+)', re.DOTALL)   # curl --data-urlencode: @file / name@file only
_DIG_WORD_RE = re.compile(
	r'\+.*|a|aaaa|any|axfr|caa|cname|dnskey|ds|hinfo|ixfr|mx|naptr|ns|nsec|ptr|rrsig|soa|srv|sshfp|tlsa|txt|uri|in|ch|'
	r'type\d+', re.I | re.S)
_MODE_OPTION_RE = re.compile(r'-[rwxXstugo]+')
_NET_DEVICE_RE = re.compile(r'/dev/(?:tcp|udp)/([^/]+)/\w+')   # bash opens a connection for such a redirect
_INTERPRETERS = ('python', 'python3', 'perl', 'ruby', 'node', 'php', 'lua')

# Variables whose value is a secret: named anywhere, they are put to the user.
_SENSITIVE_RE = re.compile(
	r'KEY|SECRET|TOKEN|PASS|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|DSN|_(?:URL|URI|PAT|SK)$', re.I)
_IDENTIFIER_RE = re.compile(r'\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b')
_READS_ENV_BY_NAME = frozenset({'jq', 'awk', 'gawk', 'openssl'})
# Variables that route a command's traffic: the value is a target.
_TARGET_ENV_RE = re.compile(r'(?:https?|ftp|all|socks|rsync)_proxy|DOCKER_HOST', re.I)
# Variables that change which program runs or what it loads: setting one is not modelled.
_UNSAFE_ENV_RE = re.compile(
	r'IFS|ENV|BASH_ENV|CDPATH|HOME|SHELL|SHELLOPTS|BASHOPTS|PS4|PROMPT_COMMAND|GLOBIGNORE|TMPDIR|HOSTALIASES|'
	r'RES_OPTIONS|LOCALDOMAIN|KUBECONFIG|\w*PATH|(?:LD|DYLD|GIT|DOCKER|PYTHON|PERL|RUBY|NODE|JAVA|SSL|CURL|WGET|LESS|'
	r'SSH|RSYNC|NMAP|GCONV|NLS|AWS)\w*|\w*(?:PAGER|EDITOR|VISUAL|ASKPASS|_RSH|_HOME|RC|_OPTS|_OPTIONS|_COMMAND|_CMD|'
	r'_CONFIG\w*|_PROXY)', re.I)

# Programs given to sed, awk and jq: what is not matched here is not understood.
_SED_ADDRESS = r'(?:\d+|\$|/(?:\\.|[^/\\\n])*/[IM]*)'
_SED_COMMAND_RE = re.compile(
	rf'\s*(?:{_SED_ADDRESS}(?:\s*[,~]\s*(?:\+?\d+|\$|/(?:\\.|[^/\\\n])*/[IM]*))?)?\s*!?\s*'
	r'(?:[pdDqQgGhHxnNPlz={}]|[sy](?P<d>[^\w\s\\])(?:\\.|(?!(?P=d)).)*(?P=d)(?:\\.|(?!(?P=d)).)*(?P=d)[gpiIm\d]*)'
	r'\s*(?:;|\n|$|(?=\}))', re.S)
_AWK_PIPE_RE = re.compile(r'\|\s*"((?:\\.|[^"\\])*)"|"((?:\\.|[^"\\])*)"\s*\|\s*getline')
_AWK_IO_RE = re.compile(
	r'system\s*\(|\|&|\|\s*getline|getline\b[^;}\n]*<|printf?\b[^;}\n]*>|ENVIRON|/inet[46]?/|@(?:load|include)|"\s*\|')
_JQ_ENV_RE = re.compile(r'\benv\b|\$ENV|\$__prog|input_filename|\b(?:include|import)\b')
_SSH_OPTIONS = {
	'proxyjump': 'targets', 'hostname': 'target', 'proxycommand': 'script', 'localcommand': 'script',
	'knownhostscommand': 'script', 'sendenv': 'env', 'identityfile': 'read', 'certificatefile': 'read',
	'userknownhostsfile': 'read', 'globalknownhostsfile': 'read', 'controlpath': 'write', 'include': 'ask',
}
_WGETRC = {
	'http_proxy': 'target', 'https_proxy': 'target', 'ftp_proxy': 'target', 'robots': 'data', 'use_proxy': 'data',
	'check_certificate': 'data', 'timeout': 'data', 'tries': 'data', 'user_agent': 'data',
}
_GIT_CONFIG_RE = re.compile(
	r'(?:user|color|advice|init|pull|push|fetch|log|diff|merge|rebase|branch)\.[\w.]+|http\.sslverify|'
	r'safe\.directory|core\.(?:quotepath|autocrlf|filemode|longpaths)|protocol\.version', re.I)
_TAR_CREATES_RE = re.compile(r'-[A-Za-z]*[cru][A-Za-z]*|--create|--append|--update')
_FIND_EXEC = ('-exec', '-execdir', '-ok', '-okdir')
_FIND_FILES = {
	'-fprint': 'write', '-fprint0': 'write', '-fprintf': 'write', '-fls': 'write', '-newer': 'read',
	'-anewer': 'read', '-cnewer': 'read', '-samefile': 'read', '-files0-from': 'read',
}
_SECATOR_RUN = frozenset({'x', 't', 'task', 'w', 'workflow', 's', 'scan'})
_SOCAT_NET_RE = re.compile(
	r'(?:tcp|udp|sctp|ssl|openssl|dtls|proxy|socks4a?|socks5)[46]?(?:-connect|-sendto|-datagram)?', re.I)
_SOCAT_LOCAL_RE = re.compile(r'-|stdio|stdin|stdout|(?:tcp|udp|sctp|ssl|openssl)[46]?-l(?:isten)?', re.I)

# Files holding the secrets of the installation: never read from a shell command, whatever the rules.
_SECRET_FILES = ('.secator/config.yml', '.secator/config.yaml', '.secator/.env')
_PROC_ENVIRON = '/proc/self/environ'
_PROC_TASK_RE = re.compile(r'^/proc/[^/]+(?:/task/[^/]+)?')
_SECRET_FILE_DENIAL = 'Reading secator config/.env files is forbidden — they contain platform secrets.'
_PROC_ENVIRON_DENIAL = 'Reading process environment via /proc is forbidden — it exposes platform secrets.'


@dataclass
class Parsed:
	"""A shell command as the checks see it."""
	raw: str
	exact: bool = True                                # False when the shell parser could not read it
	parser: str = ''                                  # why the parser was not available
	unknown: list = field(default_factory=list)       # what the check does not fully understand
	commands: list = field(default_factory=list)      # token lists of the commands run on the host, nested included
	targets: list = field(default_factory=list)
	names: list = field(default_factory=list)         # dotted names of unknown role: hosts when the run knows them
	resolvers: list = field(default_factory=list)     # name servers a lookup is sent to
	paths: list = field(default_factory=list)         # (resolved path, 'read' | 'write')
	contents: list = field(default_factory=list)      # the paths whose content is read
	env: list = field(default_factory=list)           # secret-looking variables referenced


def parse(command):
	"""Read a shell command once for every check."""
	parsed = Parsed(command)
	script = syntax.read(command)
	parsed.exact, parsed.parser = script.exact, script.parser
	_absorb(script, parsed, False, 0)
	if not script.exact:  # read roughly, a URL may be cut: the ones written in the text are the targets
		urls = [targets.strip_trailing_delims(match.group()) for match in targets.URL_RE.finditer(command)]
		parsed.targets = urls + [target for target in parsed.targets if not any(url.startswith(target) for url in urls)]
	for name in ('unknown', 'targets', 'names', 'resolvers', 'paths', 'contents', 'env'):
		setattr(parsed, name, list(dict.fromkeys(getattr(parsed, name))))
	return parsed


def _absorb(script, parsed, contained, depth):
	"""Add what a script does to the parsed command."""
	parsed.unknown += script.unknown
	assigned = {name for name, _ in script.assigns}
	for name, value in script.assigns:
		_assignment(name, value, parsed)
	for name, indirect in script.reads:
		if indirect:
			parsed.env.append(f'${{!{name}}}')
		elif _SENSITIVE_RE.search(name) and name not in assigned:
			parsed.env.append(name)
	for cmd in script.commands:
		_unfold(cmd, parsed, contained, depth)
	if not contained:
		for access, name, cwds in script.redirects:
			_add_path(parsed, access, name, cwds, True)


def _assignment(name, value, parsed):
	"""A variable set for a command or for the rest of the script: its value may be a target, or change what runs."""
	if _TARGET_ENV_RE.fullmatch(name):
		parsed.targets += [fact for kind, fact in _target(value) if kind == 'target']
	elif name == 'PATH' or _UNSAFE_ENV_RE.fullmatch(name):
		parsed.unknown.append(f'sets {name}')


def _add_path(parsed, access, name, cwds, content):
	if name in ('', '-'):
		return
	if name.dynamic:
		resolved = [unverified(f'path {name}')]
		if name.prefix and content:
			parsed.contents += [resolve_path(name.prefix + 'x', cwd or '')[:-1] + '*' for cwd in cwds]
	elif name.startswith(('/', '~')):
		resolved = [resolve_path(name)]
	else:
		resolved = [unverified(f'path {name}') if cwd is None else resolve_path(name, cwd) for cwd in cwds]
	sockets = [_NET_DEVICE_RE.fullmatch(path) for path in resolved]
	parsed.targets += [match.group(1) for match in sockets if match]
	parsed.paths += [(path, access) for path, socket in zip(resolved, sockets) if not socket]
	if access == 'read' and content:
		parsed.contents += resolved


def _unfold(cmd, parsed, contained, depth, fed=False):
	"""Add what one command does: a wrapper is replaced by the command it runs, a script by its commands."""
	if depth > _MAX_NESTING:
		return parsed.unknown.append('commands nested too deep')
	for name, value in cmd.assigns:
		_assignment(name, value, parsed)
	words = cmd.words
	if words[0].dynamic:
		return parsed.unknown.append('a command whose name is built at run time')
	base = cmd_basename(words[0])
	spec, handler = spec_for(base), _HANDLERS.get(base)
	if contained and spec is None and handler is None:  # the image's own entry point: every word is an argument
		words = [word('')] + words
	facts = list(handler(words, cmd.stdin) if handler else _classify(words, spec, base, cmd.stdin))
	runs = [value for kind, value in facts if kind in ('command', 'fed', 'script')]
	wrapper = base in exec_wrappers() and bool(runs)
	if not contained and not (wrapper and parsed.exact):  # read roughly, a wrapper is also checked by its own name
		parsed.commands.append([str(token) for token in words])
	if (spec is None and handler is None) or base in _READS_ENV_BY_NAME:
		parsed.env += [name for token in words for name in _IDENTIFIER_RE.findall(token) if _SENSITIVE_RE.search(name)]
	if fed and not wrapper:
		facts += _fed(spec, cmd.stdin)
	cwds, chdirs = cmd.cwds, ()   # where the command a wrapper runs starts
	for kind, value in facts:
		if kind == 'target':
			parsed.targets.append(value)
		elif kind == 'name':
			parsed.names.append(str(value))
		elif kind == 'resolver':
			parsed.resolvers.append(value)
		elif kind in ('read', 'write'):
			if not contained:
				_add_path(parsed, kind, value, cmd.cwds, base not in grammar.LISTS_ONLY)
		elif kind == 'unknown':
			parsed.unknown.append(value)
		elif kind == 'env':
			parsed.env += [value] if _SENSITIVE_RE.search(value) else []
		elif kind == 'assign':
			_assignment(value.partition('=')[0], tail(value, value.partition('=')[2]), parsed)
		elif kind == 'cwd':
			chdirs += syntax.enter(value, cmd.cwds)  # given twice, one is kept: all are possible
			cwds = tuple(dict.fromkeys(chdirs))
		elif kind in ('command', 'fed', 'contained'):
			inner = replace(cmd, words=value, assigns=(), cwds=cwds)
			_unfold(inner, parsed, contained or kind == 'contained', depth + 1, fed or kind == 'fed')
		elif kind == 'script' and value.dynamic:
			parsed.unknown.append('a command line built at run time')
		elif kind == 'script':
			script = syntax.read(value, cwds, nested=True)
			if not script.exact:
				parsed.unknown.append('a command line that could not be parsed')
			_absorb(script, parsed, contained, depth + 1)


def _fed(spec, stdin):
	"""Facts of a command given arguments nobody can read here (``xargs CMD``); a ``find`` feeds it its roots."""
	if spec is None:
		return [('unknown', 'arguments read from standard input')]
	if spec.net:
		return [('target', unverified('targets from xargs input'))]
	if not {'read', 'write', 'move'} & set(spec.args):
		return []
	if isinstance(stdin, syntax.Command) and stdin.words[0] == 'find':
		return [fact for fact in _find(stdin.words, None) if fact[0] == 'read']
	return [('read', word('xargs input', ''))]


# -- arguments --------------------------------------------------------------------------------------

def _classify(words, spec, base='', stdin=None):
	"""Facts of a command line read with its grammar; with no grammar every argument is read by its shape."""
	if spec is None:
		for value in words[1:]:
			found = list(_loose(value, None, base))
			yield from found or _embedded(value)
		return
	in_place = False
	for kind, value in arguments(words, spec):
		in_place = in_place or kind == 'inplace'
		yield from _place('write' if in_place and kind == 'read' else kind, value, spec, base)
	if spec.stdin and stdin is not None:
		yield from _stdin_targets(stdin)


def _embedded(value):
	"""URLs and addresses inside an argument of a command with no grammar (a code string)."""
	if value.dynamic:
		return
	found = [targets.strip_trailing_delims(match.group()) for match in targets.URL_RE.finditer(value)]
	found += [m.group() for m in PII_PATTERNS['ipv4'].finditer(value) if not any(m.group() in url for url in found)]
	yield from (('target', target) for target in found)


def _stdin_targets(stdin):
	"""Targets a tool reads from its standard input: the words of an ``echo``, anything else is unverified."""
	literal = isinstance(stdin, syntax.Command) and stdin.words[0] == 'echo' and not any(w.dynamic for w in stdin.words)
	if not literal:
		yield 'target', unverified('targets from standard input')
		return
	for value in stdin.words[1:]:
		for item in value.split():
			yield from _target(word(item)) if not item.startswith('-') else ()


def _place(kind, value, spec, base):
	"""Facts of one argument of a given kind."""
	if kind == 'assigns':
		count = next((i for i, token in enumerate(value) if not _ASSIGNMENT_RE.match(token)), len(value))
		yield from (('assign', token) for token in value[:count])
		kind, value = 'command', value[count:]
	if kind in ('command', 'fed'):
		yield from [(kind, value)] if value else []
	elif kind in ('read', 'write', 'script'):
		yield kind, value
	elif kind == 'move':
		yield from (('read', value), ('write', value))
	elif kind in _PLACERS:
		yield from _PLACERS[kind](value)
	elif kind in ('loose', 'unlisted'):
		yield from _loose(value, spec, base, kind == 'unlisted')


def _target(value, labels=True):
	"""Facts of an argument in a host position."""
	if value.dynamic:
		origin = None if value.splits else _URL_ORIGIN_RE.match(value.prefix)
		yield 'target', origin.group() if origin else unverified(f'target {value}')
		return
	target = targets.arg_target(value, labels)
	if target or targets.is_share(value):
		yield 'target', target or targets.normalize_target(value)
	elif value.lower().startswith('file://'):
		yield 'read', word(urlparse(value).path)
	elif targets.is_path(value):
		yield 'read', value
	elif not _NUMBERS_RE.fullmatch(value):  # not one host: what it holds is still checked
		yield from _embedded(value)
		yield 'target', unverified(f'target {value}')


def _loose(value, spec, base, unlisted=False):
	"""Facts of an argument whose role is not known: its shape decides."""
	net = spec is None or spec.net
	if value.dynamic:
		yield from [('target', unverified(f'target {value}'))] if net else []
	elif base in grammar.UNC_CMDS and targets.is_share(value):
		yield 'target', targets.normalize_target(value)
	elif targets.loose_target(value, None):
		target = targets.loose_target(value)
		yield from [('target', target) if target else ('name', value)] if net else []
	elif targets.is_path(value) and unlisted:
		yield 'unknown', 'a path given to an option the check does not know'
	elif targets.is_path(value) or (spec is not None and net and targets.is_file_name(value) and ',' not in value):
		yield from _list(value) if spec is not None and net else [('read', value)]


def _list(value):
	"""A file of targets: it is read, and what it lists is unverified."""
	yield 'read', value
	yield 'target', unverified(f'targets from {value}')


def _split(pattern):
	"""A value listing several things: the hosts among them are targets."""
	def place(value):
		if value.dynamic:
			yield 'target', unverified(f'target {value}')
			return
		for piece in pattern.findall(value):
			target = targets.arg_target(piece, True)
			if target:
				yield 'target', target
	return place


def _inputs(value):
	"""Inputs of a secator run: comma-separated targets, or files of targets."""
	if value.dynamic:
		yield 'target', unverified(f'target {value}')
		return
	for item in value.split(','):
		listed = targets.is_path(item) or targets.is_file_name(item)
		yield from _list(word(item)) if listed else _target(word(item))


def _resolver(value):
	for kind, fact in _target(value):
		yield ('resolver' if kind == 'target' else kind), fact


def _dig(value):
	if value.startswith('@'):
		yield from _resolver(tail(value, value[1:]))
	elif value.dynamic or not _DIG_WORD_RE.fullmatch(value):
		yield from _target(value)


def _remote(access):
	def place(value):
		head = value.split('/', 1)[0]
		if value.dynamic or '://' in value or (':' in head and not targets.is_path(value)):
			yield from _target(value)
		else:
			yield access, value
	return place


def _repo(value):
	"""A git remote: a URL or ``host:path`` is a target, a path is read, a name is neither."""
	if value.dynamic or '://' in value or ':' in value.split('/', 1)[0]:
		yield from _target(value)
	elif targets.is_path(value):
		yield 'read', value


def _keyed(table, default):
	"""An option written ``key=value``: the key decides what the value is."""
	def place(value):
		key, _, rest = re.split(r'([=\s]+)', value, maxsplit=1) if re.search(r'[=\s]', value) else (value, '', '')
		kind = table.get(key.lower(), default)
		if value.dynamic and len(key) >= len(value.prefix):
			kind = 'ask'
		yield from [('unknown', f'option `{key}`')] if kind == 'ask' else _place(kind, tail(value, rest), None, '')
	return place


def _gitconf(value):
	key, _, rest = value.partition('=')
	if key.lower() == 'http.proxy':
		yield from _target(tail(value, rest))
	elif value.dynamic or not _GIT_CONFIG_RE.fullmatch(key):
		yield 'unknown', f'git setting `{key}`'


def _program(check, what):
	def place(value):
		yield from [('unknown', what)] if value.dynamic else check(value)
	return place


def _sed(script):
	position = 0
	while position < len(script):
		match = _SED_COMMAND_RE.match(script, position)
		if not match or match.end() == position:
			yield 'unknown', 'a sed script the check does not model'
			return
		position = match.end()


def _awk(program):
	for piped in _AWK_PIPE_RE.finditer(program):
		yield 'script', word(piped.group(1) or piped.group(2))
	if _AWK_IO_RE.search(_AWK_PIPE_RE.sub('', program)):
		yield 'unknown', 'an awk program that runs commands, writes files or reads the environment'


def _jq(program):
	if _JQ_ENV_RE.search(program):
		yield 'unknown', 'a jq filter that reads the environment or other files'


def _named(value):
	if value.dynamic or '/' in value or value.endswith(('.nse', '.py', '.lua')):
		yield 'unknown', f'a script file ({value})'


def _env_name(value):
	"""A variable passed to a program: by name it takes its value from the environment, a proxy is a target."""
	name, given, rest = value.partition('=')
	if given and _TARGET_ENV_RE.fullmatch(name):
		yield from _target(tail(value, rest))
	elif not given and _GLOB_RE.search(value):
		yield 'unknown', 'environment variables passed by pattern'
	elif not given:
		yield 'env', value


def _address(value):
	"""One socat address: a network one names hosts, a local stream nothing; any other is not modelled."""
	kind, _, rest = value.partition(':')
	if value.dynamic or not (_SOCAT_NET_RE.fullmatch(kind) or _SOCAT_LOCAL_RE.fullmatch(kind)):
		yield 'unknown', f'socat address `{kind}`'
	elif _SOCAT_NET_RE.fullmatch(kind):
		yield from _split(_PIECE_RE)(tail(value, rest.split(',', 1)[0]))


def _mount(volume):
	"""Host path of a ``-v src:dst[:opts]`` or ``--mount key=value,..`` value: read, and written unless read-only."""
	def place(value):
		if value.dynamic:
			yield 'unknown', 'a mount built at run time'
			return
		if volume:
			source, _, rest = value.partition(':')
			read_only = 'ro' in rest.rsplit(':', 1)[-1].split(',')
		else:
			fields = dict((part.partition('=')[0].lower(), part.partition('=')[2]) for part in value.split(','))
			source = fields.get('source') or fields.get('src') or ''
			read_only = bool({'readonly', 'ro'} & set(fields)) and fields.get('readonly', '') != 'false'
		if targets.is_path(source):
			yield 'read', word(source)
			yield from [] if read_only else [('write', word(source))]
	return place


def _docker_path(access):
	def place(value):
		if value.dynamic or targets.is_path(value) or ':' not in value:
			yield access, value
	return place


_PLACERS = {
	'target': _target, 'targets': _split(re.compile(r'[^,]+')), 'pieces': _split(_PIECE_RE), 'resolver': _resolver,
	'list': _list, 'exec': lambda value: [('command', [value])], 'ask': lambda value: [('unknown', f'option `{value}`')],
	'unmodelled': lambda value: [('unknown', f'option `{value}`')], 'here': lambda value: [('write', word('.'))],
	'cwd': lambda value: [('read', value), ('cwd', value)],
	'named': _named, 'env': _env_name, 'dig': _dig, 'remote': _remote('read'), 'remote_w': _remote('write'),
	'repo': _repo, 'pathish': lambda value: [('read', value)] if targets.is_path(value) else [],
	'operand': lambda value: [
		(access, tail(value, value[3:])) for key, access in (('if=', 'read'), ('of=', 'write')) if value.startswith(key)],
	'inputs': _inputs,
	'atfile': lambda value: [('read', tail(value, value[1:]))] if value.startswith('@') and value != '@-' else [],
	'form': lambda value: [('read', word(m.group(1))) for m in [_FORM_FILE_RE.match(value)] if m],
	# --data-urlencode reads a file only as `@file` or `name@file`; a `<`/`=@` in the value is literal content.
	'urlencode': lambda value: [
		('read', word(m.group(1))) for m in [_URLENCODE_FILE_RE.match(value)] if m and m.group(1) != '-'],
	'cookie': lambda value: [] if '=' in value else [('read', value)],
	'sshopt': _keyed(_SSH_OPTIONS, 'data'), 'wgetrc': _keyed(_WGETRC, 'ask'), 'gitconf': _gitconf,
	'sed': _program(_sed, 'a sed script built at run time'), 'awk': _program(_awk, 'an awk program built at run time'),
	'jq': _program(_jq, 'a jq filter built at run time'), 'address': _address, 'volume': _mount(True),
	'mount': _mount(False), 'dockerpath': _docker_path('read'), 'dockerpath_w': _docker_path('write'),
	# A command run on another host: only what it may reach from there is read.
	'remote_cmd': lambda value: [
		fact for token in value for fact in list(_loose(token, None, '')) + list(_embedded(token)) if fact[0] == 'target'],
}


# -- commands with a grammar of their own -------------------------------------------------------------

def _stdin_text(stdin):
	"""The text a command is given on standard input when it is written in the command line, else None."""
	if isinstance(stdin, syntax.Word):
		return stdin
	if isinstance(stdin, syntax.Command) and stdin.words[0] == 'echo':
		return word(' '.join(stdin.words[1:]), '' if any(token.dynamic for token in stdin.words) else None)
	return None


def _from_stdin(words, stdin):
	"""True when a shell or an interpreter is given no program: it reads it from standard input."""
	return stdin is not None and ('-s' in words or all(token.startswith('-') for token in words[1:]))


def _shell(words, stdin):
	"""``sh -c SCRIPT`` or a script on standard input: the script is read as part of the command."""
	flag = next((i for i, token in enumerate(words[1:-1], 1) if _SCRIPT_FLAG_RE.fullmatch(token)), None)
	text = words[flag + 1] if flag else _stdin_text(stdin) if _from_stdin(words, stdin) else None
	if text is not None:
		yield 'script', text
	elif _from_stdin(words, stdin):
		yield 'unknown', 'a script read from standard input'
	else:
		yield from _classify(words, None)


def _interpreter(words, stdin):
	"""A program in another language is not read: only the URLs and addresses written in it are."""
	yield from _classify(words, None)
	if _from_stdin(words, stdin):
		text = _stdin_text(stdin)
		known = text is not None and not text.dynamic
		yield from _embedded(text) if known else [('unknown', 'a program read from standard input')]


def _eval(words, stdin):
	dynamic = any(token.dynamic for token in words[1:])
	yield 'script', word(' '.join(words[1:]), '' if dynamic else None)


def _trap(words, stdin):
	yield from [('script', words[1])] if len(words) > 2 else []


def _redefines(words, stdin):
	"""``source``, ``alias``, ``hash``, ``enable``: what later command names run is no longer known."""
	yield 'unknown', f'`{words[0]}` (changes what commands run)'
	yield from _classify(words, None)


def _chmod(words, stdin):
	"""``chmod MODE FILE..``: a mode may be written like an option (``-x``)."""
	operands = [token for token in words[1:] if not token.startswith('-') or token.dynamic]
	mode_given = any(_MODE_OPTION_RE.fullmatch(token) or token.startswith('--reference') for token in words[1:])
	for token in words[1:]:
		if token.startswith('--reference='):
			yield 'read', tail(token, token.partition('=')[2])
	for token in operands[0 if mode_given else 1:]:
		yield 'write', token


def _find(words, stdin):
	"""``find ROOT.. EXPRESSION``: the roots are read, and the commands and files of the expression checked."""
	start = next((i for i, token in enumerate(words[1:], 1) if not re.fullmatch(r'-[HLP]|-O\d|-D', token)), len(words))
	end = next((i for i in range(start, len(words)) if words[i].startswith(('-', '(', '!'))), len(words))
	roots = words[start:end] or [word('.')]
	i = end
	while i < len(words):
		token, i = words[i], i + 1
		if token in _FIND_EXEC:
			stop = next((j for j in range(i, len(words)) if words[j] in (';', '+')), len(words))
			for root in roots if stop > i else ():
				yield 'command', [root if part == '{}' else part for part in words[i:stop]]
			i = stop + 1
		elif token in _FIND_FILES and i < len(words):
			yield _FIND_FILES[token], words[i]
			i += 1
		elif token == '-delete':
			yield from (('write', root) for root in roots)
	yield from (('read', root) for root in roots)


def _sub_command(words, spec):
	"""(facts of the options written before a sub-command, the sub-command and its arguments)."""
	read = list(arguments(words, spec))
	facts = [fact for kind, value in read if kind != 'rest' for fact in _place(kind, value, spec, '')]
	return facts, next((value for kind, value in read if kind == 'rest'), [])


def _git(words, stdin):
	facts, rest = _sub_command(words, grammar.GIT_GLOBAL)
	yield from facts
	spec = grammar.GIT.get(str(rest[0])) if rest and not rest[0].dynamic else None
	if spec:
		yield from _classify(rest, spec, 'git')
	elif rest:
		yield 'unknown', f'`git {rest[0]}`'


def _tar(words, stdin):
	"""``tar``: the archive and the folder are read or written depending on the operation."""
	args = list(words)
	if len(args) > 1 and not args[1].startswith('-') and not args[1].dynamic:
		args[1] = word('-' + args[1])
	creating = any(_TAR_CREATES_RE.fullmatch(token) for token in args[1:] if not token.dynamic)
	for kind, value in _classify(args, grammar.TAR_CREATE if creating else grammar.TAR_EXTRACT, 'tar'):
		remote = kind in ('read', 'write') and ':' in value and not targets.is_path(value)
		yield ('unknown', 'a remote archive') if remote else (kind, value)


def _secator(words, stdin):
	"""``secator x TASK TARGET..``: a run is checked like the runner it starts; other sub-commands are not modelled."""
	args = words[1:]
	if not args or args[0] in ('--version', '--help', '-h'):
		return
	if args[0] not in _SECATOR_RUN or len(args) < 2:
		yield 'unknown', f'`secator {args[0]}`'
		return
	yield from _classify([words[0]] + args[2:], grammar.SECATOR, 'secator')


def _container(words, stdin):
	"""docker / podman: the daemon reached, the host paths mounted, and the command run in the container."""
	facts, rest = _sub_command(words, grammar.CONTAINER_GLOBAL)
	yield from facts
	rest = rest[1:] if rest and rest[0] == 'container' else rest
	if rest and rest[0] == 'compose':  # what a service mounts is in a file: only the command it runs is read
		yield 'unknown', f'`{words[0]} compose`'
		facts, rest = _sub_command(rest, grammar.COMPOSE_GLOBAL)
		yield from facts
		rest = rest if rest and rest[0] in ('run', 'exec') else []
	if not rest:
		return
	spec = grammar.CONTAINER.get(str(rest[0])) if not rest[0].dynamic else None
	if spec is None:
		yield 'unknown', f'`{words[0]} {rest[0]}`'
		return
	entrypoint, latest, inner = [], False, []
	for kind, value in arguments(rest, spec):
		if kind == 'entrypoint':
			entrypoint = [value]
		elif kind == 'latest':
			latest = True
		elif kind == 'rest':
			inner = entrypoint + value[0 if latest else 1:]  # the first word is the image or the container
		else:
			yield from _place(kind, value, spec, 'docker')
	if inner:
		yield 'contained', inner


_HANDLERS = {
	'eval': _eval, 'trap': _trap, 'chmod': _chmod, 'find': _find, 'git': _git, 'tar': _tar, 'secator': _secator,
	**dict.fromkeys(('source', '.', 'alias', 'unalias', 'hash', 'enable'), _redefines),
	**dict.fromkeys(SHELLS, _shell), **dict.fromkeys(_INTERPRETERS, _interpreter),
	**dict.fromkeys(CONTAINER_CLIS, _container),
}


# -- names and patterns -----------------------------------------------------------------------------

def cmd_basename(cmd):
	"""Last path segment of a command token, lowercased."""
	return cmd.rsplit('/', 1)[-1].lower()


def command_name(token):
	"""The name a command is checked under: a path-qualified one keeps its path unless it is the one on PATH."""
	if '/' not in token:
		return token
	found = which(os.path.basename(token))
	same = found and os.path.realpath(found) == os.path.realpath(os.path.expanduser(token))
	return os.path.basename(token) if same else token


def _shape(tokens):
	"""(short flags, long options, name and other words) of a command line, so option spellings compare equal."""
	flags = {char for token in tokens[1:] if _SHORT_FLAGS_RE.fullmatch(token) for char in token[1:]}
	options = [token for token in tokens[1:] if token.startswith('--') and len(token) > 2]
	words = [tokens[0].rsplit('/', 1)[-1]] + [token for token in tokens[1:] if not _OPTION_RE.fullmatch(token)]
	return flags, options, ' '.join(words)


def command_matches(tokens, pattern):
	"""True when a command line matches a multi-word rule pattern, wherever its options are (``*`` stops at ``/``)."""
	wanted_flags, wanted_options, wanted = _shape(pattern.split())
	flags, options, words = _shape(tokens)
	regex = ''.join('[^/]*' if char == '*' else re.escape(char) for char in wanted)
	return wanted_flags <= flags and re.fullmatch(regex + r'(?: .*)?', words, re.S) is not None and all(
		any(fnmatch.fnmatch(option, wanted_option) for option in options) for wanted_option in wanted_options)


def may_match(value, pattern):
	"""True when a path written with wildcards could expand to a path the pattern covers."""
	if not _GLOB_RE.search(value) or '/' not in pattern:
		return False
	given, wanted = value.split('/'), pattern.split('/')
	if wanted[-1] == '*':  # `dir/*` covers the folder and everything below it
		wanted = wanted[:-1]
	elif len(given) != len(wanted):
		return False
	return len(given) >= len(wanted) and all(
		fnmatch.fnmatch(w, g) or fnmatch.fnmatch(g, w) or (_GLOB_RE.search(w) and _GLOB_RE.search(g))
		for w, g in zip(wanted, given))


def _holds(path, secret):
	"""True when reading a path reads a secret file: the file, a wildcard matching it, or a folder above it."""
	return path == secret or fnmatch.fnmatch(secret, path) or fnmatch.fnmatch(secret, path.rstrip('/') + '/*')


def secret_read(command):
	"""Why a command (or its parsed form) is refused for reading the installation's secrets, or None."""
	parsed = command if isinstance(command, Parsed) else parse(command)
	lowered = parsed.raw.lower()
	secrets = [str(Path.home() / name) for name in _SECRET_FILES]
	if any('/' + name in lowered for name in _SECRET_FILES) or any(
			_holds(path, secret) for path in parsed.contents for secret in secrets):
		return _SECRET_FILE_DENIAL
	if re.search(r'/proc/[^\s]*/environ', lowered) or any(
			_holds(_PROC_TASK_RE.sub('/proc/self', path), _PROC_ENVIRON) for path in parsed.contents):
		return _PROC_ENVIRON_DENIAL
	return None
