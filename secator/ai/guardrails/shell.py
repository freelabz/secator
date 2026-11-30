"""Shell commands: parsing into the commands really run, the paths they touch, and what they reference."""
import fnmatch
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from shutil import which
from typing import List, NamedTuple
from urllib.parse import urlparse

from secator.ai.guardrails.targets import (
	CONTAINER_CLIS, REACHES, cmd_basename, expand_home, is_file_path, is_path_free_target)
from secator.config import CONFIG

# Wrappers run another command: the command checked is the one they run.
EXEC_WRAPPERS = frozenset({
	'timeout', 'xargs', 'env', 'nice', 'ionice', 'nohup', 'stdbuf', 'setsid', 'sudo', 'doas', 'watch', 'time',
	'chroot', 'unbuffer', 'flock', 'runuser', 'su', 'script', 'proxychains', 'proxychains4', 'firejail', 'torsocks',
	'torify', 'unshare', 'catchsegv', 'chrt', 'taskset',
})
_NONE = frozenset()
_COMMAND_OPT = frozenset({'-c', '--command'})
# wrapper -> (options taking a value, positional arguments before the command, options holding a command string)
_WRAPPER_GRAMMAR = {
	'env': (frozenset({'-u', '--unset', '-C', '--chdir', '-S', '--split-string'}), 0, _NONE),
	'xargs': (frozenset({
		'-I', '--replace', '-E', '--eof', '-n', '--max-args', '-P', '--max-procs', '-s', '--max-chars', '-L',
		'--max-lines', '-a', '--arg-file', '-d', '--delimiter'}), 0, _NONE),
	'flock': (frozenset({'-w', '--timeout', '-E', '--conflict-exit-code'}), 1, _COMMAND_OPT),
	'runuser': (frozenset({'-u', '--user', '-g', '--group', '-G', '--supp-group', '-s', '--shell'}), 0, _COMMAND_OPT),
	'su': (frozenset({'-s', '--shell', '-g', '--group', '-G', '--supp-group'}), 1, _COMMAND_OPT),
	'script': (_NONE, 0, _COMMAND_OPT),
	'proxychains': (frozenset({'-f'}), 0, _NONE),
	'proxychains4': (frozenset({'-f'}), 0, _NONE),
	'sudo': (frozenset({'-u', '--user', '-g', '--group', '-U', '-C', '-p', '-r', '-t', '-T'}), 0, _NONE),
}
_WRAPPER_OPERAND_RE = re.compile(r'\d+(?:\.\d+)?[smhd]?|[A-Za-z_][A-Za-z0-9_]*=.*', re.S)
SHELLS = ('sh', 'bash', 'ash', 'dash', 'zsh')
_CODE_INTERPRETERS = ('python', 'python3', 'ruby', 'perl', 'node') + SHELLS
_SCRIPT_FLAG_RE = re.compile(r'-[a-z]*c[a-z]*')
# command -> options followed by a command it runs, up to `;` or `+`
_NESTED_EXEC = {'find': ('-exec', '-execdir', '-ok', '-okdir')}
# command -> an argument through which it starts another program
_SPAWNS = {
	'awk': re.compile(r'system\s*\(|\|\s*getline|\|\s*"'),
	'gawk': re.compile(r'system\s*\(|\|\s*getline|\|\s*"'),
	'git': re.compile(r'^(-c|--config-env\b.*|--exec-path=.*)$'),
}

# Paths: what a command writes. Every other path argument is read; these print their arguments and read none.
_NO_PATH_ARGS = frozenset({'echo', 'printf'})
_WRITES_ALL = frozenset({'tee', 'mkdir', 'touch', 'chmod', 'chown'})
_WRITES_LAST = frozenset({'cp', 'mv', 'install'})
OUTPUT_FLAGS = {'curl': ('-o', '--output'), 'wget': ('-O', '--output-document')}
INPUT_FILE_COMMANDS = frozenset({'curl', 'wget'})

_REDIRECT_RE = re.compile(r'(?<![<>&\d])(\d?>>?|&>>?|<)(?![<>(&])\s*("[^"]*"|\'[^\']*\'|[^\s;&|<>()]+)')
_ROUGH_SEPARATOR_RE = re.compile(r'\$\(|[;&|\n(){}`]+')
_KEYWORDS = frozenset({'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'for', 'time', '!'})
_SENSITIVE_ENV_RE = re.compile(
	r'\$\{?([A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Z_]*)\}?', re.IGNORECASE)
_SHORT_FLAGS_RE = re.compile(r'-[A-Za-z]+')
_GLOB_RE = re.compile(r'[*?\[]')
_MAX_NESTING = 8

# Files holding the secrets of the installation: never read from a shell command, whatever the rules.
_SECRET_FILES = ('.secator/config.yml', '.secator/config.yaml', '.secator/.env')
_PROC_ENVIRON_RE = re.compile(r'/proc/[^/\s]*/environ')
_SECRET_FILE_DENIAL = 'Reading secator config/.env files is forbidden — they contain platform secrets.'
_PROC_ENVIRON_DENIAL = 'Reading process environment via /proc is forbidden — it exposes platform secrets.'

_parser_warned = False


class Cmd(NamedTuple):
	tokens: List[str]
	contained: bool = False  # runs inside a container: only its targets are checked
	wrapper: bool = False    # the wrapper part of a command line: only its file arguments are checked
	runs: str = ''           # for a wrapper, the name of the command it runs

	@property
	def checked(self):
		"""True when the command itself runs on the host and is checked by name."""
		return not (self.contained or self.wrapper)


@dataclass
class Parsed:
	"""A shell command as the checks see it."""
	raw: str
	exact: bool = True                             # False when the shell parser could not read it
	commands: List[Cmd] = field(default_factory=list)   # the commands really run, nested ones included
	names: List[str] = field(default_factory=list)      # first word of each sub-command, as written
	local: List[str] = field(default_factory=list)      # container images and published ports
	redirects: List[tuple] = field(default_factory=list)
	paths: List[tuple] = field(default_factory=list)    # (resolved path, 'read' | 'write')


def parse(command):
	"""Parse a shell command once for every check."""
	parsed = Parsed(command)
	subcommands = _split(command, parsed)
	parsed.names = [tokens[0] for tokens in subcommands]
	for tokens in subcommands:
		_expand(tokens, False, parsed)
	parsed.paths = _paths(parsed)
	return parsed


def _warn_parser_unavailable(reason):
	global _parser_warned
	if _parser_warned:
		return
	_parser_warned = True
	from secator.output_types import Warning
	from secator.rich import console
	console.print(Warning(
		message=f'{reason}: shell commands cannot be sub-parsed for guardrails — falling back to whole-command '
		'approval. Run "secator install addons ai" to enable precise per-subcommand parsing.'))


def _split(command, parsed, contained=False):
	"""Token lists of the sub-commands of a script; marks ``parsed`` inexact when the parser cannot read it."""
	command = re.sub(r'\s*\n\s*(\||&&|\|\|)', r' \1', command)
	subcommands = []
	try:
		from safecmd import bashxtract
		subcommands, ops, writes = bashxtract.extract_commands(command)
		subcommands = [tokens for tokens in subcommands if tokens]
		redirects = [('write', dest) for _, dest in writes if dest and not dest.startswith('&')]
		if '<' in ops:
			redirects += [r for r in _rough_redirects(command) if r[0] == 'read']
	except ImportError:
		_warn_parser_unavailable('Missing safecmd shell parser')
	except FileNotFoundError:
		_warn_parser_unavailable('Missing shfmt binary')
	except Exception:  # anything the parser rejects is read roughly below
		pass
	if not subcommands:
		parsed.exact = False
		subcommands, redirects = _rough_subcommands(command), _rough_redirects(command)
	if not contained:
		parsed.redirects += redirects
	return subcommands


def _rough_subcommands(command):
	"""Best-effort sub-commands of a script the parser cannot read."""
	subcommands = []
	for segment in _ROUGH_SEPARATOR_RE.split(command):
		try:
			tokens = shlex.split(segment)
		except ValueError:
			tokens = re.sub(r'["\']', ' ', segment).split()
		while tokens and tokens[0] in _KEYWORDS:
			tokens = tokens[1:]
		if tokens:
			subcommands.append(tokens)
	return subcommands


def _rough_redirects(command):
	return [('read' if op == '<' else 'write', dest.strip('"\'')) for op, dest in _REDIRECT_RE.findall(command)]


def exec_wrappers():
	"""Built-in wrappers plus the configured ones."""
	return EXEC_WRAPPERS | {str(w).strip() for w in CONFIG.addons.ai.exec_wrappers if str(w).strip()}


def peel(tokens):
	"""Strip leading wrappers: (inner tokens, None), or (None, script) when a wrapper runs a command string."""
	wrappers = exec_wrappers()
	for _ in range(len(tokens)):
		name = tokens[0].rsplit('/', 1)[-1] if tokens else ''
		if name not in wrappers:
			break
		value_opts, positionals, script_opts = _WRAPPER_GRAMMAR.get(name, (_NONE, 0, _NONE))
		rest = tokens[1:]
		i = 0
		while i < len(rest):
			token = rest[i]
			if token == '--':
				i += 1
				break
			if token in script_opts and i + 1 < len(rest):
				return (None, rest[i + 1]) if rest[i + 1].strip() else (tokens, None)
			if token in value_opts and i + 1 < len(rest):
				i += 2
			elif token.startswith('-') or _WRAPPER_OPERAND_RE.fullmatch(token):
				i += 1
			elif positionals:
				positionals -= 1
				i += 1
			else:
				break
		if i >= len(rest):  # a wrapper with no inner command is checked by its own name
			break
		tokens = rest[i:]
	return tokens, None


def _expand(tokens, contained, parsed, depth=0):
	"""Add the commands ``tokens`` really run: wrappers peeled, scripts and container commands unfolded."""
	if depth > _MAX_NESTING:
		parsed.exact = False
		return
	inner, script = peel(tokens)
	if script is not None:
		return _expand_script(script, contained, parsed, depth)
	if not inner:
		return
	if len(inner) < len(tokens):
		parsed.commands.append(Cmd(tokens[:len(tokens) - len(inner)], contained, True, cmd_basename(inner[0])))
	parsed.commands.append(Cmd(inner, contained))
	base = cmd_basename(inner[0])
	flag = next((i for i, t in enumerate(inner[1:-1], 1) if _SCRIPT_FLAG_RE.fullmatch(t)), None)
	if base in SHELLS and flag:
		_expand_script(inner[flag + 1], contained, parsed, depth)
		if inner[flag + 2:]:  # positional parameters feed the script: checked as hosts it may reach
			parsed.commands.append(Cmd([REACHES] + inner[flag + 2:], True))
	elif base in CONTAINER_CLIS:
		command, local, daemons = parse_container(inner)
		parsed.local += local
		parsed.commands += [Cmd([REACHES, daemon], True) for daemon in daemons]
		if command:
			_expand(command, True, parsed, depth + 1)
	for option in _NESTED_EXEC.get(base, ()):
		for i in [i for i, t in enumerate(inner) if t == option]:
			tail = inner[i + 1:]
			end = next((j for j, t in enumerate(tail) if t in (';', '+', '\\;')), len(tail))
			_expand(tail[:end], contained, parsed, depth + 1)


def _expand_script(script, contained, parsed, depth):
	for tokens in _split(script, parsed, contained):
		_expand(tokens, contained, parsed, depth + 1)


# -- container commands -------------------------------------------------------------------------

_CONTAINER_RUN = ('run', 'create', 'exec')
_CONTAINER_GROUPS = ('container', 'compose')
_CONTAINER_DAEMON_FLAGS = ('-H', '--host', '--url', '--remote-host')
_CONTAINER_PUBLISH_FLAGS = ('-p', '--publish')
_CONTAINER_GLOBAL_VALUE_FLAGS = frozenset((
	'-H', '--host', '--url', '-c', '--context', '--connection', '--config', '-l', '--log-level', '--tlscacert',
	'--tlscert', '--tlskey', '--identity', '--root', '--runroot', '--storage-driver', '--storage-opt',
	'--cgroup-manager', '--events-backend', '--network-cmd-path', '--tmpdir', '--module', '--ssh', '--remote-host',
	'-f', '--file', '-p', '--project-name', '--project-directory', '--env-file', '--profile', '--parallel',
	'--progress', '--ansi',
))
# Any other run / create / exec option is read as a boolean: its value then lands in the command and is checked.
_CONTAINER_VALUE_FLAGS = frozenset((
	'-a', '--attach', '--add-host', '--annotation', '--arch', '--blkio-weight', '--blkio-weight-device', '--cap-add',
	'--cap-drop', '--cgroup-parent', '--cgroupns', '--cgroups', '--cidfile', '-c', '--cpu-shares', '--cpu-period',
	'--cpu-quota', '--cpu-rt-period', '--cpu-rt-runtime', '--cpus', '--cpuset-cpus', '--cpuset-mems', '--detach-keys',
	'--device', '--device-cgroup-rule', '--device-read-bps', '--device-read-iops', '--device-write-bps',
	'--device-write-iops', '--dns', '--dns-option', '--dns-search', '--domainname', '--entrypoint', '-e', '--env',
	'--env-file', '--expose', '--gidmap', '--gpus', '--group-add', '--health-cmd', '--health-interval',
	'--health-retries', '--health-start-period', '--health-start-interval', '--health-timeout', '-h', '--hostname',
	'--hostuser', '--index', '--init-path', '--ip', '--ip6', '--ipc', '--isolation', '--kernel-memory', '-l',
	'--label', '--label-file', '--link', '--link-local-ip', '--log-driver', '--log-opt', '--mac-address', '-m',
	'--memory', '--memory-reservation', '--memory-swap', '--memory-swappiness', '--mount', '--name', '--net',
	'--network', '--network-alias', '--oom-score-adj', '--os', '--pid', '--pidfile', '--pids-limit', '--platform',
	'--pod', '-p', '--publish', '--pull', '--requires', '--restart', '--runtime', '--sdnotify', '--seccomp-policy',
	'--secret', '--security-opt', '--shm-size', '--stop-signal', '--stop-timeout', '--storage-opt', '--subgidname',
	'--subuidname', '--sysctl', '--systemd', '--timeout', '--tmpfs', '--tz', '--uidmap', '--ulimit', '--umask', '-u',
	'--user', '--userns', '--uts', '--variant', '-v', '--volume', '--volume-driver', '--volumes-from', '-w',
	'--workdir',
))


def _container_option(token, following):
	"""One run / create / exec option -> (flag, value, consumes the next token)."""
	if token.startswith('--'):
		flag, eq, value = token.partition('=')
		if eq:
			return flag, value, False
		return (flag, following, True) if flag in _CONTAINER_VALUE_FLAGS else (flag, None, False)
	for j, char in enumerate(token[1:], start=1):  # `-it`, `-p 80:80`, `-p8080:80`, `-itp 80:80`
		flag = '-' + char
		if flag in _CONTAINER_VALUE_FLAGS:
			glued = token[j + 1:]
			return (flag, glued, False) if glued else (flag, following, True)
	return token, None, False


def parse_container(args):
	"""Split a docker / podman invocation into (command run in the container, local tokens, daemon hosts)."""
	rest = list(args[1:])
	daemons = []
	i = 0
	while i < len(rest) and (rest[i].startswith('-') or rest[i] in _CONTAINER_GROUPS):
		flag, eq, value = rest[i].partition('=')
		if flag.startswith('-') and not eq and flag in _CONTAINER_GLOBAL_VALUE_FLAGS:
			i += 1
			value = rest[i] if i < len(rest) else ''
		if flag in _CONTAINER_DAEMON_FLAGS and value:
			daemons.append(value)
		i += 1
	if i >= len(rest) or rest[i] not in _CONTAINER_RUN:
		return [], rest[i:], daemons  # pull, build, compose up: images and registries are infrastructure
	is_exec = rest[i] == 'exec'
	rest = rest[i + 1:]
	local, entrypoint, latest = [], [], False
	i = 0
	while i < len(rest):
		token = rest[i]
		if token == '--':
			i += 1
			break
		if not token.startswith('-') or token == '-':
			break
		if is_exec and token in ('-l', '--latest'):  # no container name before the command
			latest = True
			i += 1
			continue
		flag, value, consumes = _container_option(token, rest[i + 1] if i + 1 < len(rest) else None)
		if flag in _CONTAINER_PUBLISH_FLAGS and value:
			local.append(value)
		elif flag == '--entrypoint' and value:
			entrypoint = [value]
		i += 2 if consumes else 1
	if latest:
		return entrypoint + rest[i:], local, daemons
	return entrypoint + rest[i + 1:], local + rest[i:i + 1], daemons


def _volume_paths(args):
	"""Host paths mounted into a container."""
	for i, arg in enumerate(args):
		following = args[i + 1] if i + 1 < len(args) else ''
		if arg in ('-v', '--volume'):
			yield following.split(':')[0]
		elif arg.startswith('--mount'):
			for part in (arg.split('=', 1)[1] if '=' in arg else following).split(','):
				if part.startswith(('source=', 'src=')):
					yield part.split('=', 1)[1]


# -- paths ----------------------------------------------------------------------------------------

def resolve_path(path, cwd=''):
	"""Absolute form of a path (``~`` and ``$HOME`` expanded) for rule matching."""
	try:
		resolved = Path(expand_home(path)).expanduser()
		if not resolved.is_absolute() and cwd:
			resolved = Path(cwd) / resolved
		return str(resolved.resolve())
	except (OSError, ValueError, RuntimeError):
		return path


def _argument_paths(base, args, cwd):
	"""(path, access) for the path arguments of one command."""
	write_flags = OUTPUT_FLAGS.get(base, ())
	positional = []
	i = 0
	while i < len(args):
		arg = args[i]
		following = args[i + 1] if i + 1 < len(args) else None
		flag, eq, value = arg.partition('=')
		i += 1
		if base in INPUT_FILE_COMMANDS and '@' in arg and '://' not in arg:  # `-d @file`, `-F field=@file`
			body = arg.rsplit('@', 1)[1]
			if body != '-' and is_file_path(body, cwd):
				yield body, 'read'
				continue
		if base in INPUT_FILE_COMMANDS and flag == '--post-file':
			i += 0 if eq else 1
			yield (value if eq else following) or '', 'read'
		elif arg in write_flags and following is not None:
			i += 1
			yield following, 'write'
		elif eq and flag in write_flags:
			yield value, 'write'
		elif arg[:2] in write_flags and len(arg) > 2:  # `-oFILE`
			yield arg[2:], 'write'
		elif arg.startswith('file://'):
			yield urlparse(arg).path, 'read'
		elif base == 'dd' and flag in ('if', 'of') and eq:
			yield value, 'read' if flag == 'if' else 'write'
		elif not arg.startswith('-') and is_file_path(arg, cwd) and not is_path_free_target(arg, base):
			positional.append(arg)
	in_place = base == 'sed' and any(a.startswith('-i') or a == '--in-place' for a in args)
	for path in positional:
		written = base in _WRITES_ALL or in_place or (base in _WRITES_LAST and path is positional[-1])
		if not written or (base == 'mv' and path is not positional[-1]):
			yield path, 'read'
		if written or base == 'mv':
			yield path, 'write'


def _paths(parsed):
	"""(resolved path, access) of every file a command reads or writes on the host."""
	found = {}
	cwd = ''
	cwds = ['']
	for cmd in parsed.commands:
		base, args = cmd_basename(cmd.tokens[0]), cmd.tokens[1:]
		if cmd.contained or base in _NO_PATH_ARGS:
			continue
		if base == 'cd' and args:
			cwd = resolve_path(args[0], cwd)
			cwds.append(cwd)
		elif base in CONTAINER_CLIS:
			found.update({(resolve_path(p, cwd), 'read'): None for p in _volume_paths(args) if is_file_path(p, cwd)})
		elif not (base in _CODE_INTERPRETERS and any(_SCRIPT_FLAG_RE.fullmatch(a) for a in args)):
			found.update({
				(resolve_path(p, cwd), access): None for p, access in _argument_paths(base, args, cwd) if p and p != '-'})
	# A redirect is not tied to a sub-command: a relative one is resolved against every directory entered.
	for access, dest in parsed.redirects:
		relative = not expand_home(dest).startswith(('/', '~'))
		found.update({(resolve_path(dest, base), access): None for base in (cwds if relative else [''])})
	return list(found)


# -- what a command references --------------------------------------------------------------------

def sensitive_env_vars(command):
	"""Names of the secret-looking environment variables a command references."""
	return list(dict.fromkeys(_SENSITIVE_ENV_RE.findall(command)))


def command_name(token):
	"""The name a command is checked under: a path-qualified one keeps its path unless it is the one on PATH."""
	if '/' not in token:
		return token
	found = which(os.path.basename(token))
	same = found and os.path.realpath(found) == os.path.realpath(os.path.expanduser(token))
	return os.path.basename(token) if same else token


def spawns(tokens):
	"""True when a command is given an argument through which it starts another program."""
	pattern = _SPAWNS.get(cmd_basename(tokens[0]))
	return bool(pattern) and any(pattern.search(arg) for arg in tokens[1:])


def _shape(tokens):
	"""(short flags, name and other words) of a command line, so flag spellings compare equal."""
	flags = {char for token in tokens[1:] if _SHORT_FLAGS_RE.fullmatch(token) for char in token[1:]}
	words = [tokens[0].rsplit('/', 1)[-1]] + [token for token in tokens[1:] if not _SHORT_FLAGS_RE.fullmatch(token)]
	return flags, ' '.join(words)


def command_matches(tokens, pattern):
	"""True when a command line matches a multi-word rule pattern (``*`` does not cross ``/``)."""
	wanted_flags, wanted = _shape(pattern.split())
	flags, words = _shape(tokens)
	regex = ''.join('[^/]*' if char == '*' else re.escape(char) for char in wanted)
	return wanted_flags <= flags and re.fullmatch(regex + r'(?: .*)?', words, re.S) is not None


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


def secret_read(command):
	"""Why a command is refused for reading the installation's secrets, or None."""
	lowered = command.lower()
	paths = [path for path, _ in parse(command).paths]
	secrets = [str(Path.home() / name) for name in _SECRET_FILES]
	if any('/' + name in lowered for name in _SECRET_FILES) or any(
			path == secret or fnmatch.fnmatch(secret, path) for path in paths for secret in secrets):
		return _SECRET_FILE_DENIAL
	if _PROC_ENVIRON_RE.search(lowered) or any(
			fnmatch.fnmatch('/proc/self/environ', re.sub(r'^/proc/[^/]+/', '/proc/self/', path)) for path in paths):
		return _PROC_ENVIRON_DENIAL
	return None
