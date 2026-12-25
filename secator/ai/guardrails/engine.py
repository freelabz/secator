"""Permission engine: typed rules, and one decision function returning a typed verdict."""
import fnmatch
import ipaddress
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NamedTuple

from secator.ai.guardrails import shell, targets
from secator.ai.guardrails.targets import UNVERIFIED, unverified
from secator.config import CONFIG
from secator.scope import as_scope_list, host_in_scope, target_host

# A fault in a check is a refusal: these are the errors a malformed input can raise in it.
CHECK_FAULTS = (ValueError, TypeError, AttributeError, LookupError, RecursionError, OSError, re.error)
# A `target` finding feeds the scope of later runs: the model may not create one.
_SCOPE_FINDING_TYPES = frozenset({'target'})
_RUNNER_ACTIONS = ('task', 'workflow')
_PROXY_KEYWORDS = frozenset({'', 'auto', 'random', 'proxychains', 'tor'})
_SEPARATOR_RE = re.compile(r'[,;|&]')
_OPTION_PIECE_RE = re.compile(r'[^\s,;|]+')


class Rule(NamedTuple):
	ptype: str      # target | resolver | shell | read | write | task | workflow | env
	pattern: str

	def __str__(self):
		return f'{self.ptype}({self.pattern})'


@dataclass
class Verdict:
	# kind: rule | rule_deny | no_rule | ask_rule | out_of_scope | not_in_scope | parse_failed | not_understood |
	# bad_target | checker_error | env | finding_type | invalid | sandbox | disabled
	decision: str        # allow | ask | deny
	kind: str = ''
	ptype: str = ''
	value: str = ''
	reason: str = ''
	pending: tuple = ()  # for an ask: the verdicts to put to the user, in order


class Grants(list):
	"""Rules granted to one engine during a run; ``parent`` is the list it inherits, read live and never written."""

	def __init__(self):
		super().__init__()
		self.parent = []

	def chain(self):
		"""Own rules, then the inherited ones up to the root."""
		yield from self
		yield from self.parent.chain() if isinstance(self.parent, Grants) else self.parent


def parse_rule(rule):
	"""Rules of a config string like ``target(10.0.0.1,example.com)``, one per pattern."""
	match = re.match(r'^(\w+)\((.+)\)$', rule, re.S)
	if not match:
		return [Rule('unknown', rule)]
	return [Rule(match.group(1), pattern.strip()) for pattern in match.group(2).split(',') if pattern.strip()]


def match_target(value, pattern, deny=False):
	"""A target form against a pattern: exact, glob, ``{port}``, IP / CIDR. A host pattern never reads a URL."""
	if pattern == '*':
		return True
	if ('://' in value) != ('://' in pattern):
		return False
	ip = targets.normalize_ip(value)
	if ip is not None:
		try:
			network = ipaddress.ip_network(pattern, strict=False)
			return ip.version == network.version and ip in network
		except ValueError:
			if fnmatch.fnmatch(str(ip), pattern):
				return True
	if '{port}' in pattern:
		return re.fullmatch(re.escape(pattern).replace(r'\{port\}', r'\d+'), value) is not None
	return value == pattern or fnmatch.fnmatch(value, pattern)


def match_path(value, pattern, deny=False):
	"""A path against a pattern: exact, glob, ``dir/*`` and below, a slash-free pattern on the file name; a deny
	also matches a path written with wildcards that may expand to it."""
	if value == pattern or fnmatch.fnmatch(value, pattern):
		return True
	if pattern.endswith('/*') and (value == pattern[:-2] or value.startswith(pattern[:-1])):
		return True
	if pattern and '/' not in pattern and '/' in value and fnmatch.fnmatch(value.rsplit('/', 1)[-1], pattern):
		return True
	return deny and shell.may_match(value, pattern)


def match_name(value, pattern, deny=False):
	"""A command, runner or variable name against a pattern; a deny also matches the base name of a path."""
	return value == pattern or fnmatch.fnmatch(value, pattern) or (
		deny and fnmatch.fnmatch(value.rsplit('/', 1)[-1], pattern))


_MATCHERS = {'target': match_target, 'resolver': match_target, 'read': match_path, 'write': match_path}


class PermissionEngine:
	"""Evaluates actions against deny / allow / ask rules, the run scope and the approvals of the run."""

	def __init__(self, config, targets=None, workspace='', in_scope=None, out_of_scope=None, isolated=False):
		self.targets = targets or []
		self.workspace = str(workspace)
		self.isolated = bool(isolated)   # shell commands run in a sandbox: it bounds commands and paths, not egress
		self.in_scope = as_scope_list(in_scope)
		self.out_of_scope = as_scope_list(out_of_scope)
		self.rules = {
			category: [rule for text in config.get(category, []) for rule in self._config_rules(text)]
			for category in ('deny', 'allow', 'ask')}
		# The tools of tasks disabled by config (tasks.overrides.<task>.disabled): denied in every mode.
		# Not a task run by this Python interpreter: denying it would deny every python command.
		from secator.loader import discover_tasks
		# Both the class command and a configured one (tasks.overrides.<task>.cmd).
		from secator.runners._helpers import get_task_overrides, is_disabled
		self.disabled_tasks = {
			cmd.split()[0]: cls.__name__ for cls in discover_tasks() if is_disabled(cls.__name__)
			for cmd in (getattr(cls, 'cmd', None), get_task_overrides(cls.__name__).get('cmd'))
			if isinstance(cmd, str) and cmd.split() and cmd.split()[0] != sys.executable}
		self.disabled = [Rule('shell', binary) for binary in self.disabled_tasks]
		self.runtime_allow = Grants()   # rules granted during the run; a subagent reads this list live
		self.approved_shell_commands = set()
		self._parsed = ('', None)       # the last shell command read: a check, its approvals and its re-check share it
		self._parser_warned = False

	def _config_rules(self, text):
		"""Rules of one config string, with ``{workspace}``, ``~/`` and ``{targets}`` resolved per pattern."""
		home = f'{Path.home()}/'
		for rule in parse_rule(text):
			pattern = rule.pattern.replace('{workspace}', self.workspace).replace('~/', home)
			for target in self._own_targets() if '{targets}' in pattern else ['']:
				yield Rule(rule.ptype, pattern.replace('{targets}', target))

	def _own_targets(self):
		"""The run targets as allow patterns: a URL target also allows its origin (every path, and its host:port)."""
		for target in self.targets:
			yield target
			origin = re.match(r'https?://([^/?#]+)', target)
			if origin:
				yield origin.group() + '/*'
				yield from [origin.group(1)] if re.search(r':\d+$', origin.group(1)) else []

	def parsed(self, command):
		"""The parsed form of a shell command, read once per command."""
		cached = self._parsed
		if cached[0] != command or cached[1] is None:
			cached = self._parsed = (command, shell.parse(command))
		return cached[1]

	# -- one value ----------------------------------------------------------------------------

	def check_value(self, ptype, value, sandbox_loopback=False):
		"""Verdict for one value of one rule type: deny rules, scope, allow rules, ask rules, then no rule."""
		forms = [value]
		if ptype == 'target':
			value = targets.normalize_target(value)
			forms = targets.target_forms(value)
			if not forms:
				return Verdict('deny', 'bad_target', ptype, value, f'Unparseable target: {value}')
		hit = self._find(self.rules['deny'], ptype, forms, deny=True)
		if hit is not None:
			return Verdict('deny', 'rule_deny', ptype, value, f'Denied by rule: {ptype}({hit})')
		scoped = self._check_scope(value, forms, sandbox_loopback) if ptype == 'target' else None
		if scoped:
			return scoped
		for rules, label in ((self.rules['allow'], 'rule'), (self.runtime_allow.chain(), 'runtime rule')):
			hit = self._find(rules, ptype, forms)
			if hit is not None:
				return Verdict('allow', 'rule', ptype, value, f'Allowed by {label}: {ptype}({hit})')
		if self._find(self.rules['ask'], ptype, forms) is not None:
			return Verdict('ask', 'ask_rule', ptype, value, f'Ask for: {ptype}({value})')
		return Verdict('deny', 'no_rule', ptype, value, f'No rule for {ptype}({value})')

	def _find(self, rules, ptype, forms, deny=False):
		"""The first form matched by a rule of this type, or None."""
		matches = _MATCHERS.get(ptype, match_name)
		for rule_type, pattern in rules:
			if rule_type == ptype:
				for form in forms:
					if matches(form, pattern, deny):
						return form
		return None

	def _check_scope(self, value, forms, sandbox_loopback):
		"""Scope verdict of a target, or None when the rules decide."""
		for form in forms:
			if self.out_of_scope and not host_in_scope(form, [], self.out_of_scope):
				return Verdict('deny', 'out_of_scope', 'target', form, 'out_of_scope')
		code_host = next((form for form in forms if targets.is_code_host(form)), None)
		if code_host:
			return Verdict('allow', 'rule', 'target', value, f'Always-allowed code-hosting host: target({code_host})')
		# The loopback of a sandbox with its own network namespace is the sandbox, not the worker.
		if sandbox_loopback and targets.is_loopback(value):
			return Verdict('allow', 'sandbox', 'target', value, f'isolated: sandbox loopback target({value})')
		if not self.in_scope:
			return None
		for form in forms:
			# Only a network target can be in scope: anything else is not something the scope names.
			if targets.is_scopable(form) and host_in_scope(form, self.in_scope, self.out_of_scope):
				return Verdict('allow', 'rule', 'target', value, f'In scope: target({form})')
		if CONFIG.security.scope_hard_deny:
			return Verdict('deny', 'not_in_scope', 'target', value, 'out_of_scope')
		return None

	def check_command(self, tokens):
		"""Verdict for one command run on the host: the tools of disabled tasks, multi-word deny rules, then its name."""
		if self._find(self.disabled, 'shell', [shell.command_name(tokens[0])], deny=True) is not None:
			from secator.runners._helpers import disabled_message
			task = next((t for b, t in self.disabled_tasks.items() if match_name(shell.command_name(tokens[0]), b, True)), None)
			return Verdict('deny', 'disabled', 'shell', tokens[0], (
				f'{tokens[0]}: {disabled_message("task", task)} Do not run it again: use another tool'))
		for ptype, pattern in self.rules['deny']:
			if ptype == 'shell' and ' ' in pattern and shell.command_matches(tokens, pattern):
				return Verdict('deny', 'rule_deny', 'shell', tokens[0], f'Denied by rule: shell({pattern})')
		return replace(self.check_value('shell', shell.command_name(tokens[0])), value=tokens[0])

	def unapproved_commands(self, command):
		"""Names of the commands of a shell command line that no rule allows."""
		verdicts = [self.check_command(tokens) for tokens in self.parsed(command).commands]
		return list(dict.fromkeys(v.value for v in verdicts if v.decision == 'ask' or v.kind == 'no_rule'))

	# -- one action ---------------------------------------------------------------------------

	def check_action(self, action):
		"""The verdict for an action: every layer is evaluated, any deny wins, then the first layer to ask asks."""
		try:
			layers = self._layers(action)
		except CHECK_FAULTS as e:
			return Verdict('deny', 'checker_error', reason=f'guardrail check error (fail-closed): {type(e).__name__}')
		denied = next((v for verdicts in layers for v in verdicts if v.decision == 'deny'), None)
		if denied:
			return denied
		for verdicts in layers:
			asks = tuple(v for v in verdicts if v.decision == 'ask')
			if asks:
				return replace(asks[0], reason=_ask_reason(asks), pending=asks)
		# An approval of something unverified covers the action it was given for, not the next one.
		self.runtime_allow[:] = [rule for rule in self.runtime_allow if not rule.pattern.startswith(UNVERIFIED)]
		return layers[0][0]

	def _layers(self, action):
		"""The verdicts of each layer of an action: command, targets, paths, environment."""
		atype = action.get('action', '')
		if atype == 'shell':
			return self._shell_layers(action.get('command'))
		name = action.get('name')
		if atype in _RUNNER_ACTIONS and not (isinstance(name, str) and name):
			return [[Verdict('deny', 'invalid', atype, str(name), f'Invalid {atype} name')]]
		if atype not in _RUNNER_ACTIONS + ('subagent',):
			return [[self._check_tool(atype, action)]]
		found, paths, invalid = self._runner_values(action)
		if atype == 'subagent':  # only the targets it declares are checked here
			return [[self._check_tool(atype, action)] + invalid, self._target_layer(found)]
		return [[self.check_value(atype, name)] + invalid, self._target_layer(found), self._path_layer(paths)]

	def _shell_layers(self, command):
		if not isinstance(command, str) or not command.strip():
			return [[Verdict('deny', 'invalid', 'shell', str(command or ''), 'Empty command')]]
		parsed = self.parsed(command)
		self._warn_parser(parsed)
		approved = command.strip() in self.approved_shell_commands
		loopback = self.isolated and targets.sandbox_has_private_loopback()
		found = list(parsed.targets) + list(filter(None, map(self._loose_target, parsed.names)))
		if self.isolated and not approved and (parsed.unknown or not parsed.exact):
			# The sandbox does not bound egress: a command it cannot read may reach anything.
			found.append(unverified('targets of a command not fully understood'))
		env = [self.check_value('env', name) for name in parsed.env]
		layers = [
			self._command_layer(parsed, approved), self._target_layer(found, parsed.resolvers, loopback),
			self._path_layer(parsed.paths),
			[replace(v, decision='ask', kind='env') if v.kind == 'no_rule' else v for v in env]]
		if self.isolated:  # the sandbox bounds commands and paths: only their denies remain
			allowed = Verdict('allow', 'sandbox', reason='isolated: shell/path allowed (sandbox is the boundary)')
			for index in (0, 2):
				if any(v.decision == 'ask' for v in layers[index]):
					layers[index] = [v for v in layers[index] if v.decision == 'deny'] or [allowed]
		return layers

	def _warn_parser(self, parsed):
		if not parsed.parser or self._parser_warned:
			return
		self._parser_warned = True
		from secator.output_types import Warning
		from secator.rich import console
		console.print(Warning(
			message=f'{parsed.parser}: shell commands cannot be sub-parsed for guardrails — falling back to whole-command '
			'approval. Run "secator install addons ai" to enable precise per-subcommand parsing.'))

	def _command_layer(self, parsed, approved):
		command = parsed.raw
		verdicts = [self.check_command(tokens) for tokens in parsed.commands]
		denied = [v for v in verdicts if v.kind in ('rule_deny', 'disabled')]
		if denied:
			return denied[:1]
		if not parsed.exact and not parsed.commands:
			return [Verdict('deny', 'invalid', 'shell', command, 'Empty command')]
		if approved:
			return [Verdict('allow', 'rule', 'shell', command, 'shell command approved this run')]
		unmatched = list(dict.fromkeys(v.value for v in verdicts if v.kind == 'no_rule'))
		asked = [v.reason for v in verdicts if v.decision == 'ask']
		if not parsed.exact:
			return [Verdict('ask', 'parse_failed', 'shell', command, 'Could not parse command')]
		if unmatched:
			return [Verdict('ask', 'no_rule', 'shell', command, f"No rule for command(s): {', '.join(unmatched)}")]
		if asked:
			return [Verdict('ask', 'ask_rule', 'shell', command, asked[-1])]
		if parsed.unknown:
			return [Verdict('ask', 'not_understood', 'shell', command, f"Not fully understood: {', '.join(parsed.unknown)}")]
		return verdicts[:1] or [Verdict('allow', 'rule', 'shell', command, 'Nothing to run')]

	def _check_resolver(self, resolver, loopback):
		"""A name server is a target unless a ``resolver`` rule allows it; a deny rule or the scope still refuses it."""
		verdict = self.check_value('target', resolver, loopback)
		refused = verdict.kind in ('rule_deny', 'out_of_scope', 'bad_target')
		if refused or self._find(self.rules['allow'], 'resolver', targets.target_forms(resolver)) is None:
			return verdict
		return Verdict('allow', 'rule', 'target', resolver, f'Allowed resolver: resolver({resolver})')

	def _target_layer(self, found, resolvers=(), loopback=False):
		"""Verdicts of the targets of an action: one no rule covers is put to the user, as it was written."""
		verdicts = [(resolver, self._check_resolver(resolver, loopback)) for resolver in resolvers]
		verdicts += [(target, self.check_value('target', target, loopback)) for target in found]
		return [replace(v, decision='ask', value=target) if v.decision == 'ask' or v.kind == 'no_rule' else v
		        for target, v in verdicts]

	def _path_layer(self, paths):
		verdicts = [self.check_value(access, path) for path, access in paths]
		return [replace(v, decision='ask') if v.kind == 'no_rule' else v for v in verdicts]

	def _check_tool(self, atype, action):
		from secator.ai.tools import TOOLS_BY_ACTION
		tool = TOOLS_BY_ACTION.get(atype)
		if tool is None or not tool.auto_allow:
			return Verdict('deny', 'invalid', reason=f'Unknown action type: {atype}')
		ftype = str(action.get('_type', '')).strip().lower()
		# A type name is plain ASCII: anything else could read as a scope-sensitive type further down.
		if atype == 'add_finding' and (ftype in _SCOPE_FINDING_TYPES or not (ftype.isascii() and ftype.isprintable())):
			return Verdict('deny', 'finding_type', reason=(
				f"add_finding of scope-sensitive type '{ftype}' is not allowed from the AI"))
		return Verdict('allow', 'rule', reason=f'{atype} is always allowed')

	def _runner_values(self, action):
		"""(targets, paths, deny verdicts) of the arguments of a task, workflow or subagent action."""
		found, paths, invalid = [], [], []
		hosts = _takes_hosts(action)
		named = action.get('targets') or []
		for value in [named] if isinstance(named, str) else named:
			text = value.strip() if isinstance(value, str) else ''
			# A host-taking task may receive secator's fan-in join `<asset>~<tech/version>` (search_vulns,
			# searchsploit): the asset before `~` is the target to scope-check; the qualifier after it is
			# associated data, not a host, and may hold spaces. A leading `~` is a home path, not this join.
			host = text.split('~', 1)[0] if hosts and '~' in text[1:] else text
			separated = re.search(r'\s', host) or ('://' not in host and _SEPARATOR_RE.search(host))
			if not host or host.startswith('-') or (hosts and separated):
				invalid.append(Verdict('deny', 'bad_target', 'target', str(value), f'Invalid target: {value}'))
			elif targets.is_path(text):
				paths.append((shell.resolve_path(text), 'read'))
				found += [unverified(f'targets from {text}')] if hosts else []
			elif hosts:
				found.append(targets.arg_target(host, labels=True) or unverified(f'target {host}'))
			else:
				found += filter(None, [self._loose_target(text)])
		for key, text in _strings(action.get('opts'), ''):
			if 'proxy' in key.lower() and text.lower() not in _PROXY_KEYWORDS:
				found.append(targets.arg_target(text, labels=True) or unverified(f'target {text}'))
				continue
			for piece in _OPTION_PIECE_RE.findall(text):  # an option value may list several things
				found += filter(None, [self._loose_target(piece)])
				paths += [(shell.resolve_path(piece), 'read')] if targets.is_path(piece) else []
		return found, paths, invalid

	def _loose_target(self, text):
		"""The target a value of unknown role names; a dotted name under a run target or in-scope entry is one."""
		known = [target_host(entry.removeprefix('*.')) for entry in self.targets + self.in_scope]
		return targets.loose_target(text, [host for host in known if host])

	# -- runtime rules ------------------------------------------------------------------------

	def add_runtime_allow(self, rules):
		"""Grant rules for the rest of the run."""
		self.runtime_allow.extend(Rule(*rule) for rule in rules)

	def live_runtime_allow(self):
		"""The live list of granted rules, inherited ones included, for a subagent to inherit."""
		return self.runtime_allow

	def inherit_runtime_allow(self, rules):
		"""Read the parent's granted rules on every check; the list is never written."""
		if isinstance(rules, list):  # a run context holds anything: only a rule list is inherited
			self.runtime_allow.parent = rules

	@property
	def inherited_allow(self):
		"""The granted rules this engine inherits."""
		return self.runtime_allow.parent

	def envelope(self):
		"""What this engine allows and denies without asking: ``{"allow" | "deny": {type: [patterns]}}``."""
		code_hosts = [('target', host) for host in targets.CODE_HOSTS]
		allowed = self.rules['allow'] + code_hosts + list(self.runtime_allow.chain())
		out = {'allow': {}, 'deny': {}}
		for category, rules in (('allow', allowed), ('deny', self.rules['deny'])):
			for ptype, pattern in rules:
				patterns = out[category].setdefault(ptype, [])
				if pattern not in patterns:
					patterns.append(pattern)
		return out


def _ask_reason(asks):
	"""Reason text of a layer that asks."""
	first = asks[0]
	if first.ptype == 'shell':
		return first.reason
	values = ', '.join(ask.value for ask in asks) if first.ptype in ('target', 'env') else first.value
	return f'References sensitive env var(s): {values}' if first.ptype == 'env' else f'Unknown {first.ptype}(s): {values}'


def _strings(value, key):
	"""(key, text) of every string in the options of a runner, nested ones under the key that holds them."""
	if isinstance(value, str):
		yield key, value.strip()
	elif isinstance(value, dict):
		for name, item in value.items():
			yield from _strings(item, str(name))
	elif isinstance(value, (list, tuple)):
		for item in value:
			yield from _strings(item, key)


def _takes_hosts(action):
	"""False when the task run by an action declares inputs and none of them is a network type."""
	from secator.runners import Task
	from secator.runners.task import TaskNotFoundError
	from secator.utils import NETWORK_TYPES
	if action.get('action') != 'task':
		return True
	try:
		input_types = Task.get_task_class(action.get('name', '')).input_types
	except TaskNotFoundError:  # an unknown task is refused by its tool: its targets are still checked here
		return True
	return not input_types or any(t in NETWORK_TYPES for t in input_types)
