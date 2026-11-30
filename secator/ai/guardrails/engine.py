"""Permission engine: typed rules, and one decision function returning a typed verdict."""
import fnmatch
import ipaddress
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NamedTuple

from secator.ai.guardrails import shell, targets
from secator.config import CONFIG
from secator.scope import as_scope_list, host_in_scope

_CHECK_FAULTS = (ValueError, TypeError, re.error)
_PATH_TYPES = ('read', 'write')
# A `target` finding feeds the scope of later runs: the model may not create one.
_SCOPE_FINDING_TYPES = frozenset({'target'})


class Rule(NamedTuple):
	ptype: str      # target | shell | read | write | task | workflow | env
	pattern: str

	def __str__(self):
		return f'{self.ptype}({self.pattern})'


@dataclass
class Verdict:
	# kind: rule | rule_deny | no_rule | ask_rule | out_of_scope | not_in_scope | parse_failed | bad_target |
	# checker_error | env | finding_type | invalid | sandbox
	decision: str        # allow | ask | deny
	kind: str = ''
	ptype: str = ''
	value: str = ''
	reason: str = ''
	pending: tuple = ()  # for an ask: the verdicts to put to the user, in order


def parse_rule(rule):
	"""Rules of a config string like ``target(10.0.0.1,example.com)``, one per pattern."""
	match = re.match(r'^(\w+)\((.+)\)$', rule, re.S)
	if not match:
		return [Rule('unknown', rule)]
	return [Rule(match.group(1), pattern.strip()) for pattern in match.group(2).split(',') if pattern.strip()]


def match_pattern(value, pattern, basename=False):
	"""True when a value matches a rule pattern: exact, glob, ``{port}``, IP / CIDR, ``dir/*`` prefix, basename."""
	if not pattern:
		return False
	if pattern in ('*', value):
		return True
	ip = targets.normalize_ip(value)
	if ip is not None:
		try:
			network = ipaddress.ip_network(pattern, strict=False)
			return ip.version == network.version and ip in network
		except ValueError:
			if str(ip) != value and fnmatch.fnmatch(str(ip), pattern):
				return True
	if '{port}' in pattern:
		return re.fullmatch(re.escape(pattern).replace(r'\{port\}', r'\d+'), value) is not None
	if fnmatch.fnmatch(value, pattern):
		return True
	if pattern.endswith('/*') and '/' in value and (value == pattern[:-2] or value.startswith(pattern[:-1])):
		return True
	return basename and '/' in value and '/' not in pattern and fnmatch.fnmatch(value.rsplit('/', 1)[-1], pattern)


def _matches(ptype, value, pattern, deny):
	"""Rule matching per type: a host pattern never reads a URL, a command is only denied by basename."""
	if ptype == 'target':
		return pattern == '*' or (('://' in value) == ('://' in pattern) and match_pattern(value, pattern))
	if ptype in _PATH_TYPES:
		return match_pattern(value, pattern, basename=True) or (deny and shell.may_match(value, pattern))
	return match_pattern(value, pattern, basename=deny and ptype == 'shell')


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
		self.runtime_allow = []        # rules granted during the run; a subagent reads this list live
		self.inherited_allow = []      # the parent engine's `runtime_allow`, only ever read
		self.approved_shell_commands = set()

	def _config_rules(self, text):
		"""Rules of one config string, with ``{workspace}``, ``~/`` and ``{targets}`` resolved per pattern."""
		for rule in parse_rule(text):
			pattern = rule.pattern.replace('{workspace}', self.workspace).replace('~/', f'{Path.home()}/')
			for target in self.targets if '{targets}' in pattern else ['']:
				yield Rule(rule.ptype, pattern.replace('{targets}', target))

	# -- one value ----------------------------------------------------------------------------

	def check_value(self, ptype, value, sandbox_loopback=False):
		"""Verdict for one value of one rule type: deny rules, scope, allow rules, ask rules, then no rule."""
		forms = [value]
		if ptype == 'target':
			value = targets.normalize_target(value)
			forms = targets.target_forms(value)
			if not forms:
				return Verdict('deny', 'bad_target', ptype, value, f'Unparseable target: {value}')
			code_host = next((form for form in forms if targets.is_always_allowed(form)), None)
			if code_host:
				return Verdict('allow', 'rule', ptype, value, f'Always-allowed code-hosting host: target({code_host})')
		hit = self._find(self.rules['deny'], ptype, forms, deny=True)
		if hit is not None:
			return Verdict('deny', 'rule_deny', ptype, value, f'Denied by rule: {ptype}({hit})')
		scoped = self._check_scope(value, forms, sandbox_loopback) if ptype == 'target' else None
		if scoped:
			return scoped
		for rules, label in ((self.rules['allow'], 'rule'), (self._runtime_rules(), 'runtime rule')):
			hit = self._find(rules, ptype, forms)
			if hit is not None:
				return Verdict('allow', 'rule', ptype, value, f'Allowed by {label}: {ptype}({hit})')
		if self._find(self.rules['ask'], ptype, forms) is not None:
			return Verdict('ask', 'ask_rule', ptype, value, f'Ask for: {ptype}({value})')
		return Verdict('deny', 'no_rule', ptype, value, f'No rule for {ptype}({value})')

	def _find(self, rules, ptype, forms, deny=False):
		"""The first form matched by a rule of this type, or None."""
		for rule in rules:
			if rule.ptype == ptype:
				for form in forms:
					if _matches(ptype, form, rule.pattern, deny):
						return form
		return None

	def _check_scope(self, value, forms, sandbox_loopback):
		"""Scope verdict of a target, or None when the rules decide."""
		for form in forms:
			if self.out_of_scope and not host_in_scope(form, [], self.out_of_scope):
				return Verdict('deny', 'out_of_scope', 'target', form, 'out_of_scope')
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
		"""Verdict for one command, wrappers peeled: multi-word deny rules, its name, then what it may start."""
		for rule in self.rules['deny']:
			if rule.ptype == 'shell' and ' ' in rule.pattern and shell.command_matches(tokens, rule.pattern):
				return Verdict('deny', 'rule_deny', 'shell', tokens[0], f'Denied by rule: shell({rule.pattern})')
		verdict = replace(self.check_value('shell', shell.command_name(tokens[0])), value=tokens[0])
		if verdict.decision == 'allow' and shell.spawns(tokens):
			return Verdict('ask', 'ask_rule', 'shell', tokens[0], f'Ask for: shell({tokens[0]}) running another program')
		return verdict

	def unapproved_commands(self, command):
		"""Names of the commands of a shell command line that no rule allows."""
		verdicts = [self.check_command(cmd.tokens) for cmd in shell.parse(command).commands if cmd.checked]
		return list(dict.fromkeys(v.value for v in verdicts if v.decision == 'ask' or v.kind == 'no_rule'))

	# -- one action ---------------------------------------------------------------------------

	def check_action(self, action):
		"""The verdict for an action: every layer is evaluated, any deny wins, then the first layer to ask asks."""
		atype = action.get('action', '')
		sandboxed = self.isolated and atype == 'shell'
		try:
			parsed = shell.parse(action.get('command', '')) if atype == 'shell' else None
		except _CHECK_FAULTS as e:
			return Verdict('deny', 'checker_error', reason=f'guardrail check error (fail-closed): {type(e).__name__}')
		layers = []
		for check, label, bounded in (
				(self._command_layer, 'guardrail', True), (self._target_layer, 'target', False),
				(self._path_layer, 'guardrail', True), (self._env_layer, 'sensitive-env', False)):
			try:
				verdicts = check(action, parsed)
			except _CHECK_FAULTS as e:
				# A fault never asks and never passes, except on the layers the sandbox bounds.
				verdicts = [Verdict('allow', 'sandbox', reason='isolated: checker error, sandbox is the boundary')
				            if bounded and sandboxed else
				            Verdict('deny', 'checker_error', reason=f'{label} check error (fail-closed): {type(e).__name__}')]
			if bounded and sandboxed and any(v.decision == 'ask' for v in verdicts):
				verdicts = [v for v in verdicts if v.decision == 'deny'] + [
					Verdict('allow', 'sandbox', reason='isolated: shell/path allowed (sandbox is the boundary)')]
			layers.append(verdicts)
		denied = next((v for verdicts in layers for v in verdicts if v.decision == 'deny'), None)
		if denied:
			return denied
		for verdicts in layers:
			asks = tuple(v for v in verdicts if v.decision == 'ask')
			if asks:
				return replace(asks[0], reason=_ask_reason(asks), pending=asks)
		return layers[0][0]

	def _command_layer(self, action, parsed):
		atype = action.get('action', '')
		if atype in ('task', 'workflow'):
			return [self.check_value(atype, action.get('name', ''))]
		if atype != 'shell':
			return [self._check_tool(atype, action)]
		command = action.get('command', '')
		verdicts = [self.check_command(cmd.tokens) for cmd in parsed.commands if cmd.checked]
		denied = [v for v in verdicts if v.decision == 'deny' and v.kind != 'no_rule']
		if denied or not verdicts:
			return denied[:1] or [Verdict('deny', 'invalid', 'shell', command, 'Empty command')]
		if command.strip() in self.approved_shell_commands:
			return [Verdict('allow', 'rule', 'shell', command, 'shell command approved this run')]
		unmatched = list(dict.fromkeys(v.value for v in verdicts if v.kind == 'no_rule'))
		asked = [v.reason for v in verdicts if v.decision == 'ask']
		if not parsed.exact:
			return [Verdict('ask', 'parse_failed', 'shell', command, 'Could not parse command')]
		if unmatched:
			return [Verdict('ask', 'no_rule', 'shell', command, f"No rule for command(s): {', '.join(unmatched)}")]
		if asked:
			return [Verdict('ask', 'ask_rule', 'shell', command, asked[-1])]
		return verdicts[:1]

	def _check_tool(self, atype, action):
		from secator.ai.tools import TOOLS_BY_ACTION
		tool = TOOLS_BY_ACTION.get(atype)
		if tool is None or not tool.auto_allow:
			return Verdict('deny', 'invalid', reason=f'Unknown action type: {atype}')
		ftype = str(action.get('_type', '')).strip().lower()
		if atype == 'add_finding' and ftype in _SCOPE_FINDING_TYPES:
			return Verdict('deny', 'finding_type', reason=(
				f"add_finding of scope-sensitive type '{ftype}' is not allowed from the AI"))
		return Verdict('allow', 'rule', reason=f'{atype} is always allowed')

	def _action_values(self, action):
		"""(targets, paths) named by the arguments of a task, workflow or subagent action."""
		found, paths = [], []
		opts = action.get('opts') if isinstance(action.get('opts'), dict) else {}
		urls = [v for v in opts.values() if isinstance(v, str) and v.startswith(('http://', 'https://'))]
		named = action.get('targets') or []
		for value in [str(t) for t in ([named] if isinstance(named, str) else named)] + urls:
			if not value.strip() or ' ' in value.strip():
				continue
			if targets.is_file_path(value):
				paths.append((shell.resolve_path(value), 'read'))
			elif targets.is_target_value(value, single_label=_takes_hosts(action)):
				found.append(value)
		return found, paths

	def _target_layer(self, action, parsed):
		if parsed is not None:
			found = targets.command_targets(parsed)
		elif action.get('action') in ('task', 'workflow', 'subagent'):
			found = self._action_values(action)[0]
		else:
			return []
		loopback = parsed is not None and self.isolated and targets.sandbox_has_private_loopback()
		verdicts = []
		for target in found:
			verdict = self.check_value('target', target, loopback)
			askable = verdict.decision == 'ask' or verdict.kind == 'no_rule'
			verdicts.append(replace(verdict, decision='ask', value=target) if askable else verdict)
		return verdicts

	def _path_layer(self, action, parsed):
		if parsed is not None:
			paths = parsed.paths
		elif action.get('action') in ('task', 'workflow'):
			paths = self._action_values(action)[1]
		else:
			return []
		verdicts = [self.check_value(access, path) for path, access in paths]
		return [replace(v, decision='ask') if v.kind == 'no_rule' else v for v in verdicts]

	def _env_layer(self, action, parsed):
		if parsed is None:
			return []
		verdicts = [self.check_value('env', name) for name in shell.sensitive_env_vars(parsed.raw)]
		names = ', '.join(v.value for v in verdicts if v.decision != 'allow')
		denied = [v for v in verdicts if v.decision == 'deny' and v.kind != 'no_rule']
		if denied or not names:
			return denied
		return [Verdict('ask', 'env', 'env', names, f'References sensitive env var(s): {names}')]

	# -- runtime rules ------------------------------------------------------------------------

	def _runtime_rules(self):
		return self.runtime_allow + [Rule(*rule) for rule in self.inherited_allow]

	def add_runtime_allow(self, rules):
		"""Grant rules for the rest of the run."""
		self.runtime_allow.extend(Rule(*rule) for rule in rules)

	def live_runtime_allow(self):
		"""The live list of granted rules, for a subagent to inherit."""
		return self.runtime_allow

	def inherit_runtime_allow(self, rules):
		"""Read the parent's granted rules on every check; the list is never written."""
		if isinstance(rules, list):
			self.inherited_allow = rules

	def envelope(self):
		"""What this engine allows and denies without asking: ``{"allow" | "deny": {type: [patterns]}}``."""
		out = {'allow': {}, 'deny': {}}
		for category, rules in (('allow', self.rules['allow'] + self._runtime_rules()), ('deny', self.rules['deny'])):
			for rule in rules:
				patterns = out[category].setdefault(rule.ptype, [])
				if rule.pattern not in patterns:
					patterns.append(rule.pattern)
		return out


def _ask_reason(asks):
	"""Reason text of a layer that asks."""
	first = asks[0]
	if first.ptype in ('shell', 'env'):
		return first.reason
	values = [ask.value for ask in asks] if first.ptype == 'target' else [first.value]
	return f"Unknown {first.ptype}(s): {', '.join(values)}"


def _takes_hosts(action):
	"""False when the task run by an action declares inputs and none of them is a network type."""
	from secator.runners import Task
	from secator.utils import NETWORK_TYPES
	if action.get('action') != 'task':
		return True
	try:
		input_types = Task.get_task_class(action.get('name', '')).input_types
	except Exception:  # an unknown task is refused by its tool: its targets are still checked here
		return True
	return not input_types or any(t in NETWORK_TYPES for t in input_types)
