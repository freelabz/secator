"""Approvals: the rules an answer to a permission prompt grants, and the terminal menu that asks."""
import glob
import os

from rich.markup import escape

from secator.ai.guardrails.engine import Rule
from secator.ai.guardrails.targets import UNVERIFIED, authority, host_of, target_forms

DENY_LABEL = 'Deny (block this action)'
_TITLES = {
	'target': 'Target {} is not in allowed targets. Add it?',
	'read': 'Read from {} requires approval.',
	'write': 'Write to {} requires approval.',
}


def _exact(ptype, value, suffix=''):
	"""A rule for one value: its own wildcard characters are matched literally."""
	return Rule(ptype, glob.escape(value) + suffix)


def _target_choices(value):
	forms = target_forms(value)
	if not forms:
		return []
	choices = []
	if forms[0].startswith(('http://', 'https://')):
		choices.append((f'Allow this URL only ({forms[0]})', [_exact('target', forms[0])]))
		hosts = forms[:0:-1]  # host:port, then the host
	else:
		canon = authority(forms[0])
		hosts = [canon, host_of(canon)] if canon else forms[:1]
	hosts = list(dict.fromkeys(hosts))
	choices += [(f'Allow {host} only', [_exact('target', host)]) for host in hosts[:-1]]
	return choices + [(f'Allow {hosts[-1]} (any port)', [_exact('target', hosts[-1])])] if hosts else choices


def _path_choices(ptype, value):
	"""This path, or its folder (the path itself when it is one) with everything below it."""
	folder = value if os.path.isdir(value) else os.path.dirname(value)
	choices = [(f'Allow {ptype}({value})', [_exact(ptype, value)])]
	if folder.strip('/'):
		choices.append((f'Allow {ptype}({folder}/*, sub-folders included)', [_exact(ptype, folder, '/*')]))
	return choices


def choices(engine, ptype, value):
	"""The approvals offered for one ask, narrowest first: (label, rules granted)."""
	if ptype == 'shell':
		names = engine.unapproved_commands(value)
		broad = [(f"Allow all '{', '.join(names)}' commands", [_exact('shell', n) for n in names])] if names else []
		return [('Allow this command', [])] + broad
	if ptype in ('target', 'read', 'write') and value.startswith(UNVERIFIED):
		return [('Allow for this action', [Rule(ptype, value)])]  # the engine drops it once the action passes
	if ptype == 'env':
		return [(f'Allow {value} for this run', [Rule('env', value)])]
	if ptype == 'target':
		return _target_choices(value)
	if ptype in ('task', 'workflow'):
		return [(f'Allow {ptype} {value}', [_exact(ptype, value)])]
	if ptype in ('read', 'write'):
		return _path_choices(ptype, value)
	return []  # one-shot asks (a subagent spawn, stopping a runner) grant no rule


def rules_for(engine, ptype, value, broad=False):
	"""Rules granted by approving one ask: the narrowest choice, or the broadest."""
	options = choices(engine, ptype, value)
	return options[-1 if broad else 0][1] if options else []


def prompt(engine, ptype, value, question='', command=''):
	"""Terminal menu for one ask: grants the rules of the choice and returns 'allow' or 'deny'."""
	from secator.rich import InteractiveMenu
	options = choices(engine, ptype, value)
	title = _TITLES[ptype].format(value) if ptype in _TITLES else question or 'Shell command requires approval'
	description = f'[gray42]{escape(command or value)}[/gray42]' if ptype == 'shell' else escape(command)
	labels = [{'label': label} for label, _ in options] + [{'label': DENY_LABEL}]
	picked = InteractiveMenu(title, labels, description=description).show()
	if picked is None or picked[0] >= len(options):
		return 'deny'
	engine.add_runtime_allow(options[picked[0]][1])
	return 'allow'
