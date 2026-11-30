"""Approvals: the rules an answer to a permission prompt grants, and the terminal menu that asks."""
import glob
import re

from secator.ai.guardrails.engine import Rule
from secator.ai.guardrails.targets import bare_host, canonical_authority, target_forms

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
		base = re.split(r'[?#]', forms[0])[0]  # a prefix of the looked-up URL, so the re-check matches it
		choices.append((f'Allow this URL only ({base})', [_exact('target', base, '*')]))
		hosts = forms[:0:-1]  # host:port, then the host
	else:
		canon = canonical_authority(forms[0])
		hosts = [canon, bare_host(canon)] if canon else forms[:1]
	hosts = list(dict.fromkeys(hosts))
	choices += [(f'Allow {host} only', [_exact('target', host)]) for host in hosts[:-1]]
	return choices + [(f'Allow {hosts[-1]} (any port)', [_exact('target', hosts[-1])])] if hosts else choices


def choices(engine, ptype, value):
	"""The approvals offered for one ask, narrowest first: (label, rules granted)."""
	if ptype == 'shell':
		names = engine.unapproved_commands(value)
		broad = [(f"Allow all '{', '.join(names)}' commands", [_exact('shell', n) for n in names])] if names else []
		return [('Allow this command', [])] + broad
	if ptype == 'env':
		return [(f'Allow {value} for this run', [Rule('env', name) for name in value.split(', ')])]
	if ptype == 'target':
		return _target_choices(value)
	if ptype in ('task', 'workflow'):
		return [(f'Allow {ptype} {value}', [_exact(ptype, value)])]
	if ptype not in ('read', 'write'):  # one-shot asks (a subagent spawn, stopping a runner) grant no rule
		return []
	parent = value.rsplit('/', 1)[0]
	folder = [_exact(ptype, parent, '/*')] + ([_exact(ptype, parent)] if parent else [])
	return [(f'Allow {ptype}({value})', [_exact(ptype, value)]), (f'Allow {ptype}({parent}/*)', folder)]


def rules_for(engine, ptype, value, broad=False):
	"""Rules granted by approving one ask: the narrowest choice, or the broadest."""
	options = choices(engine, ptype, value)
	return options[-1 if broad else 0][1] if options else []


def prompt(engine, ptype, value, question='', command=''):
	"""Terminal menu for one ask: grants the rules of the choice and returns 'allow' or 'deny'."""
	from secator.rich import InteractiveMenu
	options = choices(engine, ptype, value)
	title = _TITLES[ptype].format(value) if ptype in _TITLES else question or 'Shell command requires approval'
	description = f'[gray42]{value}[/gray42]' if ptype == 'shell' else command
	labels = [{'label': label} for label, _ in options] + [{'label': DENY_LABEL}]
	picked = InteractiveMenu(title, labels, description=description).show()
	if picked is None or picked[0] >= len(options):
		return 'deny'
	engine.add_runtime_allow(options[picked[0]][1])
	return 'allow'
