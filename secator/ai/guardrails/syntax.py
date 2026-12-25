"""Shell syntax: a command line read into the simple commands it runs, and what the reader does not model."""
import itertools
import math
import os
import json
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

_MAX_VARIANTS = 16
_PARSE_TIMEOUT = 5  # seconds; a parser that hangs must not hold the run, the command is read roughly
# Constructs read in place: their statements run here, in order.
_PARTS = ('Word', 'Patterns', 'Cond', 'Then', 'Else', 'Items', 'Stmts', 'Do', 'Stmt', 'Body')
_UNMODELLED = {
	'FuncDecl': 'a function definition', 'ArithmCmd': 'an arithmetic command', 'LetClause': 'an arithmetic command',
	'CoprocClause': 'a coprocess', 'TestDecl': 'a test declaration',
}
# redirect operator -> accesses to the file it names
_REDIRECTS = {
	'>': ('write',), '>>': ('write',), '&>': ('write',), '&>>': ('write',), '>|': ('write',), '>&': ('write',),
	'<': ('read',), '<&': ('read',), '<>': ('read', 'write'), '<<': (), '<<-': (), '<<<': (),
}
_DESCRIPTOR_RE = re.compile(r'\d*-?')
_ARITHMETIC = ('ArithmExp', 'ArithmCmd', 'LetClause', 'CStyleLoop')
# Builtins that set the variables they are given; the last three may set any.
_SETTERS = frozenset({'read', 'mapfile', 'readarray', 'getopts', 'printf', 'unset', 'let', 'eval', 'source', '.'})
_MOVERS = frozenset({'pushd', 'popd', 'eval'})  # may change the directory to one that is not followed
_BUILTIN_RUNNERS = ('builtin', 'command')  # run the builtin they are given: a `cd` through them moves the shell
_SETS_ANY = frozenset({'eval', 'source', '.'})
_ANY = object()
_PLAIN_PARAM = frozenset({'Type', 'Pos', 'End', 'Dollar', 'Rbrace', 'Short', 'Param'})
_ESCAPE_RE = re.compile(r'\\(.)', re.S)
_QUOTED_ESCAPE_RE = re.compile(r'\\([$`"\\\n])')
_ANSI_C_RE = re.compile(r'\\(?:([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|(.))', re.S)
_ANSI_C_CHARS = {'n': '\n', 't': '\t', 'r': '\r', 'a': '\a', 'b': '\b', 'e': '\x1b', 'E': '\x1b', 'f': '\f', 'v': '\v'}
_BRACE_RE = re.compile(r'\{([^{}]*)\}')
_CD_OPTION_RE = re.compile(r'-[LPe@]+')
_STACK_TILDE_RE = re.compile(r'~(?:[+-]\d*|\d+)(?:/|$)')  # `~+`, `~-`, `~2`: directories only the running shell knows
# bash runs what follows such a comment as a new command; the parser reads it as a continuation.
_COMMENT_CONTINUATION_RE = re.compile(r'(?:^|\s)#[^\n]*\\\n')
_ROUGH_SEPARATOR_RE = re.compile(r'\$\(|[;&|\n(){}`]+')
_ROUGH_REDIRECT_RE = re.compile(r'(?<![<>&\d])(\d?>>?|&>>?|<)(?![<>(&])\s*("[^"]*"|\'[^\']*\'|[^\s;&|<>()]+)')
_ROUGH_DESCRIPTOR_RE = re.compile(r'\d*[<>]&\d*-?')
_ROUGH_HOME_RE = re.compile(r'^\$(?:HOME\b|\{HOME\})')
_KEYWORDS = frozenset({'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'for', 'time', '!'})


class Word(str):
	"""One argument after quote removal."""
	dynamic = False  # part of it is only known when the command runs
	prefix = ''      # for a dynamic word: the literal text before that part
	splits = False   # for a dynamic word: the part is unquoted, so it may become several arguments


def word(text, prefix=None, splits=False):
	"""A literal word, or a dynamic one when it is given the literal prefix it starts with."""
	made = Word(text)
	if prefix is not None:
		made.dynamic, made.prefix, made.splits = True, prefix, splits
	return made


def tail(whole, text):
	"""The end of a word (an option value) as a word of its own."""
	return word(text, whole.prefix[len(whole) - len(text):], whole.splits) if whole.dynamic else word(text)


@dataclass
class Command:
	words: list
	assigns: list = ()     # (name, value) set for this command only
	cwds: tuple = ('',)    # directories it may run in: '' is the process directory, None an unknown one
	stdin: object = None   # the command piped into it, the text of a here-document, or True for any other input


@dataclass
class Script:
	exact: bool = True                                # False when the parser could not read the command
	parser: str = ''                                  # why the parser was not available
	commands: list = field(default_factory=list)
	redirects: list = field(default_factory=list)     # (access, word, cwds)
	assigns: list = field(default_factory=list)       # (name, value) of every assignment that outlives a command
	reads: list = field(default_factory=list)         # (name, indirect) of every variable expanded from the environment
	unknown: list = field(default_factory=list)       # constructs the reader does not model


def resolve_path(path, cwd=''):
	"""Absolute form of a path (``~`` expanded) for rule matching."""
	try:
		resolved = Path(path).expanduser()
		if not resolved.is_absolute() and cwd:
			resolved = Path(cwd) / resolved
		return str(resolved.resolve())
	except (OSError, ValueError, RuntimeError):
		return path


def enter(target, cwds):
	"""The directories a directory operand leads to from each of the given ones: None for one that is not known."""
	known = not target.dynamic and target != '-'
	if known and target.startswith(('/', '~')):
		return (resolve_path(target),)
	return tuple(resolve_path(target, cwd) if known and cwd is not None else None for cwd in cwds)


def parse(command):
	"""The shfmt syntax tree of a command line."""
	shfmt = shutil.which('shfmt')
	if not shfmt:
		raise FileNotFoundError('shfmt')
	res = subprocess.run([shfmt, '--to-json'], input=command, capture_output=True, text=True, timeout=_PARSE_TIMEOUT)
	if res.returncode:
		raise ValueError(res.stderr)
	return json.loads(res.stdout)


def read(command, cwds=('',), nested=False):
	"""Read a command line; one the parser rejects, or read without a parser, is read roughly and marked inexact.

	A nested line is one another command runs: what ran before it is not known here.
	"""
	script = Script()
	try:
		tree = parse(command)
	except FileNotFoundError:
		script.parser = 'Missing shfmt binary'
	except (ValueError, subprocess.TimeoutExpired):
		pass
	else:
		if _COMMENT_CONTINUATION_RE.search(command):
			script.unknown.append('a comment ending in a backslash')
		_Reader(script, command, cwds, nested).stmts(tree.get('Stmts'))
		return script
	script.exact = False
	_read_roughly(command, script, cwds, nested)
	return script


def _read_roughly(command, script, cwds, nested):
	"""Best-effort commands and redirects of a script the parser cannot read: enough to apply deny rules."""
	reader = _Reader(script, command, cwds, nested)

	def rough(text):
		return word(_ROUGH_HOME_RE.sub(lambda match: os.path.expanduser('~'), text))

	for segment in _ROUGH_SEPARATOR_RE.split(_ROUGH_DESCRIPTOR_RE.sub(' ', command)):
		redirects = _ROUGH_REDIRECT_RE.findall(segment)
		segment = _ROUGH_REDIRECT_RE.sub(' ', segment)
		try:
			tokens = shlex.split(segment)
		except ValueError:
			tokens = re.sub(r'["\']', ' ', segment).split()
		tokens = [token for token in tokens if not set(token) <= set('<>&')]
		while tokens and tokens[0] in _KEYWORDS:
			tokens = tokens[1:]
		script.redirects += [('read' if op == '<' else 'write', rough(dest.strip('"\'')), reader.cwds)
		                     for op, dest in redirects]
		if tokens:
			script.commands.append(Command([rough(token) for token in tokens], cwds=reader.cwds))
		if tokens:
			reader.move(script.commands[-1].words)


def _ansi_c(text):
	"""The text of a ``$'..'`` string."""
	def decode(match):
		octal, hexa, short, wide, char = match.groups()
		if char is not None:
			return _ANSI_C_CHARS.get(char, char)
		return chr(int(octal, 8) if octal else int(hexa or short or wide, 16))
	return _ANSI_C_RE.sub(decode, text)


def _braces(text):
	"""The words an unquoted brace list expands to, or None for a form that is not expanded here (a sequence)."""
	match = _BRACE_RE.search(text)
	if not match:
		return [text]
	if '..' in match.group(1):
		return None
	if ',' not in match.group(1):  # `{}` and `{x}` stay as written
		rest = _braces(text[match.end():])
		return rest and [text[:match.end()] + r for r in rest]
	expanded = []
	for item in match.group(1).split(','):
		variants = _braces(text[:match.start()] + item + text[match.end():])
		if variants is None:
			return None
		expanded += variants
	return expanded


def _lits(node):
	"""Every literal below a node."""
	if isinstance(node, list):
		for child in node:
			yield from _lits(child)
	elif isinstance(node, dict):
		if node.get('Type') == 'Lit':
			yield node.get('Value')
		for child in node.values():
			yield from _lits(child)


def _assigned(node):
	"""Names a construct may set, however it does it (``_ANY`` when it may set any)."""
	if isinstance(node, list):
		for child in node:
			yield from _assigned(child)
	elif isinstance(node, dict):
		name = node.get('Name') or (node.get('Exp', {}).get('Op') in ('=', ':=') and node.get('Param'))
		if isinstance(name, dict):
			yield name.get('Value')
		first = next(_lits(node.get('Args', [])[:1]), None) if node.get('Type') == 'CallExpr' else None
		if first in _SETS_ANY:
			yield _ANY
		if first in _SETTERS or node.get('Type') in _ARITHMETIC:
			yield from _lits(node)
		for child in node.values():
			yield from _assigned(child)


def _builtin(words):
	"""The words of a command without the `builtin` / `command` it is run through."""
	while words[0] in _BUILTIN_RUNNERS:
		options = ('-p',) if words[0] == 'command' else ()
		rest = list(itertools.dropwhile(lambda arg: arg in options, words[1:]))
		words = rest[rest[:1] == ['--']:] or ['']
	return words


class _Reader:
	"""Walks the parse tree once, keeping what a shell would: the directory, and the variables set to literals."""

	def __init__(self, script, command, cwds, nested=False):
		self.script, self.source, self.cwds, self.nested = script, command.encode(), tuple(cwds), nested
		self.env = {}         # variable -> the literal values it may hold here
		self.entered = None   # the directories of a `cd` that was the last command read

	def raw(self, node):
		return self.source[node['Pos']['Offset']:node['End']['Offset']].decode(errors='replace')

	def stmts(self, nodes):
		for node in nodes or ():
			self.stmt(node)

	def isolated(self, run, *args):
		"""Read a part a subshell runs: a `cd` inside it does not outlive it."""
		cwds, entered = self.cwds, self.entered
		run(*args)
		self.cwds, self.entered = cwds, entered

	def subshell(self, node):
		self.isolated(self.body, node)

	def stmt(self, node):
		cmd = node.get('Cmd')
		first = len(self.script.commands)
		outer = self.cwds
		if cmd:
			handler = _NODES.get(cmd['Type'])
			if handler is None:
				self.script.unknown.append(_UNMODELLED.get(cmd['Type'], f"a `{cmd['Type']}` construct"))
				handler = _Reader.body
			handler(self, cmd)
			if cmd['Type'] in ('WhileClause', 'ForClause') and set(self.cwds) - set(outer):
				# a round starts where the one before it ended, which may be anywhere after several
				self.cwds = tuple(dict.fromkeys(outer + self.cwds + (None,)))
				handler(self, cmd)
			if cmd['Type'] not in ('CallExpr', 'BinaryCmd'):
				self.entered = None
		for redirect in node.get('Redirs', ()):  # opened before the command runs
			self.redirect(redirect, self.script.commands[first:], outer)
		certain = cmd and cmd['Type'] in ('CallExpr', 'BinaryCmd') and not node.get('Redirs')
		if not certain:  # a construct may skip its body, a redirect that fails stops the command
			self.cwds = tuple(dict.fromkeys(outer + self.cwds))
		if node.get('Background') or node.get('Negated'):
			self.entered = None
		if node.get('Background'):  # run in a subshell
			self.cwds = outer
			self.forget(node)

	def forget(self, node):
		"""Drop what is known of the variables a construct may set."""
		names = set(_assigned(node))
		if _ANY in names:
			self.env.clear()
		for name in names - {_ANY}:
			self.env.pop(name, None)

	def body(self, node):
		"""A construct whose parts run here: loops forget what they set before, every construct after."""
		if node.get('Type') in ('WhileClause', 'ForClause'):
			self.forget(node)
		for key in _PARTS:
			children = node.get(key) or []
			for child in children if isinstance(children, list) else [children]:
				if 'Parts' in child:
					self.words(child)
				elif 'Cmd' in child or 'Redirs' in child:
					self.stmt(child)
				else:
					self.body(child)
		self.forget(node)

	def inside(self, node):
		"""Read the words anywhere below a node that is not interpreted (a test, an expansion operator)."""
		if isinstance(node, list):
			for child in node:
				self.inside(child)
		elif isinstance(node, dict):
			if 'Parts' in node:
				self.words(node)
			else:
				for child in node.values():
					self.inside(child)

	def test(self, node):
		self.inside(node.get('X'))

	def loop(self, node):
		loop = node['Loop']
		if node.get('Select') or loop.get('Type') != 'WordIter':
			self.script.unknown.append('a loop over computed values')
			return self.body(node)
		self.forget(node)
		items = [value for item in loop.get('Items', ()) for value in self.words(item)]
		if items and len(items) <= _MAX_VARIANTS and not any(item.dynamic for item in items):
			self.env[loop['Name']['Value']] = items
		self.stmts(node.get('Do'))
		self.forget(node)

	def binary(self, node):
		start, outer = len(self.script.commands), self.cwds
		self.stmt(node['X'])
		before, piped = self.cwds, node['Op'] in ('|', '|&')
		simple = node['X'].get('Cmd', {}).get('Type') == 'CallExpr' and len(self.script.commands) > start
		upstream = self.script.commands[-1] if simple else True
		if piped:  # each side of a pipe runs in a subshell
			self.forget(node['X'])
			before = self.cwds = outer
		elif node['Op'] == '&&' and self.entered:
			self.cwds = self.entered
		first = len(self.script.commands)
		self.stmt(node['Y'])
		if piped and len(self.script.commands) > first:
			self.script.commands[first].stdin = upstream
		if node['Op'] != '&&':
			self.entered = None
		self.cwds = outer if piped else tuple(dict.fromkeys(before + self.cwds))
		self.forget(node)

	def declare(self, node):
		args = node.get('Args', ())
		plain = args and all(arg.get('Name') for arg in args)  # with no name it prints every variable
		if node['Variant']['Value'] not in ('export', 'local', 'readonly') or not plain:
			self.script.unknown.append('a declaration with options')
			self.inside(args)
			return self.forget(node)
		for arg in args:
			if not arg.get('Naked'):
				self.assign(arg)

	def assign(self, node):
		"""Record an assignment; the variable is known afterwards only when every value it takes is a literal."""
		name = node['Name']['Value']
		plain = not (node.get('Append') or node.get('Index') or node.get('Array'))
		self.inside(node.get('Array'))
		values = self.words(node.get('Value') or {})
		if plain and not any(value.dynamic for value in values):
			self.env[name] = values
		else:
			self.env.pop(name, None)
		self.script.assigns.append((name, values[0] if plain and len(values) == 1 else word(self.raw(node), '')))

	def call(self, node):
		args = node.get('Args')
		if not args:
			self.entered = None
			for assign in node.get('Assigns', ()):
				self.assign(assign)
			return
		assigns = [(a['Name']['Value'], self.words(a.get('Value') or {})[0]) for a in node.get('Assigns', ())]
		variants = [self.words(arg) for arg in args]
		if math.prod(len(v) for v in variants) > _MAX_VARIANTS:
			variants = [v if len(v) == 1 else [word(self.raw(arg), '')] for v, arg in zip(variants, args)]
		before = self.entered
		self.entered = None
		moved = False
		for words in itertools.product(*variants):
			self.script.commands.append(Command(list(words), assigns, self.cwds))
			moved = self.move(words) or moved
		if not moved:  # a command that does not change the directory leaves a prior `cd` in effect
			self.entered = before
		if any(name in _SETTERS for name in variants[0]):
			self.forget(node)

	def move(self, words):
		"""Follow a command that changes the directory; True when it is one."""
		name, *args = _builtin(words)
		if name == 'cd':
			self.cd(args)
		elif name in _MOVERS:
			self.cwds = tuple(dict.fromkeys(self.cwds + (None,)))
		return name == 'cd' or name in _MOVERS

	def cd(self, args):
		"""Enter a directory: it joins the possible ones, as a `cd` that fails leaves the shell where it was."""
		operands = list(itertools.dropwhile(_CD_OPTION_RE.fullmatch, args))
		ended = operands[:1] == ['--']
		operands = operands[ended:]
		target = operands[0] if operands else word('~')
		entered = enter(target, self.cwds)
		self.entered = tuple(dict.fromkeys((self.entered or ()) + entered))
		if len(entered) == 1:
			entered *= len(self.cwds)
		# A directory that exists now is entered for sure only by a `cd` the shell cannot refuse (one operand, known
		# options) that nothing but other `cd`s ran before: any other command may have removed or closed it.
		plain = len(operands) < 2 and (ended or not target.startswith('-'))
		first = not self.nested and all(_builtin(c.words)[0] == 'cd' for c in self.script.commands)
		cwds = ()
		for cwd, there in zip(self.cwds, entered):
			sure = plain and first and there is not None and os.path.isdir(there) and os.access(there, os.X_OK)
			cwds += (there,) if sure else (cwd, there)
		self.cwds = tuple(dict.fromkeys(cwds))

	def redirect(self, node, commands, cwds):
		op, target = node.get('Op'), node.get('Word') or {}
		accesses = _REDIRECTS.get(op)
		if accesses is None:
			return self.script.unknown.append(f'a `{op}` redirect')
		names = self.words(target)
		if '<' in op:  # a here-document or here-string is kept as text: it may be the script of a shell
			text = self.words(node['Hdoc'])[0] if node.get('Hdoc') else names[0] if op == '<<<' else True
			for command in commands:
				command.stdin = text
		substitution = [part.get('Type') for part in target.get('Parts', ())] == ['ProcSubst']
		if substitution or (op in ('>&', '<&') and all(_DESCRIPTOR_RE.fullmatch(name) for name in names)):
			return
		self.script.redirects += [(access, name, cwds) for name in names for access in accesses]

	def words(self, node):
		"""Every value a word may take: several when it holds a brace list or a variable set to literals."""
		options = [self.part(part, False) for part in node.get('Parts', ())]
		if math.prod(len(option) for option in options) > _MAX_VARIANTS:
			return [word(self.raw(node), '')]
		return [self.join(sum(pieces, ())) for pieces in itertools.product(*options)]

	@staticmethod
	def join(pieces):
		"""One word from (text, kind) pieces: kind 0 is literal, 1 a quoted expansion, 2 an unquoted one."""
		text = ''.join(piece for piece, _ in pieces)
		kinds = [kind for _, kind in pieces]
		if _STACK_TILDE_RE.match(text):
			return word(text, '', 2 in kinds)
		if not any(kinds):
			return word(text)
		prefix = ''.join(piece for piece, _ in itertools.takewhile(lambda piece: not piece[1], pieces))
		return word(text, prefix, 2 in kinds)

	def part(self, node, quoted):
		"""The alternatives of one word part, each a tuple of (text, kind) pieces."""
		kind = node.get('Type')
		if kind == 'Lit' and quoted:
			return [((_QUOTED_ESCAPE_RE.sub(r'\1', node.get('Value', '')), 0),)]
		if kind == 'Lit':
			expanded = _braces(node.get('Value', ''))
			if expanded is None:
				return [((node['Value'], 2),)]
			return [((_ESCAPE_RE.sub(r'\1', text), 0),) for text in expanded]
		if kind == 'SglQuoted':
			return [((_ansi_c(node.get('Value', '')) if node.get('Dollar') else node.get('Value', ''), 0),)]
		if kind == 'DblQuoted':
			options = [self.part(part, True) for part in node.get('Parts', ())]
			if math.prod(len(option) for option in options) > _MAX_VARIANTS:
				return [((self.raw(node), 1),)]
			return [sum(pieces, ()) for pieces in itertools.product(*options)]
		if kind == 'ParamExp':
			return self.param(node, quoted)
		if kind in ('CmdSubst', 'ProcSubst'):
			self.isolated(self.stmts, node.get('Stmts'))  # runs in a subshell
			self.forget(node)
			self.entered = None
		elif kind == 'ArithmExp':
			self.inside(node.get('X'))
			self.forget(node)
		elif kind != 'ExtGlob':
			self.script.unknown.append(f'a `{kind}` expansion')
		return [((self.raw(node), 1 if quoted else 2),)]

	def param(self, node, quoted):
		name = node['Param']['Value']
		dynamic = [((self.raw(node), 1 if quoted else 2),)]
		if set(node) - _PLAIN_PARAM:
			if node.get('Exp', {}).get('Op') == '@':
				self.script.unknown.append('an expansion that evaluates its value')
			self.inside([value for key, value in node.items() if key != 'Param'])
			self.forget(node)
			self.script.reads.append((name, bool(node.get('Excl'))))
			return dynamic
		values = self.env.get(name)
		if values is None:
			self.script.reads.append((name, False))
			values = [os.path.expanduser('~')] if name == 'HOME' else None
		if values is None or (not quoted and any(re.search(r'\s', value) for value in values)):
			return dynamic
		return [((value, 0),) for value in values]


_NODES = {
	'CallExpr': _Reader.call, 'BinaryCmd': _Reader.binary, 'DeclClause': _Reader.declare, 'ForClause': _Reader.loop,
	'TestClause': _Reader.test, 'Subshell': _Reader.subshell, 'Block': _Reader.body, 'IfClause': _Reader.body,
	'WhileClause': _Reader.body, 'CaseClause': _Reader.body, 'TimeClause': _Reader.body,
}
