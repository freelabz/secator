import codecs
import operator
import os
import re
from contextlib import contextmanager, nullcontext
from pathlib import Path

import yaml
from rich.console import Console, ConsoleOptions, RenderResult
from rich.markdown import Heading, Markdown
from rich.markup import escape
from rich.table import Table

console = Console(stderr=True, record=True)
console_stdout = Console(record=True)


# Terminals supporting OSC 8 hyperlinks set one of these; the list mirrors the
# common `supports-hyperlinks` heuristics. Kept conservative on purpose: an
# unrecognised terminal falls back to the plain URL (always usable) rather than
# a dead glyph whose URL is hidden.
_HYPERLINK_TERM_PROGRAMS = {'iTerm.app', 'WezTerm', 'vscode', 'ghostty', 'Hyper', 'rio', 'Tabby'}


def supports_hyperlinks():
	"""Best-effort detection of OSC 8 hyperlink support in the active terminal.

	Rich emits OSC 8 unconditionally, so on a terminal that ignores it a link's
	visible label is all the user sees — if that label is a glyph, the URL is
	lost. We use this to decide whether to keep the compact glyph link or render
	the URL as plain (copyable) text instead. ``FORCE_HYPERLINK`` /
	``SECATOR_FORCE_HYPERLINKS`` (truthy) and ``NO_HYPERLINK`` /
	``SECATOR_NO_HYPERLINKS`` override the heuristic.
	"""
	env = os.environ
	forced = env.get('SECATOR_FORCE_HYPERLINKS', env.get('FORCE_HYPERLINK'))
	if forced is not None:
		return forced.strip().lower() not in ('', '0', 'false', 'no')
	if env.get('SECATOR_NO_HYPERLINKS') or env.get('NO_HYPERLINK'):
		return False
	# Not a real terminal (piped, redirected, captured): emit the plain URL. Both streams
	# count, since findings go to stdout while logs go to stderr.
	if not (console.is_terminal and console_stdout.is_terminal):
		return False
	if env.get('WT_SESSION') or env.get('KITTY_WINDOW_ID') or env.get('DOMTERM'):
		return True
	if env.get('TERM_PROGRAM', '') in _HYPERLINK_TERM_PROGRAMS:
		return True
	vte = env.get('VTE_VERSION', '')
	if vte.isdigit() and int(vte) >= 5000:  # VTE >= 0.50 (gnome-terminal etc.)
		return True
	return False


def hyperlink(url, label=None):
	"""Render a terminal hyperlink that stays usable on any terminal.

	Where OSC 8 is supported we emit a rich ``[link=...]`` (clickable) with
	``label`` (e.g. a compact glyph) as its text. Where it is not, we render the
	URL itself as visible text — copyable, and auto-linkified by many terminals —
	instead of hiding it behind a glyph. Returns rich markup (brackets escaped).
	"""
	if not url:
		return ''
	safe = escape(str(url))
	if supports_hyperlinks():
		return f'[link={safe}]{label if label is not None else safe}[/link]'
	return safe


class LeftJustifiedHeading(Heading):
	def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
		yield from console.render(self.text, options=options.update(justify='left'))


class CustomMarkdown(Markdown):
	elements = {
		**Markdown.elements,
		'heading_open': LeftJustifiedHeading,
	}


# Active Textual TUI (set by the TUI driver via set_tui). When present, every
# console.status spinner in the codebase routes to the TUI status line instead of
# opening a Rich Live (which would collide with Textual's own display).
_TUI = None


def set_tui(app):
	global _TUI
	_TUI = app


def get_tui():
	return _TUI


def _tui_line_hook(self, line):
	"""on_line hook (module-level so it stays picklable for async/Celery children):
	stream a command runner's command + raw stdout into the active display (TUI). In a
	worker there's no display, so get_tui() is None and this is a no-op. set_command is
	idempotent, so re-sending it per line is harmless."""
	tui = _TUI
	if tui is not None:
		try:
			# match the finding _source, which is the runner's unique_name (e.g.
			# 'nmap/light' -> 'nmap_light'), NOT config.name (= 'nmap' for the variant) —
			# otherwise the command lands in a different sub-panel than its findings.
			source = getattr(self, "unique_name", "") or getattr(getattr(self, "config", None), "name", "") or ""
			# owning runner id (matches the card's runner_id) so a batch of same-tool tasks
			# routes each command/line to its OWN panel, not just by shared tool name.
			rctx = getattr(self, "context", None) or {}
			rid = rctx.get("task_chunk_id") or rctx.get("task_id") or getattr(self, "id", "") or ""
			tui.tui_set_command(getattr(self, "cmd", "") or "", source, rid)
			tui.tui_render_line(line, source, rid)
		except Exception:  # noqa: BLE001 - a display feed must never crash a run
			pass
	return line


def _tui_item_hook(self, item):
	"""on_item hook (module-level so it stays picklable for async/Celery children):
	stream a child runner's FINDINGS into the active display. Child task/workflow findings
	go through on_item (persistence), NOT the iterator the caller yields from, so this is
	how they reach the TUI panels. No-op in a worker (no display). Returns the item
	unchanged so persistence hooks are unaffected."""
	tui = _TUI
	if tui is not None:
		try:
			tui.tui_render(item)
		except Exception:  # noqa: BLE001 - a display feed must never crash a run
			pass
	return item


def display_denial(description, reason, command="", subagent=None):
	"""Surface a guardrail denial on the display. Under a TUI it shows a collapsible
	'Blocked <description>' entry (expand -> command + reason), routed to the subagent's
	view when `subagent` (a session id) is given. Otherwise it prints a Warning to the
	console (CLI / pod logs) as before."""
	tui = _TUI
	if tui is not None and hasattr(tui, "tui_render_block"):
		try:
			tui.tui_render_block(description, reason, command, subagent)
			return
		except Exception:  # noqa: BLE001 - a display feed must never crash a run
			pass
	from secator.output_types import Warning
	msg = f"{reason}\n[gray42]{escape(command)}[/gray42]" if command else reason
	console.print(Warning(message=msg))


def batch_progress():
	"""A transient panel with one row per call of a parallel batch (fields: label, state, count, tokens)."""
	from rich.padding import Padding
	from rich.panel import Panel
	from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
	from secator.output_types import Error, OutputType
	from secator.utils import format_token_count
	rows = {}

	class BatchProgress(Progress):
		def get_renderables(self):
			yield Padding(Panel(
				self.make_tasks_table(self.tasks), title='[bold]Batch execution[/]', title_align='left',
				border_style='bold gold3', expand=True, highlight=True), pad=(1, 0, 0, 0))

		def add_call(self, key, label):
			"""Add the row of a call that starts."""
			rows[key] = self.add_task('', label=label, state='[bold cyan]RUNNING[/]', count='', tokens='')

		def call_done(self, key, items):
			"""Mark a call as ended, with the items it produced."""
			state = '[red]FAILURE[/]' if any(isinstance(item, Error) for item in items) else '[green]SUCCESS[/]'
			count = sum(1 for item in items if isinstance(item, OutputType))
			self.update(rows[key], state=state, count=f'{count} results')

		def call_tokens(self, key, usage):
			"""Show the token use of a call: what it used of its context window."""
			used, window = (format_token_count(usage.get(k, 0), compact=True) for k in ('tokens', 'context_window'))
			self.update(rows[key], tokens=f'[gray42]{used}/[dim red]{window}[/][/]')

	return BatchProgress(
		SpinnerColumn('dots'), TextColumn('[bold cyan]{task.fields[label]}[/]'), TextColumn('{task.fields[state]:<12}'),
		TimeElapsedColumn(), TextColumn('{task.fields[count]}'), TextColumn('{task.fields[tokens]}'),
		auto_refresh=True, transient=True, console=console)


def attach_display_hooks(hooks, runner_cls):
	"""Append the display hooks (on_line for command output, on_item for findings) so a
	child runner's command/output AND findings stream into the display when one is
	active. No-op without a display.

	Keyed on EVERY runner class — not just the top-level one — because a Workflow/Scan
	hands its children only the ``Task``-keyed hooks (``self._hooks.get(Task)``), so a
	hook on ``Workflow`` alone never reaches the child tasks' findings (only the
	workflow's own items). Attaching to Task + Workflow + Scan covers every level; the
	UI dedups by _uuid, so a finding that fires at more than one level renders once."""
	if _TUI is None:
		return
	from secator.runners import Scan, Task, Workflow
	for cls in (Task, Workflow, Scan):
		tl = hooks.setdefault(cls, {})
		tl["on_line"] = list(tl.get("on_line", [])) + [_tui_line_hook]
		tl["on_item"] = list(tl.get("on_item", [])) + [_tui_item_hook]


@contextmanager
def _tui_status(msg):
	plain = re.sub(r'\[/?[^\]]*\]', '', str(msg)).strip()
	tui = _TUI
	if tui is not None:
		tui.tui_set_status(plain)
	try:
		yield
	finally:
		if tui is not None:
			tui.tui_clear_status()


def live_is_active(c=None):
	"""True if a Rich ``Live`` display is currently active on the console.

	Rich 15 replaced the single ``console._live`` attribute with a ``_live_stack``;
	accessing ``_live`` unguarded raises ``AttributeError`` on Rich 15. Check both so
	we stay correct across versions."""
	c = c if c is not None else console
	if getattr(c, '_live', None) is not None:
		return True
	return bool(getattr(c, '_live_stack', None))


def maybe_status(*args, **kwargs):
	"""Return console.status() normally, or a no-op / TUI-routed status when a live
	display is already active, a TUI is active, or we're in a worker."""
	from secator.definitions import IN_WORKER

	if _TUI is not None:
		return _tui_status(args[0] if args else '')
	if IN_WORKER or live_is_active():
		return nullcontext()
	return console.status(*args, **kwargs)


# handler = RichHandler(rich_tracebacks=True)  # TODO: add logging handler


def criticity_to_color(value):
	if value == 'critical':
		value = f'[bold red3]{value.upper()}[/]'
	elif value == 'high':
		value = f'[bold orange_red1]{value.upper()}[/]'
	elif value == 'medium':
		value = f'[bold dark_orange]{value.upper()}[/]'
	elif value == 'low':
		value = f'[bold yellow1]{value.upper()}[/]'
	elif value == 'info':
		value = f'[bold green]{value.upper()}[/]'
	return value


def status_to_color(value):
	value = int(value) if value else None
	if value is None:
		return value
	if value < 400:
		value = f'[bold green]{value}[/]'
	elif 400 <= value < 500:
		value = f'[bold dark_orange]{value}[/]'
	elif value >= 500:
		value = f'[bold red3]{value}[/]'
	return value


FORMATTERS = {
	'confidence': lambda x: f'[dim]{x.upper()}[/]',
	'severity': criticity_to_color,
	'cvss_score': lambda score: '' if score == -1 else f'[bold cyan]{score}[/]',
	'port': lambda port: f'[bold cyan]{port}[/]',
	'url': lambda host: f'[bold underline blue link={host}]{host}[/]',
	'stored_response_path': lambda path: f'[link=file://{path}]:pencil:[/]' if path and Path(path).exists() else '',
	'screenshot_path': lambda path: f'[link=file://{path}]:camera:[/]' if path and Path(path).exists() else '',
	'ip': lambda ip: f'[bold yellow]{ip}[/]',
	'status_code': status_to_color,
	'reference': lambda reference: f'[link={reference}]{reference}[/]' if reference else '',
	'matched_at': lambda matched_at: f'[link={matched_at}]{matched_at}[/]' if matched_at and matched_at.startswith('http') else (matched_at or ''),  # noqa: E501
	'match': lambda match: f'[link={match}]{match}[/]' if match else '',
	'_source': lambda source: f'[bold gold3]{source}[/]',
	# Extra vulnerability fields (shown in tables via --show-all). epss_score is
	# blank when 0; the free-text fields are rendered LITERALLY (markup escaped) so
	# finding content can't break table rendering with stray Rich tags.
	'epss_score': lambda score: '' if not score else str(score),
	'description': lambda v: escape(str(v)) if v else '',
	'remediation': lambda v: escape(str(v)) if v else '',
	'impact': lambda v: escape(str(v)) if v else '',
	'poc': lambda v: escape(str(v)) if v else '',
}


class FullScreenPrompt:
	"""Full-screen terminal prompt input with multiline support.

	Renders a centered prompt area that fills the terminal, similar to
	Claude Code's input style. Supports multiline editing with word wrap
	display.

	Usage:
		result = FullScreenPrompt("What do you want to do?").show()

	Returns:
		str: The user's input text, or None if cancelled.
	"""

	def __init__(self, title='Enter your prompt', placeholder='Type your prompt here...'):
		self.title = title
		self.placeholder = placeholder
		self.lines = ['']
		self.cursor_line = 0
		self.cursor_col = 0
		self._decoder = codecs.getincrementaldecoder('utf-8')(errors='ignore')

	def _read_key(self, fd):
		"""Read a single keypress, handling escape sequences."""
		import os
		import select

		ch = self._decoder.decode(os.read(fd, 1), final=False)
		if not ch:
			return 'ignore'
		if ch == '\x1b':
			if not select.select([fd], [], [], 0.03)[0]:
				return 'escape'
			seq = ch + os.read(fd, 2).decode(errors='ignore')
			if seq in ('\x1b[A', '\x1bOA'):
				return 'up'
			elif seq in ('\x1b[B', '\x1bOB'):
				return 'down'
			elif seq in ('\x1b[C', '\x1bOC'):
				return 'right'
			elif seq in ('\x1b[D', '\x1bOD'):
				return 'left'
			elif seq == '\x1b[3':
				# Read the ~ for delete key
				os.read(fd, 1)
				return 'delete'
			return 'ignore'
		elif ch == '\r' or ch == '\n':
			return 'enter'
		elif ch == '\x03':
			return 'ctrl_c'
		elif ch == '\x04':
			return 'ctrl_d'
		elif ch == '\t':
			return 'tab'
		elif ch == '\x7f' or ch == '\x08':
			return 'backspace'
		else:
			return ch

	def _render(self):
		"""Render the prompt to a string using Rich."""
		from io import StringIO

		buf = StringIO()
		w = console.width
		h = console.height
		render_console = Console(file=buf, force_terminal=True, width=w)

		# Top border
		render_console.print(f'[dim]{"─" * w}[/]')
		render_console.print()

		# Title
		render_console.print(f'  [bold cyan]{self.title}[/]')
		render_console.print()

		# Input area
		text = '\n'.join(self.lines)
		if text:
			for i, line in enumerate(self.lines):
				if i == self.cursor_line:
					# Show cursor
					before = line[: self.cursor_col]
					after = line[self.cursor_col :]
					render_console.print(f'  [bold white]  {before}[/][on white] [/][bold white]{after}[/]')
				else:
					render_console.print(f'  [white]  {line}[/]')
		else:
			render_console.print(f'  [dim]  {self.placeholder}[/][on white] [/]')

		# Fill remaining space
		used_lines = 5 + max(len(self.lines), 1)
		remaining = h - used_lines - 3
		for _ in range(max(0, remaining)):
			render_console.print()

		# Bottom help
		render_console.print()
		render_console.print('[gray42]  Ctrl+D: submit  •  Enter: new line  •  Esc: cancel[/]')
		render_console.print(f'[dim]{"─" * w}[/]')

		return buf.getvalue()

	def _line_count(self, text):
		return text.count('\n')

	def show(self):
		"""Display the prompt and handle input. Returns text or None."""
		import sys
		import tty
		import termios

		if not sys.stdin.isatty():
			return None

		fd = sys.stdin.fileno()
		old_settings = termios.tcgetattr(fd)

		try:
			tty.setraw(fd)

			# Clear screen and render
			sys.stderr.write('\033[2J\033[H')
			output = self._render().replace('\n', '\r\n')
			sys.stderr.write(output)
			sys.stderr.flush()

			while True:
				key = self._read_key(fd)

				if key == 'ctrl_c' or key == 'escape':
					# Restore screen
					sys.stderr.write('\033[2J\033[H')
					sys.stderr.flush()
					return None

				elif key == 'ctrl_d':
					# Submit
					text = '\n'.join(self.lines).strip()
					sys.stderr.write('\033[2J\033[H')
					sys.stderr.flush()
					return text if text else None

				elif key == 'enter':
					# New line
					rest = self.lines[self.cursor_line][self.cursor_col :]
					self.lines[self.cursor_line] = self.lines[self.cursor_line][: self.cursor_col]
					self.cursor_line += 1
					self.lines.insert(self.cursor_line, rest)
					self.cursor_col = 0

				elif key == 'backspace':
					if self.cursor_col > 0:
						line = self.lines[self.cursor_line]
						self.lines[self.cursor_line] = line[: self.cursor_col - 1] + line[self.cursor_col :]
						self.cursor_col -= 1
					elif self.cursor_line > 0:
						# Merge with previous line
						prev_len = len(self.lines[self.cursor_line - 1])
						self.lines[self.cursor_line - 1] += self.lines[self.cursor_line]
						self.lines.pop(self.cursor_line)
						self.cursor_line -= 1
						self.cursor_col = prev_len

				elif key == 'delete':
					line = self.lines[self.cursor_line]
					if self.cursor_col < len(line):
						self.lines[self.cursor_line] = line[: self.cursor_col] + line[self.cursor_col + 1 :]
					elif self.cursor_line < len(self.lines) - 1:
						self.lines[self.cursor_line] += self.lines[self.cursor_line + 1]
						self.lines.pop(self.cursor_line + 1)

				elif key == 'left':
					if self.cursor_col > 0:
						self.cursor_col -= 1
					elif self.cursor_line > 0:
						self.cursor_line -= 1
						self.cursor_col = len(self.lines[self.cursor_line])

				elif key == 'right':
					if self.cursor_col < len(self.lines[self.cursor_line]):
						self.cursor_col += 1
					elif self.cursor_line < len(self.lines) - 1:
						self.cursor_line += 1
						self.cursor_col = 0

				elif key == 'up':
					if self.cursor_line > 0:
						self.cursor_line -= 1
						self.cursor_col = min(self.cursor_col, len(self.lines[self.cursor_line]))

				elif key == 'down':
					if self.cursor_line < len(self.lines) - 1:
						self.cursor_line += 1
						self.cursor_col = min(self.cursor_col, len(self.lines[self.cursor_line]))

				elif key == 'tab':
					# Insert spaces for tab
					self.lines[self.cursor_line] = self.lines[self.cursor_line][: self.cursor_col] + '    ' + self.lines[self.cursor_line][self.cursor_col :]  # noqa: E501
					self.cursor_col += 4

				elif len(key) == 1 and key.isprintable():
					self.lines[self.cursor_line] = self.lines[self.cursor_line][: self.cursor_col] + key + self.lines[self.cursor_line][self.cursor_col :]  # noqa: E501
					self.cursor_col += 1

				elif key == 'ignore':
					continue
				else:
					continue

				# Re-render
				sys.stderr.write('\033[2J\033[H')
				output = self._render().replace('\n', '\r\n')
				sys.stderr.write(output)
				sys.stderr.flush()

		except (KeyboardInterrupt, EOFError):
			sys.stderr.write('\033[2J\033[H')
			sys.stderr.flush()
			return None
		finally:
			termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
			termios.tcflush(fd, termios.TCIFLUSH)


class InteractiveMenu:
	"""Interactive terminal menu with arrow-key navigation and inline typing.

	Usage:
		result = InteractiveMenu("What's next?", [
			{"label": "Continue", "description": "Keep going"},
			{"label": "Custom input", "input": True},
			{"label": "Exit"},
		]).show()

	Returns:
		tuple: (index_or_indices, value) where index_or_indices is an int (single-select)
			or a sorted list of ints (multi-select via Space). value is typed text or None.
		None: if user pressed Escape or Ctrl+C.
	"""

	def __init__(self, title, options, description='', selected=0):
		self.title = title
		self.description = description
		self.options = options
		self.default = selected  # option highlighted when the menu opens
		self.selected = selected
		self.interrupted = False  # True when show() returned None because of Ctrl+C / Ctrl+D (not Escape)
		self.checked = set()
		self.typed = ''
		self.in_input_mode = False
		self._decoder = codecs.getincrementaldecoder('utf-8')(errors='ignore')

	def _read_key(self, fd):
		"""Read a single keypress, handling escape sequences."""
		import os
		import select

		ch = self._decoder.decode(os.read(fd, 1), final=False)
		if not ch:
			return 'ignore'
		if ch == '\x1b':
			# Plain ESC: no follow-up bytes within a short timeout.
			if not select.select([fd], [], [], 0.03)[0]:
				return 'escape'
			seq = ch + os.read(fd, 2).decode(errors='ignore')
			if seq == '\x1b[A':
				return 'up'
			elif seq == '\x1b[B':
				return 'down'
			elif seq == '\x1b[C':
				return 'right'
			elif seq == '\x1b[D':
				return 'left'
			elif seq == '\x1bOA':
				return 'up'
			elif seq == '\x1bOB':
				return 'down'
			elif seq == '\x1bOC':
				return 'right'
			elif seq == '\x1bOD':
				return 'left'
			# Ctrl+arrows, Shift+arrows, Alt+arrows, etc. — ignore
			return 'ignore'
		elif ch == '\r' or ch == '\n':
			return 'enter'
		elif ch == '\x03':
			return 'ctrl_c'
		elif ch == '\x04':
			return 'ctrl_d'
		elif ch == '\t':
			return 'tab'
		elif ch == '\x7f' or ch == '\x08':
			return 'backspace'
		elif ch == ' ':
			return 'space'
		else:
			return ch

	def _render(self):
		"""Render the menu to a string using Rich, with scrolling viewport."""
		import shutil
		from io import StringIO
		from rich.markup import escape

		buf = StringIO()
		render_console = Console(file=buf, force_terminal=True, width=console.width)
		w = console.width

		# Calculate viewport: reserve lines for chrome (title, footer, separators). An option that carries a
		# `description` is drawn on two rows, so the window then holds half as many options.
		term_height = shutil.get_terminal_size().lines
		chrome_lines = 6  # top separator + title + blank + footer + hints + bottom separator
		rows_per_option = 2 if any(o.get('description') for o in self.options) else 1
		# Those two rows are cropped, not wrapped, so the menu stays as tall as the window computed from them.
		one_row = {'no_wrap': True, 'overflow': 'ellipsis'} if rows_per_option == 2 else {}
		max_visible = max(2, (term_height - chrome_lines) // rows_per_option)

		# Compute visible window around selected item
		total = len(self.options)
		if total <= max_visible:
			win_start, win_end = 0, total
		else:
			half = max_visible // 2
			win_start = self.selected - half
			win_end = win_start + max_visible
			if win_start < 0:
				win_start, win_end = 0, max_visible
			elif win_end > total:
				win_end = total
				win_start = total - max_visible

		render_console.print(f'[dim]{"─" * w}[/]')
		render_console.print(f'[bold white]{self.title}[/]')
		if self.description:
			render_console.print(f'[dim]{self.description}[/]')
		render_console.print()

		if win_start > 0:
			render_console.print(f'  [dim]↑ {win_start} more[/]')

		for i in range(win_start, win_end):
			opt = self.options[i]
			is_selected = i == self.selected
			is_checked = i in self.checked
			prefix = '[bold cyan]❯[/]' if is_selected else ' '
			check = '[bold green]✓[/] ' if is_checked else '  ' if self.checked else ''
			num = f'[bold]{i + 1}.[/]'
			# The label is user/model text, so it is escaped: brackets in it are not Rich markup.
			typing = opt.get('input') and is_selected and self.in_input_mode
			text = escape(self.typed) if (typing and self.typed) else escape(opt['label'])
			if typing:
				body = f'[bold]{text}[/][dim]▎[/]' if self.typed else f'[gray42]{text}[/][dim]▎[/]'
			else:
				body = f'[bold]{text}[/]' if is_selected else f'[dim]{text}[/]'
			render_console.print(f'{prefix} {num} {check}{body}', **({} if typing else one_row))
			# A detail line under the option (already Rich markup built by the caller), aligned under its label.
			if opt.get('description') and not typing:
				render_console.print(f'{" " * (len(str(i + 1)) + 4)}{opt["description"]}', **one_row)

		if win_end < total:
			render_console.print(f'  [dim]↓ {total - win_end} more[/]')

		if self.in_input_mode:
			render_console.print('\n[gray42]  Enter: confirm  •  Esc: cancel[/]')
		else:
			has_selectable = any(opt.get('selectable') for opt in self.options)
			parts = ['Enter: confirm']
			if has_selectable:
				parts.append('Space: toggle')
			parts.append('Tab: edit prompt')
			parts.append('Esc: exit')
			render_console.print(f'\n[gray42]  {"  •  ".join(parts)}[/]')
		render_console.print(f'[dim]{"─" * w}[/]')
		return buf.getvalue()

	def _line_count(self, text):
		return text.count('\n')

	def _clear_and_exit(self, output):
		import sys

		lines = self._line_count(output)
		sys.stderr.write(f'\033[{lines}A\033[J')
		sys.stderr.flush()

	def show(self):
		"""Display the menu and handle input. Returns (index, value) or None."""
		import sys
		import tty
		import termios

		if not sys.stdin.isatty():
			return None

		fd = sys.stdin.fileno()
		old_settings = termios.tcgetattr(fd)
		self.selected = self.default
		self.interrupted = False
		self.typed = ''
		self.in_input_mode = False
		output = ''

		try:
			tty.setraw(fd)
			output = self._render().replace('\n', '\r\n')
			sys.stderr.write(output)
			sys.stderr.flush()

			while True:
				key = self._read_key(fd)
				prev_output = output

				if key in ('ctrl_c', 'ctrl_d'):
					self._clear_and_exit(prev_output)
					self.interrupted = True
					return None

				elif key == 'escape':
					if self.in_input_mode:
						self.in_input_mode = False
						self.typed = ''
					else:
						self._clear_and_exit(prev_output)
						return None

				elif key == 'up' and not self.in_input_mode:
					self.selected = (self.selected - 1) % len(self.options)

				elif key == 'down' and not self.in_input_mode:
					self.selected = (self.selected + 1) % len(self.options)

				elif key == 'space' and self.in_input_mode:
					self.typed += ' '

				elif key == 'space' and not self.in_input_mode:
					opt = self.options[self.selected]
					if opt.get('selectable'):
						if self.selected in self.checked:
							self.checked.discard(self.selected)
						else:
							self.checked.add(self.selected)

				elif key == 'enter':
					# Multi-select: return checked indices if any
					if self.checked:
						self._clear_and_exit(prev_output)
						return (sorted(self.checked), self.typed.strip() if self.typed.strip() else None)
					opt = self.options[self.selected]
					if opt.get('input') and not self.in_input_mode:
						# Enter always confirms immediately; use Tab to edit
						self._clear_and_exit(prev_output)
						return (self.selected, None)
					elif opt.get('input') and self.in_input_mode:
						self._clear_and_exit(prev_output)
						if self.typed.strip():
							return (self.selected, self.typed.strip())
						return (self.selected, None)
					else:
						self._clear_and_exit(prev_output)
						return (self.selected, None)

				elif key == 'tab' and not self.in_input_mode:
					opt = self.options[self.selected]
					if opt.get('input'):
						self.in_input_mode = True
						self.typed = f'{opt["label"]}, '

				elif key == 'backspace' and self.in_input_mode:
					self.typed = self.typed[:-1]

				elif self.in_input_mode and len(key) == 1 and key.isprintable():
					self.typed += key

				elif not self.in_input_mode and key.isdigit():
					idx = int(key) - 1
					if 0 <= idx < len(self.options):
						self.selected = idx

				# Re-render
				lines = self._line_count(prev_output)
				sys.stderr.write(f'\033[{lines}A\033[J')
				output = self._render().replace('\n', '\r\n')
				sys.stderr.write(output)
				sys.stderr.flush()

		except (KeyboardInterrupt, EOFError):
			lines = self._line_count(output) if output else 0
			if lines:
				sys.stderr.write(f'\033[{lines}A\033[J')
				sys.stderr.flush()
			self.interrupted = True
			return None
		finally:
			termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
			# Flush any buffered input (e.g. stray \r from raw mode)
			# to prevent it leaking into subsequent prompts
			termios.tcflush(fd, termios.TCIFLUSH)


def build_table(items, output_fields=[], exclude_fields=[], sort_by=None):
	"""Build rich table.

	Args:
		items (list): List of items.
		output_fields (list, Optional): List of fields to add.
		exclude_fields (list, Optional): List of fields to exclude.
		sort_by (tuple, Optional): Tuple of sort_by keys.

	Returns:
		rich.table.Table: rich table.
	"""
	# Sort items by one or multiple fields
	if sort_by and all(sort_by):
		items = sorted(items, key=operator.attrgetter(*sort_by))

	# Create rich table
	table = Table(show_lines=True)

	# Get table schema if any, default to first item keys
	keys = []
	if output_fields:
		keys = [k for k in output_fields if k not in exclude_fields]
		# Remove meta fields not needed in output
		if '_cls' in keys:
			keys.remove('_cls')
		if '_type' in keys:
			keys.remove('_type')
		if '_uuid' in keys:
			keys.remove('_uuid')

		# Add _source field
		if '_source' not in keys:
			keys.append('_source')

		# Create table columns
		for key in keys:
			key_str = key
			if not key.startswith('_'):
				key_str = ' '.join(key.split('_')).title()
			table.add_column(key_str)

	if not keys:
		table.add_column(
			'Extracted values',
			overflow=False,
			min_width=10,
			no_wrap=False,
		)

	# Create table rows
	for item in items:
		values = []
		if keys:
			for key in keys:
				value = getattr(item, key, '')
				value = FORMATTERS.get(key, lambda x: x)(value)
				if isinstance(value, dict) or isinstance(value, list):
					value = yaml.dump(value)
				elif isinstance(value, int) or isinstance(value, float):
					value = str(value)
				values.append(value)
		else:
			values = [item]
		table.add_row(*values)
	return table
