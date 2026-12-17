"""Reusable Textual widgets for the secator TUI.

Generic building blocks (collapsible runner panel, navigable prompt lists, resize
grip, …) shared by any TUI frontend. They talk back to the app only through small,
stable hooks (``app._open_subview`` / ``app._show_main``) so they stay frontend-agnostic.
"""
from __future__ import annotations

import json
import re
import time
from typing import NamedTuple

from rich.markup import escape
from rich.segment import Segment
from rich.style import Style
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, HorizontalGroup, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.strip import Strip
from textual.widget import Widget
from textual.widgets import OptionList, SelectionList, Static, TextArea
from textual.widgets._toggle_button import ToggleButton
from textual.widgets.option_list import Option

from secator.ai.interactivity import DISMISS_ANSWER
from secator.tui.links import TRAILING, URL
from secator.tui.render import command_text, finding_text, flatten_renderable, markdown_text, rehydrate

# Refine the multi-select checkbox: drop Textual's heavy "▐X▌" bars for a single glyph
# that _ChoiceSelections draws as ✓ (chosen) or ○, coloured via the .selection-list--button* classes.
# SelectionList references ToggleButton.BUTTON_* directly, so this is set on the class; it's
# only reached on the (optional) TUI import path, where SelectionList is our only toggle.
ToggleButton.BUTTON_LEFT = ""
ToggleButton.BUTTON_INNER = "●"
ToggleButton.BUTTON_RIGHT = ""


def _duration(seconds: float) -> str:
	seconds = max(0, int(seconds))
	return f"{seconds}s" if seconds < 60 else f"{seconds // 60}m{seconds % 60:02d}s"


class SelectableStatic(Static):
	"""A ``Static`` for a non-text Rich renderable (e.g. the Markdown AI replies) that stays
	mouse-selectable.

	Textual extracts selected text only from ``Text`` / ``Content`` visuals; a Markdown
	renderable is an opaque Rich visual, so dragging over it selected nothing. This widget
	re-renders the renderable into styled, line-broken ``Text`` at the widget's width (cached
	per width, re-flowed on resize), so it looks the same but can be selected and copied.
	"""

	# widths kept flattened: opening and closing a side panel switches between two, and each switch would
	# otherwise re-render every reply of the conversation
	WIDTHS_KEPT = 4

	def __init__(self, renderable, **kwargs):
		super().__init__("", **kwargs)
		self._renderable = renderable
		self._flats: dict = {}   # width -> (Text, height), oldest first
		self._target_width = 0

	def _flatten(self, width: int) -> "tuple[Text, int]":
		width = max(int(width or 0), 1)
		flat = self._flats.pop(width, None)
		if flat is None:
			try:
				console = self.app.console
			except Exception:  # noqa: BLE001 - not attached to an app (tests)
				console = None
			flat = flatten_renderable(self._renderable, width, console)
			while len(self._flats) >= self.WIDTHS_KEPT:
				self._flats.pop(next(iter(self._flats)))
		self._flats[width] = flat   # the most recent last
		return flat

	def get_content_height(self, container, viewport, width: int) -> int:
		# The layout hands us the width it will give the content: flatten at that width so
		# the height (one row per rendered line) matches what render() will draw.
		if not width:
			return 0
		self._target_width = width
		return self._flatten(width)[1]

	def render(self):
		width = self._target_width or self.content_size.width or self.app.size.width
		return self._flatten(width)[0]


class ConversationScroll(VerticalScroll):
	"""Scrollable conversation view. A click on a runner moves focus here, and Textual's
	default focus handler re-matches CSS for the node AND every descendant — the whole
	conversation. No rule styles a descendant by this container's focus, so restyle only
	the container itself (and its scrollbars)."""

	# Stick to the bottom unless the user scrolled away: `_follow` is True while the view ends
	# at the bottom. New content, or a smaller view (e.g. the choice box taking the input
	# slot), then keeps the bottom in view; scrolling back down, or scroll_end(), follows again.
	# (Textual's anchor() is not used: it bottom-aligns a conversation shorter than the view.)
	_follow = True
	_hold = False

	def watch_has_focus(self, _has_focus: bool) -> None:
		self.app.stylesheet.update_nodes([self], animate=True)

	def watch_scroll_y(self, old_value: float, new_value: float) -> None:
		super().watch_scroll_y(old_value, new_value)
		self._follow = round(new_value) >= self.max_scroll_y

	def watch_virtual_size(self, _size) -> None:
		# the content grew or shrank (an item was added, a panel resized)
		self.call_after_refresh(self._after_relayout)

	def on_resize(self, _event) -> None:
		# the view itself changed size (e.g. the input slot grew)
		self.call_after_refresh(self._after_relayout)

	def _after_relayout(self) -> None:
		if self._hold:
			# a panel expanded/collapsed in place: keep the position, follow only if still at the bottom
			self._hold = False
			self._follow = round(self.scroll_y) >= self.max_scroll_y
		elif self._follow:
			self.scroll_end(animate=False, immediate=True)

	def hold_position(self) -> None:
		"""Keep the scroll position through the next relayout instead of following the bottom.
		Expanding a panel grows the content in place: following would push its header up."""
		self._hold = True


def _hold_scroll(widget) -> None:
	"""Hold the enclosing conversation's scroll position while ``widget`` resizes in place."""
	if not widget.region:
		return   # not laid out (e.g. inside a collapsed panel): toggling it moves nothing
	for node in widget.ancestors:
		if isinstance(node, ConversationScroll):
			node.hold_position()
			return


def complete_slash(text: str, commands: dict) -> "tuple[str, list]":
	"""Complete a slash-command prefix against ``commands`` ({"/cmd": (args, help)}).

	Returns ``(new_text, candidates)``: a unique match is completed (with a trailing space
	when the command takes arguments), several matches are completed to their common prefix
	and returned as candidates, no match leaves the text as is.
	"""
	candidates = sorted(c for c in commands if c.startswith(text) and not getattr(commands[c], "hidden", False))
	if len(candidates) == 1:
		cmd = candidates[0]
		args = (commands.get(cmd) or ("", ""))[0]
		return (cmd + " " if args else cmd), candidates
	if candidates:
		prefix = candidates[0]
		for c in candidates[1:]:
			while not c.startswith(prefix):
				prefix = prefix[:-1]
		return (prefix if len(prefix) > len(text) else text), candidates
	return text, []


class SlashCommand(NamedTuple):
	"""One client slash command in a TUI's ``SLASH_COMMANDS`` registry. The registry is the
	single source for dispatch (``_slash_<name>``), ``/help`` and Tab completion."""
	args: str       # argument synopsis, e.g. "<name>" ("" when it takes none)
	summary: str    # one line, shown by /help
	details: str = ""   # longer text, shown by /help <command>
	hidden: bool = False  # a deprecated alias: still dispatched, but kept out of /help and Tab completion


def _usage(cmd: str, args: str) -> str:
	return f"{cmd} {args}" if args else cmd


def slash_help(commands: dict, keys=()) -> Text:
	"""The ``/help`` listing: every command (usage + one-line summary), then the key bindings."""
	out = Text()
	out.append("Commands", style="bold #c2a0ff")
	shown = {c: v for c, v in commands.items() if not getattr(v, "hidden", False)}
	width = max((len(_usage(c, v[0])) for c, v in shown.items()), default=0)
	for cmd, entry in sorted(shown.items()):
		out.append("\n")
		out.append(_usage(cmd, entry[0]).ljust(width), style="#7fd1e0")
		out.append(f"  {entry[1]}", style="#6b7187")
	if keys:
		out.append("\n\nKeys", style="bold #c2a0ff")
		kwidth = max(len(k) for k, _ in keys)
		for key, desc in keys:
			out.append("\n")
			out.append(key.ljust(kwidth), style="#7fd1e0")
			out.append(f"  {desc}", style="#6b7187")
	out.append("\n\n/help <command> for details", style="#5b6070")
	return out


def slash_command_help(cmd: str, commands: dict) -> Text:
	"""``/help <command>``: usage, summary and details of one command (``/`` optional)."""
	cmd = cmd if cmd.startswith("/") else f"/{cmd}"
	entry = commands.get(cmd)
	if entry is None:
		return Text(f"unknown command {cmd} · /help lists them", style="#ff6b6b")
	out = Text()
	out.append(_usage(cmd, entry[0]), style="bold #7fd1e0")
	out.append(f"\n{entry[1]}", style="#cdd6e4")
	details = entry[2] if len(entry) > 2 else ""
	if details:
		out.append(f"\n{details}", style="#6b7187")
	return out


class ModelMessageHead(Static):
	"""Clickable header that folds/unfolds its ``ModelMessagePanel``."""
	def on_click(self) -> None:
		panel = self.parent
		if isinstance(panel, ModelMessagePanel):
			panel.toggle()


class ModelMessagePanel(Vertical):
	"""One model-facing message in the model view: a role header and the exact text sent or
	received (placeholders highlighted). Plain ``Text`` (no Markdown, no markup), so what is
	shown is byte-for-byte the message content."""

	_ROLE_COLORS = {
		"system": "#c2a0ff", "user": "#7fd1e0", "assistant": "#cdd6e4",
		"tool_call": "#e0b050", "tool": "#9aa3b8",
	}

	def __init__(self, role: str, label: str, body: str, collapsed: bool = False, json_body: bool = False):
		super().__init__(classes="model-msg")
		self.role = role
		self.label = label
		self.body = body or ""
		self._collapsed = bool(collapsed)
		self._json = bool(json_body)

	def _header(self) -> Text:
		arrow = "▸" if self._collapsed else "▾"
		color = self._ROLE_COLORS.get(self.role, "#cdd6e4")
		return Text.assemble((f"{arrow} ", "#5b6070"), (self.label, f"bold {color}"))

	def compose(self) -> ComposeResult:
		from secator.tui.model_view import highlight_placeholders
		yield ModelMessageHead(self._header(), classes="model-msg-head")
		body = Static(
			highlight_placeholders(self.body or "(empty)", style="#cdd6e4", json_syntax=self._json),
			classes="model-msg-body")
		body.display = not self._collapsed
		yield body

	def set_collapsed(self, collapsed: bool) -> None:
		self._collapsed = bool(collapsed)
		try:
			self.query_one(".model-msg-head", Static).update(self._header())
			self.query_one(".model-msg-body", Static).display = not self._collapsed
		except Exception:  # noqa: BLE001 - not mounted yet
			pass

	def toggle(self) -> None:
		self.set_collapsed(not self._collapsed)


class PromptInput(TextArea):
	"""Multi-line chat input (grows with content). Enter SENDS the text; Alt+Enter (also
	Shift+Enter / Ctrl+J, for terminals that don't deliver Alt) inserts a newline.

	Textual's TextArea inserts a newline on Enter by default — we remap Enter to a Submitted
	message and route newlines to the modifier combos instead.
	"""

	class Submitted(Message):
		"""Posted when the user presses Enter — carries the current text."""
		def __init__(self, value: str):
			self.value = value
			super().__init__()

	class CycleDangerous(Message):
		"""Posted on Shift+Tab — request to toggle the guardrail-bypass (dangerous) setting."""

	class CycleMode(Message):
		"""Posted on Ctrl+T — request to cycle the AI mode (auto/scan/chat/exploit)."""

	class ShowKeys(Message):
		"""Posted on ? in an empty input — request to show the keys and commands."""

	def __init__(self, **kwargs):
		super().__init__(soft_wrap=True, tab_behavior="focus", show_line_numbers=False, **kwargs)

	def _refresh_placeholder(self) -> None:
		# ask the app to re-evaluate the overlaid placeholder (hidden while THIS input is
		# focused so it doesn't cover the cursor). Scoped to this widget's own focus/blur, so
		# it never fires for clicks elsewhere (e.g. expanding a runner).
		app = self.app
		if hasattr(app, "_update_placeholder"):
			app.call_after_refresh(app._update_placeholder)

	def on_focus(self) -> None:
		self._refresh_placeholder()

	def on_blur(self) -> None:
		self._refresh_placeholder()

	async def _on_key(self, event) -> None:
		if event.key == "enter":
			event.stop()
			event.prevent_default()
			self.post_message(self.Submitted(self.text))
			return
		if event.key in ("alt+enter", "shift+enter", "ctrl+j"):
			event.stop()
			event.prevent_default()
			self.insert("\n")
			return
		# Meta-bar cycles: Shift+Tab flips the guardrail setting, Ctrl+T cycles the mode.
		# (Alt+Shift+Tab is avoided — it's window-switching on some OSes.) Ctrl+G is a
		# plain-key fallback for terminals that swallow Shift+Tab.
		if event.key in ("shift+tab", "ctrl+g"):
			event.stop()
			event.prevent_default()
			self.post_message(self.CycleDangerous())
			return
		if event.key == "ctrl+t":
			event.stop()
			event.prevent_default()
			self.post_message(self.CycleMode())
			return
		if event.character == "?" and not self.text:   # a ? in a message is typed as usual
			event.stop()
			event.prevent_default()
			self.post_message(self.ShowKeys())
			return
		# Tab on a lone slash-command prefix completes it (see complete_slash); otherwise Tab
		# keeps its usual focus behaviour.
		if event.key == "tab" and self._complete_slash():
			event.stop()
			event.prevent_default()
			return
		# Up on the first line / down on the last one recall the messages sent (see TUIApp.recall_message).
		if event.key in ("up", "down") and self._recall(older=event.key == "up"):
			event.stop()
			event.prevent_default()
			return
		await super()._on_key(event)

	def _recall(self, older: bool) -> bool:
		# on the first / last VISUAL row: a long line wraps, and up / down move inside it first
		edge = self.navigator.is_first_wrapped_line if older else self.navigator.is_last_wrapped_line
		recall = getattr(self.app, "recall_message", None)
		if recall is None or not edge(self.cursor_location):
			return False
		text = recall(self.text, older)
		if text is None:
			return False
		self.text = text
		self.move_cursor(self.document.end)
		return True

	def _complete_slash(self) -> bool:
		"""Complete the typed slash command from the app's ``SLASH_COMMANDS``. Returns True
		when it matched a command (Tab is consumed); anything else keeps Tab's usual focus move."""
		commands = getattr(self.app, "SLASH_COMMANDS", None) or {}
		text = self.text
		if not commands or not text.startswith("/") or any(c.isspace() for c in text):
			return False
		new_text, candidates = complete_slash(text, commands)
		if new_text != text:
			self.text = new_text
			self.move_cursor(self.document.end)
		if len(candidates) > 1:
			self.app.notify("  ".join(candidates), timeout=3)
		return bool(candidates)


def _usage_line(usage: dict) -> "Text | None":
	"""A compact 'subagent usage: N tokens · $cost' line, or None if nothing was billed."""
	usage = usage or {}
	try:
		tokens = int(usage.get("tokens") or 0)
	except (TypeError, ValueError):
		tokens = 0
	try:
		cost = float(usage.get("cost") or 0.0)
	except (TypeError, ValueError):
		cost = 0.0
	if not tokens and not cost:
		return None
	parts = []
	if tokens:
		parts.append(f"{tokens:,} tokens")
	if cost:
		parts.append(f"${cost:.4f}")
	return Text.from_markup(f"[#6b7187]subagent usage: {escape(' · '.join(parts))}[/]")


class HandbackPanel(Vertical):
	"""A subagent's verdict/handback, shown at the END of its drill-in view: a red-outlined
	box with the summary (markdown) and a token/cost line, so it reads as the conclusion."""

	def __init__(self, content: str, usage: dict = None):
		super().__init__(classes="handback-panel")
		self._content = content or ""
		self._usage = usage or {}

	def compose(self) -> ComposeResult:
		yield Static(Text.from_markup("[b #d98a7a]Verdict — subagent complete[/]"), classes="handback-title")
		yield SelectableStatic(markdown_text(self._content))
		line = _usage_line(self._usage)
		if line is not None:
			yield Static(line, classes="handback-usage")


def _runner_ancestor(node):
	while node is not None and not isinstance(node, RunnerPanel):
		node = node.parent
	return node


class Head(Static):
	"""Clickable one-line header that toggles its parent RunnerPanel."""
	def on_click(self) -> None:
		panel = self.parent
		if isinstance(panel, RunnerPanel):
			panel.toggle()


class _CmdLine(Static):
	"""Clickable '$ <command>' line — reveals/hides the runner's RAW output."""
	def on_click(self) -> None:
		panel = _runner_ancestor(self.parent)
		if isinstance(panel, RunnerPanel):
			panel.toggle_raw()


class RunnerPanel(Vertical):
	"""A Claude-like collapsible runner entry: a dim one-line header ("Running …" /
	"Ran …") with the disclosure arrow immediately after the text (ellipsised if it
	doesn't fit), and a bordered box (hidden until expanded) holding the command and
	its output/findings. Workflow/scan panels nest child task panels in ``subpanels``."""

	# status icons replace the old "Running"/"Ran" verbs: an animated orange spinner while
	# running/pending, a green check on success, a red cross on failure.
	_SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
	_RUN_COLOR = "#e0882e"
	_OK_COLOR = "#3fb950"
	_FAIL_COLOR = "#ff6b6b"

	# (running, done) verbs of a card titled "<verb> · <rname>", with no "(kind • config)" suffix
	verbs = None

	def __init__(self, kind: str, rname: str, command: str = "", runner_id: str = "", meta: str = "",
	             result_count=None, config_name=None):
		super().__init__(classes="runner-panel")
		self.kind = kind
		self.rname = rname
		self.command = command
		self.meta = meta   # optional dim details line (e.g. a query's skip/limit/group)
		self.result_count = result_count   # query result count, shown inline in the header
		self.config_name = config_name     # task/workflow/scan config name, shown in the header
		self.runner_id = runner_id
		self.source = ""   # the child command's tool name, for routing on_line output
		self.count = 0
		self.lines = 0
		self.raw_lines = 0           # hidden raw-output lines (the reveal arrow only shows if > 0)
		self.done = False
		self.failed = False          # an error was routed to this runner -> red cross on finish
		self._spin_frame = 0
		self._spin_timer = None
		self._head_stale = False     # a count change skipped while off screen (see _refresh_head)
		self._collapsed = True
		self._raw_collapsed = True   # raw command output hidden until the command is clicked
		self._raw_text = None        # accumulated raw output, rendered by the single _raw_static
		self._raw_static = None
		self._cmd_hl = None          # (command, highlighted Text) cache for _cmd_render
		self.subpanels: dict = {}   # source -> nested RunnerPanel (workflow/scan children)
		self._pending: list = []    # lines of a folded card, mounted when it is first unfolded
		self.branch = ""            # a workflow / scan child's tree branch: "├─ ", or "└─ " for its last child
		self._started, self._ended = time.monotonic(), None   # how long it ran, shown on its header
		self._head_width = 0

	def compose(self) -> ComposeResult:
		# Level 1: the header (click to expand). Level 2 (box): the command + secator
		# findings. Level 3: click the command to reveal the RAW command output.
		yield Head(self._header(), classes="runner-head")
		box = Vertical(classes="runner-box")
		box.display = False
		with box:
			with Vertical(classes="runner-cmdwrap"):
				if self.command:
					yield _CmdLine(self._cmd_render(), classes="runner-cmd")
			if self.meta:
				yield Static(Text.from_markup(f"[#6b7187]{escape(self.meta)}[/]"), classes="runner-meta")
			raw = Vertical(classes="runner-raw")
			raw.display = False
			yield raw
			yield Vertical(classes="runner-out")
		yield box

	def _cmd_render(self) -> Text:
		# '$ <bash-highlighted command>'; highlighting is cached so the reveal toggle stays cheap
		if self._cmd_hl is None or self._cmd_hl[0] != self.command:
			self._cmd_hl = (self.command, command_text(self.command))
		t = self._cmd_hl[1].copy()
		if self.raw_lines:               # only offer the reveal arrow if there IS raw output
			arrow = "▼" if not self._raw_collapsed else "▶"
			t.append(f"  {arrow}", style="#6b7187")
		return t

	def _refresh_cmd(self) -> None:
		for cl in self.query(".runner-cmd"):
			cl.update(self._cmd_render())

	def toggle_raw(self) -> None:
		if not self.raw_lines:           # nothing hidden to reveal (e.g. a shell: output is visible)
			return
		_hold_scroll(self)
		self._raw_collapsed = not self._raw_collapsed
		self.query_one(".runner-raw", Vertical).display = not self._raw_collapsed
		if not self._raw_collapsed and self._raw_static is not None:
			self._raw_static.update(self._raw_text)
		self._refresh_cmd()

	def _desc(self) -> str:
		if self.verbs:
			return f"{self.verbs[self.done]} · {self.rname}"
		return self.rname or self.command or self.kind

	def _status_icon(self):
		"""(glyph, style) for the current state: animated orange spinner while running,
		green check on success, red cross on failure."""
		if not self.done:
			return self._SPIN[self._spin_frame % len(self._SPIN)], f"bold {self._RUN_COLOR}"
		if self.failed:
			return "✗", f"bold {self._FAIL_COLOR}"
		return "✓", f"bold {self._OK_COLOR}"

	def _header(self) -> Text:
		glyph, gstyle = self._status_icon()
		arrow = "▼" if not self._collapsed else "▶"
		if self.kind == "query":
			# a query shows its result count inline, e.g. "<description> (7 results)"
			kind = f"  ({self.result_count} results)" if self.result_count is not None else "  (query)"
			tail = ""
		elif self.verbs:
			kind, tail = "", ""
		else:
			# runner type + the config used, e.g. "(task • nmap)", so it's clear which ran
			kind = f" ({self.kind} • {self.config_name})" if self.config_name else f" ({self.kind})"
			tail = f"{self.count} findings" if self.count else ""
		if self._started is not None:   # a replayed card does not know how long it ran
			tail += (" · " if tail else "") + _duration((self._ended or time.monotonic()) - self._started)
		desc = self._desc()
		# the width the header has (its own once laid out); the count and duration sit at its right end
		width = self.size.width or ((self.app.size.width if self.app else 100) - 4)
		fixed = len(self.branch) + 2 + len(kind) + 3 + (len(tail) + 2 if tail else 0)
		budget = max(12, width - fixed)
		if len(desc) > budget:   # ellipsise only the description so the rest stays on one line
			desc = desc[: budget - 1] + "…"
		t = Text()
		t.append(self.branch, style="#3a4150")
		t.append(f"{glyph} ", style=gstyle)
		# a verb card's subject (a URL) stays whole for Ctrl+click when the title is ellipsised
		t.append(desc, style=Style(color="#8a8fa3", link=self.rname if self.verbs else None))
		t.append(kind, style="#5b6070")
		t.append(f"  {arrow}", style="#6b7187")
		if tail:
			t.append(" " * max(2, width - t.cell_len - len(tail)))
			t.append(tail, style="#6b7187")
		return t

	def on_resize(self, event) -> None:
		# the count and duration follow the right edge: the header keeps its one-line size, no relayout
		if event.size.width != self._head_width:
			self._head_width = event.size.width
			if not self.count and self._started is None:   # nothing at the right end: the header is the same
				return
			try:
				self.query_one(".runner-head", Head).update(self._header(), layout=False)
			except Exception:  # noqa: BLE001 - not composed yet
				pass

	def on_mount(self) -> None:
		# animate the spinner while the runner is pending/running; stops at finish(). A panel
		# already finished before mounting (a replayed ToolCallPanel, whose own on_mount runs
		# first) never needs it — don't leave a repeating timer behind.
		if self.done:
			return
		self._spin_timer = self.set_interval(0.12, self._tick_spin)

	def _tick_spin(self) -> None:
		if self.done:
			return
		self._spin_frame = (self._spin_frame + 1) % len(self._SPIN)
		try:
			head = self.query_one(".runner-head", Head)
			# Repaint only a card in view: refreshing one scrolled out of view makes Textual map every
			# widget of the conversation to find it, which stalls scrolling in a long conversation.
			if self.screen.can_view_partial(head):
				# a glyph swap keeps the size (no relayout), unless a count change is pending
				head.update(self._header(), layout=self._head_stale)
				self._head_stale = False
		except Exception:  # noqa: BLE001 - head may be gone during teardown
			pass

	def mark_failed(self) -> None:
		"""An error was routed to this runner — show a red cross (on finish / now if done)."""
		self.failed = True
		try:
			self._refresh_head()
		except Exception:  # noqa: BLE001
			pass

	def _refresh_head(self, layout: bool = True, defer: bool = False) -> None:
		head = self.query_one(".runner-head", Head)
		if defer and self._spin_timer is not None and not self.screen.can_view_partial(head):
			self._head_stale = True   # off screen while running: the spinner tick repaints it in view
			return
		self._head_stale = False
		head.update(self._header(), layout=layout)

	def toggle(self) -> None:
		_hold_scroll(self)
		self._collapsed = not self._collapsed
		if not self._collapsed:
			self.flush_pending()
		self.query_one(".runner-box", Vertical).display = not self._collapsed
		self._refresh_head()

	def _out(self, widget) -> None:
		"""Add a line to the card's body: kept aside while the card is folded, so a long scan mounts only what is
		looked at (every layout pass walks all mounted widgets)."""
		if self._collapsed:
			self._pending.append(widget)
		else:
			self.query_one(".runner-out", Vertical).mount(widget)

	def flush_pending(self):
		"""Mount the lines kept aside, in one go; returns the mount to await, or None."""
		pending, self._pending = self._pending, []
		return self.query_one(".runner-out", Vertical).mount_all(pending) if pending else None

	def pending_widgets(self) -> list:
		return list(self._pending)

	def set_collapsed(self, collapsed: bool) -> None:
		if self._collapsed != collapsed:
			self.toggle()

	def add_finding(self, renderable) -> None:
		self._clear_empty_note()
		self.count += 1
		self._out(Static(renderable, classes="out-line"))
		self._refresh_head(defer=True)

	def bump(self) -> None:
		# count a finding that landed in a nested sub-panel (container total)
		self._clear_empty_note()
		self.count += 1
		self._refresh_head(defer=True)

	def add_note(self, note) -> None:
		# a workflow/scan-level line (e.g. "Skipped task …") — keeps the box non-empty.
		# ``note`` is a ready widget (e.g. a LevelLine) or a renderable.
		self._clear_empty_note()
		self.lines += 1
		if not isinstance(note, Widget):
			note = Static(note, classes="out-line")
		self._out(note)

	def add_output(self, text: str) -> None:
		# VISIBLE output (e.g. a shell command's stdout — it IS the result, not hidden
		# behind the command-click like a task's raw stdout). Line-capped, plain text.
		self._clear_empty_note()
		if self.lines >= 500:
			return
		self.lines += 1
		if self.lines == 500:
			text = "… (output truncated)"
		self._out(Static(Text(text), classes="out-raw"))

	async def subpanel(self, source: str) -> "RunnerPanel":
		# get/create a nested task panel for a workflow/scan child, keyed by task name.
		# await the mount so the sub-panel is composed before we write into it.
		source = source or "results"
		sp = self.subpanels.get(source)
		if sp is None:
			self._clear_empty_note()
			sp = RunnerPanel("task", source)
			sp.done = self.done
			sp.branch = "└─ "   # the last child so far; the one before it now has a sibling below
			for before in reversed(list(self.subpanels.values())[-1:]):
				before.branch = "├─ "
				before._refresh_head(defer=True)
			self.subpanels[source] = sp
			waiting = self.flush_pending()   # the lines before it stay before it
			if waiting is not None:
				await waiting
			await self.query_one(".runner-out", Vertical).mount(sp)
		return sp

	def set_command(self, cmd: str) -> None:
		# add the clickable '$ command' line (once); click it to reveal the raw output
		if self.command or not cmd:
			return
		self._clear_empty_note()   # the command is a task log — drop a stale "(no output)"
		self.command = cmd
		self.query_one(".runner-cmdwrap", Vertical).mount(_CmdLine(self._cmd_render(), classes="runner-cmd"))

	def add_raw(self, text: str) -> None:
		# RAW command output: plain Text, never markup-parsed (target-controlled), kept
		# hidden under the command line (click the command to reveal). Line-capped.
		self._clear_empty_note()
		if self.raw_lines >= 500:
			return
		self.raw_lines += 1
		self.lines += 1
		if self.raw_lines == 1:
			self._refresh_cmd()         # now there's raw output -> show the reveal arrow
		if self.raw_lines == 500:
			text = "… (output truncated)"
		# one growing Static for the whole raw block (not a widget per line): every layout
		# pass walks all displayed widgets, so hundreds of line widgets make toggles lag.
		if self._raw_static is None:
			self._raw_text = Text(text)
			self._raw_static = Static(self._raw_text, classes="out-raw")
			self.query_one(".runner-raw", Vertical).mount(self._raw_static)
		else:
			self._raw_text.append("\n" + text)
			if not self._raw_collapsed:   # hidden: repainted on reveal (an update off screen remaps the whole view)
				self._raw_static.update(self._raw_text)

	def _clear_empty_note(self) -> None:
		# drop the "(no output)" placeholder once ANY real content arrives — it may have been
		# added by finish() before a buffered command/finding flushed in (parallel-batch race).
		self._pending = [w for w in self._pending if not w.has_class("empty-note")]
		try:
			for n in self.query_one(".runner-out", Vertical).query(".empty-note"):
				n.remove()
		except Exception:  # noqa: BLE001 - box may be gone
			pass

	def finish(self) -> None:
		self.done = True
		self._ended = self._ended or time.monotonic()
		if self._spin_timer is not None:
			self._spin_timer.stop()   # stop animating: the icon is now a check/cross
			self._spin_timer = None
		for sp in self.subpanels.values():
			sp.finish()
		# a container is failed if any child failed (its own error may have landed on a child)
		if self.subpanels and any(sp.failed for sp in self.subpanels.values()):
			self.failed = True
		# "(no output)" only when the task produced NOTHING to look at — no findings, no output,
		# no command (the command itself is a task log, so its presence means there's something)
		if not self.count and not self.lines and not self.command and not self.subpanels:
			self._out(Static(Text.from_markup("[dim i](no output)[/]"), classes="out-line empty-note"))
		self._refresh_head()


# Replayed tool calls use the same card kinds the live stream renders for runner tools.
_TOOL_KINDS = {
	"run_task": "task", "run_workflow": "workflow", "run_scan": "scan",
	"run_shell": "shell", "query_workspace": "query",
}
# Tools whose card reads "<verb> · <the argument>": (running verb, done verb, argument).
TOOL_VERBS = {"fetch_url": ("Fetching web page", "Fetched web page", "url")}
_REPLAY_RESULT_LINES = 200


_ENVELOPE_RE = re.compile(r"^\s*<workspace_data>\s*(.*?)\s*</workspace_data>(.*)$", re.DOTALL)


def _tool_result_text(result) -> "tuple[str, bool, int | None]":
	"""(display text, failed?, result count) for a tool message's content.

	Runner/query results are saved as ``format_tool_result`` JSON (``{"status": "success"|
	"error", "count": N, "results": [...]}``) fenced in ``<workspace_data>`` (plus optional
	guidance appended after the fence); rejected calls are a bare ``{"error": ...}`` object.
	"""
	if result is None:
		return "", False, None
	text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)
	trailer = ""
	m = _ENVELOPE_RE.match(text)
	if m:
		text, trailer = m.group(1), m.group(2).strip()
	failed, count = False, None
	try:
		data = json.loads(text)
	except (ValueError, TypeError):
		data = None
	if isinstance(data, dict):
		failed = bool(data.get("error")) or data.get("status") == "error"
		if isinstance(data.get("results"), list):
			count = data.get("total_count") or data.get("count")
			if not isinstance(count, int):
				count = len(data["results"])
	elif isinstance(data, list):
		count = len(data)
	if data is not None and not isinstance(data, str):
		text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
	if trailer:
		text = f"{text}\n{trailer}"
	lines = text.splitlines()
	if len(lines) > _REPLAY_RESULT_LINES:
		lines = lines[:_REPLAY_RESULT_LINES] + [f"… ({len(lines) - _REPLAY_RESULT_LINES} more lines)"]
	return "\n".join(lines), failed, count


_RESULTS_RE = re.compile(r'"count":(\d+),"results":\[')


def _restore(value, decrypt):
	"""``value`` with ``decrypt`` applied to each of its strings, keys and nested containers included."""
	if isinstance(value, str):
		return decrypt(value)
	if isinstance(value, dict):
		return {_restore(k, decrypt): _restore(v, decrypt) for k, v in value.items()}
	if isinstance(value, list):
		return [_restore(v, decrypt) for v in value]
	return value


def result_items(result, decrypt=None) -> "tuple[int, list] | None":
	"""(count, items) of a tool result's results; None for a result without results.

	A result cut to fit the model's context (or a saved message) is no longer valid JSON: its results are read one
	at a time, up to the cut. ``decrypt`` restores the real values of each item once it is decoded: a value can
	hold a quote or a backslash, which would break the JSON text.
	"""
	text = result if isinstance(result, str) else ""
	m = _RESULTS_RE.search(text)
	if m is None:
		return None
	count, decoder, pos, items = int(m.group(1)), json.JSONDecoder(), m.end(), []
	try:
		while text[pos] != "]":
			item, pos = decoder.raw_decode(text, pos)
			items.append(_restore(item, decrypt) if decrypt else item)
			if text[pos] == ",":
				pos += 1
	except (ValueError, IndexError):   # the cut
		pass
	return count, items


def query_results(result, decrypt=None) -> "Text | None":
	"""A query's results as the console prints them (a compact JSON line for an item that is not a finding), then
	how many the model did not get; None for a result without results."""
	parsed = result_items(result, decrypt)
	if parsed is None:
		return None
	count, rows = parsed[0], []
	for item in parsed[1]:
		finding = rehydrate(item) if isinstance(item, dict) else None
		rows.append(finding_text(finding, item) if finding else Text(json.dumps(item, ensure_ascii=False, default=str)))
	if not rows and not count:
		return None
	if count > len(rows):
		rows.append(Text(f"+{count - len(rows)} more", style="#6b7187"))
	return Text("\n").join(rows)


class ToolCallPanel(RunnerPanel):
	"""A tool call replayed from saved history (resume): a finished, collapsible card like the
	live runner cards, whose box shows the call's arguments and its result (linked by the
	tool_call id). Built from the history alone, so it works for any saved session. A ``plain``
	result is shown as is: a tool's own display text, never read as a result envelope."""

	def __init__(self, name: str, args=None, result=None, plain=False, decrypt=None):
		args = args if isinstance(args, dict) else {}
		kind = _TOOL_KINDS.get(name, "tool")
		verbs = TOOL_VERBS.get(name)
		desc = str(args.get("description") or (verbs and args.get(verbs[2])) or "")
		command, config_name = "", None
		if kind == "shell":
			command = str(args.get("command") or "")
		elif kind == "query":
			q = args.get("query")
			command = q if isinstance(q, str) else json.dumps(q, ensure_ascii=False)
		elif kind in ("task", "workflow", "scan"):
			config_name = str(args.get("name") or "") or None
		else:
			config_name = name
		if plain:
			text, failed, count = str(result or ""), False, None
		else:
			text, failed, count = _tool_result_text(decrypt(result) if decrypt and isinstance(result, str) else result)
		super().__init__(kind, desc or name, command=command, config_name=config_name,
		                 result_count=count if kind == "query" else None)
		self.tool_name = name
		self.verbs = verbs[:2] if verbs and desc else None
		self._started = None   # replayed: how long it ran is not known
		skip = {"description", verbs and verbs[2]} | ({"command"} if kind == "shell" else set())
		skip |= {"query"} if kind == "query" else set()
		self._args = {k: v for k, v in args.items() if k not in skip}
		self._result_text = text
		self._results = query_results(result, decrypt) if kind == "query" else None
		self.failed = failed

	def on_mount(self) -> None:
		# the body is kept aside while the card is folded (see _out): a resumed session mounts only headers
		if self._args:
			self.lines += 1
			self._out(Static(Text("args: " + json.dumps(self._args, ensure_ascii=False, default=str), style="#7b8296"),
			                 classes="out-line tool-args"))
		if self._results is not None:
			self.lines += 1
			self._out(Static(self._results, classes="out-line tool-result"))
		elif self._result_text:
			self.lines += 1
			self._out(Static(Text(self._result_text), classes="out-raw tool-result"))
		self.finish()   # replayed: already done — no spinner


class _BlockHead(Static):
	"""Clickable header that toggles its parent BlockPanel."""
	def on_click(self) -> None:
		panel = self.parent
		if isinstance(panel, BlockPanel):
			panel.toggle()


class BlockPanel(Vertical):
	"""A collapsible 'Blocked <description>' entry for a guardrail-denied action —
	expand to reveal which command/runner was blocked and the reason."""

	def __init__(self, description: str, reason: str = "", command: str = ""):
		super().__init__(classes="runner-panel")
		self.description = description or "action"
		self.reason = reason or ""
		self.command = command or ""
		self._collapsed = True

	def compose(self) -> ComposeResult:
		yield _BlockHead(self._header(), classes="runner-head")
		box = Vertical(classes="runner-box")
		box.display = False
		with box:
			if self.command:
				yield Static(command_text(self.command), classes="runner-cmd")
			if self.reason:
				yield Static(Text.from_markup(f"[#d98a7a]{escape(self.reason)}[/]"), classes="out-line")
		yield box

	def _header(self) -> Text:
		arrow = "▼" if not self._collapsed else "▶"
		desc = self.description
		width = self.app.size.width if self.app else 100
		budget = max(12, width - 23)   # reserve for the shield + "Blocked " + the arrow
		if len(desc) > budget:
			desc = desc[: budget - 1] + "…"
		t = Text()
		# a shield before the word, so a guardrail denial reads as a guard stopping the action
		t.append("🛡 ", style="bold red")
		t.append("Blocked ", style="bold red")
		t.append(desc, style="#8a8fa3")
		t.append(f"  {arrow}", style="#6b7187")
		return t

	def toggle(self) -> None:
		_hold_scroll(self)
		self._collapsed = not self._collapsed
		self.query_one(".runner-box", Vertical).display = not self._collapsed
		self.query_one(".runner-head", _BlockHead).update(self._header())


# A finding-action tool -> the status a mark_vuln_* call sets: shown on its row when the finding does not carry it
# (an attempt that has just started, a replayed call).
MARK_STATUS = {
	"mark_vuln_exploited": "EXPLOITED", "mark_vuln_exploit_in_progress": "EXPLOITING",
	"mark_vuln_exploit_failed": "EXPLOIT FAILED", "mark_vuln_false_positive": "FALSE_POSITIVE", "mark_vuln_fixed": "FIXED",
}
FINDING_ACTIONS = ("add_finding", "update_finding", "add_vuln_poc", *MARK_STATUS)
# A finding-action tool -> its diff mark, so the rows read like a unified diff: '+' a finding (or a
# PoC) added, '-' one removed, '~' one changed in place (an update_finding or a mark_vuln_* status
# change). `_REMOVED_ACTIONS` names the removal tools so the '-' mark is wired for them; none feed
# the TUI today, but keeping the diff palette complete means a removal renders correctly if one lands.
_ADDED_ACTIONS = frozenset({"add_finding", "add_vuln_poc"})
_REMOVED_ACTIONS = frozenset({"remove_finding", "delete_finding"})


def action_mark(tool: str) -> str:
	"""The diff mark for a finding action: '+' added, '-' removed, '~' changed in place."""
	if tool in _ADDED_ACTIONS:
		return "+"
	if tool in _REMOVED_ACTIONS:
		return "-"
	return "~"


# extra_data key a mark_vuln_* call keeps its reason in
_REASON_KEYS = {
	"mark_vuln_exploit_failed": "exploit_failed_reason", "mark_vuln_false_positive": "false_positive_reason",
	"mark_vuln_fixed": "fixed_reason",
}
_STATUS_COLORS = {
	"EXPLOITED": "#ff6b6b", "EXPLOITING": "#e0882e", "EXPLOIT FAILED": "#e0b050", "FALSE_POSITIVE": "#8a8fa3",
	"FIXED": "#3fb950",
}
_DERIVED_FIELDS = ("confidence_nb", "severity_nb")


def finding_field(doc: dict, key: str):
	"""The value of a finding field, ``extra_data.<key>`` included."""
	if key.startswith("extra_data."):
		return (doc.get("extra_data") or {}).get(key[len("extra_data."):])
	return doc.get(key)


def finding_action(tool: str, finding=None, before=None, fields=(), attempt=None, poc="", reason="", label=""):
	"""The row of a finding action: ``finding`` is the finding after it, ``before`` its values before (when known),
	``fields`` what an update changed, ``attempt`` the exploit attempt a verdict recorded."""
	finding, before, attempt = finding or {}, before or {}, attempt or {}
	if tool == "add_finding":
		changes = []
	elif tool in MARK_STATUS:
		new = "FALSE_POSITIVE" if finding.get("is_false_positive") else finding.get("status")
		old = before.get("status")
		if tool == "mark_vuln_exploit_in_progress":   # an attempt that started does not change the doc: it is before
			new, old = MARK_STATUS[tool], old or finding.get("status")
		changes = [("status", old, new or MARK_STATUS[tool])]
	elif tool == "add_vuln_poc":
		changes = [("PoC added", None, None)]
	else:
		changes = [(f, finding_field(before, f), finding_field(finding, f)) for f in fields if f not in _DERIVED_FIELDS]
	if tool in ("mark_vuln_exploited", "add_vuln_poc"):
		poc = attempt.get("poc") or poc or finding.get("poc") or ""
	reason = reason or attempt.get("reason") or finding_field(finding, f"extra_data.{_REASON_KEYS.get(tool)}") or ""
	details = []
	if poc:
		details.append(SelectableStatic(markdown_text(str(poc)), classes="out-line"))
	if reason:
		details.append(Static(Text.assemble(("reason: ", "#8a8fa3"), str(reason)), classes="out-line"))
	row = finding_text(None, finding) if finding.get("_type") else Text(str(label or finding.get("_uuid") or tool))
	return ActionPanel(action_mark(tool), row, changes, details)


def _dict(value) -> dict:
	return value if isinstance(value, dict) else {}


def replayed_finding_action(tool: str, args: dict, result, found: dict, decrypt=None):
	"""The row of a finding action replayed from saved history, built from its call, its result (the finding added,
	the attempt recorded) and ``found``, the findings by ``_uuid`` the session read so far, which it updates. None
	for a call that failed: its card shows the error."""
	if _tool_result_text(result)[1]:
		return None
	items = [item for item in (result_items(result, decrypt) or (0, []))[1] if isinstance(item, dict)]
	fields = dict(_dict(args.get("fields")))
	if tool == "add_finding":
		added = next((item for item in items if item.get("_type")), {"_type": args.get("_type"), **fields})
		return finding_action(tool, added)
	uuid = str(args.get("_uuid") or "")
	before, attempt = found.get(uuid) or {}, {}
	if tool == "update_finding":
		extra = {**_dict(fields.pop("extra_data", None)), **_dict(args.get("extra_data"))}
		after = {**before, **fields, "extra_data": {**_dict(before.get("extra_data")), **extra}} if before else {}
		changed = [*fields, *(f"extra_data.{key}" for key in extra)]
	else:   # a verdict or a PoC, on the vulnerability as read so far, else as its attempt names it
		attempt = next((item for item in items if item.get("_type") == "exploit_attempt"), {})
		after = dict(before) or ({"_type": "vulnerability", "name": attempt.get("vuln_name"), "id": attempt.get("vuln_id"),
		                          "matched_at": attempt.get("matched_at")} if attempt else {})
		if tool in MARK_STATUS and tool != "mark_vuln_exploit_in_progress" and after:
			keep = tool == "mark_vuln_exploit_failed" and before.get("status") == "EXPLOITED"   # a success stays
			after.update(status="EXPLOITED" if keep else MARK_STATUS[tool], is_false_positive=tool == "mark_vuln_false_positive")
		changed = ()
	if before and after:
		found[uuid] = after
	return finding_action(tool, after, before, changed, attempt, poc=str(args.get("poc") or ""),
	                      reason=str(args.get("reason") or ""), label=uuid)


def _short(value, size=40) -> str:
	text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
	text = " ".join(text.split())
	return text if len(text) <= size else text[:size - 1] + "…"


class _ActionHead(Static):
	"""Clickable header that toggles its parent ActionPanel."""
	def on_click(self) -> None:
		panel = self.parent
		if isinstance(panel, ActionPanel):
			panel.toggle()


class ActionPanel(Vertical):
	"""An AI finding-action row: a diff mark ('+' added, '~' changed, '-' removed), the finding as its own one-line
	rendering, then what changed (' · field: old → new'), on one line ellipsised from the finding. It expands to the
	whole finding and the text the action recorded (a PoC, a reason) when the row does not show all of it."""

	# the diff palette: green add, amber change, red remove — reads at a glance like a unified diff
	# (all three have light-terminal counterparts in secator.tui.palette).
	MARKS = {"+": "bold #3fb950", "~": "bold #d7a93b", "-": "bold #ff6b6b"}

	def __init__(self, mark: str, finding_renderable: Text, changes=(), details=()):
		super().__init__(classes="runner-panel")
		self.mark = mark
		self.finding = finding_renderable
		self.changes = list(changes)   # (field, old, new): old None when unknown, new None for a field-less note
		self.details = list(details)   # widgets shown under the finding once expanded
		self._collapsed = True
		self._truncated = False
		self._head_width = 0

	@property
	def expandable(self) -> bool:
		return bool(self.details) or self._truncated

	def compose(self) -> ComposeResult:
		head = self._header()
		yield _ActionHead(head, classes="runner-head")
		box = Vertical(classes="runner-box")
		box.display = False
		with box:
			yield Static(self.finding, classes="out-line")
			yield from self.details
		yield box

	def _suffix(self) -> Text:
		t = Text()
		for field, old, new in self.changes:
			t.append(" · ", style="#666b80")
			t.append(field, style="#8a8fa3")
			if new is None:
				continue
			if old not in (None, "") and old != new:
				t.append(f": {_short(old)}", style="#8a8fa3")
			t.append(" → ", style="#666b80")
			color = _STATUS_COLORS.get(str(new), "#cdd6e4") if field == "status" else "#cdd6e4"
			t.append(_short(new), style=f"bold {color}" if field == "status" else color)
		return t

	def _header(self) -> Text:
		width = self.size.width or ((self.app.size.width if self.app else 100) - 4)
		body = Text(" ").join(self.finding.split("\n"))
		for match in URL.finditer(body.plain):   # a URL the ellipsis cuts still opens whole on Ctrl+click
			url = match.group().rstrip(TRAILING)
			body.stylize(Style(link=url), match.start(), match.start() + len(url))
		suffix = self._suffix()
		budget = max(12, width - 2 - suffix.cell_len - 3)
		self._truncated = body.cell_len > budget
		if self._truncated:
			body.truncate(budget, overflow="ellipsis")
		t = Text(f"{self.mark} ", style=self.MARKS.get(self.mark, ""))
		t.append_text(body)
		t.append_text(suffix)
		if self.expandable:
			t.append(f"  {'▼' if not self._collapsed else '▶'}", style="#6b7187")
		t.truncate(width, overflow="ellipsis")
		return t

	def on_resize(self, event) -> None:
		if event.size.width != self._head_width:
			self._head_width = event.size.width
			try:
				self.query_one(".runner-head", _ActionHead).update(self._header())
			except Exception:  # noqa: BLE001 - not composed yet
				pass

	def toggle(self) -> None:
		if not self.expandable:
			return
		_hold_scroll(self)
		self._collapsed = not self._collapsed
		self.query_one(".runner-box", Vertical).display = not self._collapsed
		self.query_one(".runner-head", _ActionHead).update(self._header())


class RunGroup(Static):
	"""A one-line 'Ran N commands' row folding a run of runner cards the model ran without
	narrating between them. A mounted widget cannot move to another parent, so the cards stay
	where they streamed live: the row is mounted above the first one and hides or shows them.
	Folded on mount; click (or Enter when focused) toggles it."""

	BINDINGS = [("enter", "toggle", "Toggle commands")]

	def __init__(self, cards: list):
		super().__init__(classes="run-group")
		self.cards = list(cards)
		self._collapsed = True
		self.can_focus = True

	def _text(self) -> Text:
		failed = sum(1 for card in self.cards if card.failed)
		t = Text()
		t.append("Ran ", style="bold #9aa3b8")
		t.append(f"{len(self.cards)} commands", style="#8a8fa3")
		if failed:
			t.append(f"  ·  {failed} failed", style="#d98a7a")
		t.append(f"  {'▶' if self._collapsed else '▼'}", style="#6b7187")
		return t

	def on_mount(self) -> None:
		for card in self.cards:
			card.add_class("run-member")   # indented under the row when unfolded
		self._apply()

	def _apply(self) -> None:
		for card in self.cards:
			card.display = not self._collapsed
		self.update(self._text())

	def toggle(self) -> None:
		_hold_scroll(self)
		self._collapsed = not self._collapsed
		self._apply()

	def set_collapsed(self, collapsed: bool) -> None:
		if self._collapsed != collapsed:
			self.toggle()

	def action_toggle(self) -> None:
		self.toggle()

	def focus_on_click(self) -> bool:
		return False   # a click toggles but leaves focus in the prompt; Tab + Enter still work

	def on_click(self) -> None:
		self.toggle()


class LevelLine(Static):
	"""An info / warning / error line. An error's traceback stays folded under a dim
	'show traceback' toggle (click, or Enter when focused); ``label`` names another folded text."""

	BINDINGS = [("enter", "toggle", "Toggle traceback")]

	def __init__(self, line: Text, traceback: str = "", title: str = "", classes: str = "out-line",
	             label: str = "traceback"):
		self._line = line
		self.traceback = traceback or ""
		self.tb_title = title or ""
		self.label = label
		self._collapsed = True
		super().__init__(self._content(), classes=f"{classes} level-line")
		self.can_focus = bool(self.traceback)

	def _content(self) -> Text:
		t = self._line.copy()
		if not self.traceback:
			return t
		label = f"{'show' if self._collapsed else 'hide'} {self.label}"
		t.append(f"  {'▶' if self._collapsed else '▼'} {label}", style="#6b7187")
		if not self._collapsed:
			tb = f"{self.tb_title}:\n{self.traceback}" if self.tb_title else self.traceback
			t.append("\n" + "\n".join(f"   {ln}" for ln in tb.rstrip("\n").split("\n")), style="#7b8296")
		return t

	def toggle(self) -> None:
		if not self.traceback:
			return
		_hold_scroll(self)
		self._collapsed = not self._collapsed
		self.update(self._content())

	def action_toggle(self) -> None:
		self.toggle()

	def on_mount(self) -> None:
		# consecutive conversation level lines stay grouped: no gap between them, one gap
		# around the group (lines inside a runner panel have no margin to group)
		if self.has_class("out-line"):
			return
		siblings = self.parent.children
		i = siblings.index(self)
		if i and isinstance(siblings[i - 1], LevelLine) and not siblings[i - 1].has_class("out-line"):
			siblings[i - 1].add_class("level-grouped-below")
			self.add_class("level-grouped-above")

	def focus_on_click(self) -> bool:
		return False   # a click toggles but leaves focus in the prompt; Tab + Enter still work

	def on_click(self) -> None:
		self.toggle()


class _FocusFirstClick:
	"""Mixin for a prompt's option list: a click while its prompt is unfocused only focuses it
	(and highlights the clicked option) instead of answering, so a click meant to focus the
	prompt can't pick an option by accident. Keyboard selection is unchanged."""

	_focusing_click = False

	def focus_on_click(self) -> bool:
		# called on mouse down, BEFORE the screen moves focus here; the prompt may already be
		# gone (a second click landing after the first one answered it)
		self._focusing_click = self.parent is not None and not self.parent.has_focus_within
		return True

	def _on_click(self, event) -> None:
		if not self._focusing_click:
			return   # the list's own click handler selects the option
		self._focusing_click = False
		option = event.style.meta.get("option")
		if option is not None:
			self.highlighted = option
		event.prevent_default()


class _ChoiceOptions(_FocusFirstClick, OptionList):
	pass


class _ChoiceSelections(_FocusFirstClick, SelectionList):
	"""The multi-select list: a ✓ in front of each chosen entry and a ○ in front of the others, so what is
	selected reads by shape, not only by colour."""

	def render_line(self, y: int) -> Strip:
		strip = super().render_line(y)
		segments = []
		for segment in strip:
			index = (segment.style.meta or {}).get("option") if segment.style else None
			if segment.text == ToggleButton.BUTTON_INNER and index is not None:
				chosen = self.get_option_at_index(index).value in self.selected
				segment = Segment("✓" if chosen else "○", segment.style, segment.control)
			segments.append(segment)
		return Strip(segments, strip.cell_length)


def _prompt_hint(focused_hint: str, *extra) -> HorizontalGroup:
	"""The hint row under a prompt list: the key hint while the prompt is focused, a
	"click to focus" hint otherwise (swapped by CSS on :focus-within), plus ``extra``."""
	return HorizontalGroup(
		Static(Text.from_markup(f"[dim]{focused_hint}[/]"), classes="choice-hint choice-hint-focused"),
		Static(Text.from_markup("[dim]click to focus[/]"), classes="choice-hint choice-hint-blurred"),
		*extra,
		classes="choice-foot",
	)


class _DismissButton(Static):
	"""Muted "Dismiss" button on a choice prompt; same path as Esc. Not focusable, so a click
	while the prompt is unfocused only focuses the prompt (like its options)."""

	def __init__(self):
		super().__init__("Dismiss", classes="choice-dismiss")

	def on_click(self, event) -> None:
		event.stop()
		prompt = self.query_ancestor(ChoicePrompt)
		if prompt.has_focus_within:
			prompt.dismiss_prompt()
		else:
			prompt.focus_list()


class ChoicePrompt(Vertical):
	"""A follow-up choice box that REPLACES the input box while active (it lives in the input
	slot, keeping the top rule), so the user must act on it.

	↑/↓ move; Enter sends the highlighted choice directly. Tab hands the current selection to
	the input box to ADD MORE DETAILS (the app prefills + focuses it; the user edits and
	Enter sends that). Esc there returns to this choice box to change the selection.
	Esc (or the Dismiss button) on the box dismisses it. While the box is unfocused, the
	first click only focuses it. Multi-choice uses a SelectionList (space toggles)."""

	def __init__(self, choices: list, multiple: bool, resolve, to_input):
		super().__init__(classes="choice-box")
		self._choices = list(choices)
		self._multiple = multiple
		self._resolve = resolve        # called with the final answer string
		self._to_input = to_input      # called with the current selection to switch to input mode
		self._answered = False

	def compose(self) -> ComposeResult:
		header = "Pick one or multiple choices" if self._multiple else "Pick one choice"
		yield Static(Text.from_markup(f"[b #e6c15a]{header}[/]"), classes="choice-q")
		if self._multiple:
			yield _ChoiceSelections(*[(Text(str(c)), i) for i, c in enumerate(self._choices)], classes="choice-list")
			hint = "space to toggle · enter to send · tab to add more details · esc to dismiss"
		else:
			yield _ChoiceOptions(*(Text(str(c)) for c in self._choices), classes="choice-list")
			hint = "↑/↓ to move · enter to send · tab to add more details · esc to dismiss"
		yield _prompt_hint(hint, _DismissButton())

	def on_mount(self) -> None:
		self.call_after_refresh(self.focus_list)

	def focus_list(self) -> None:
		# keep the list focused so the keyboard drives it without clicking into the box first
		try:
			self.query_one(".choice-list").focus()
		except Exception:  # noqa: BLE001 - widget may be gone
			pass

	def selection_text(self) -> str:
		"""The toggled choices joined (multi) or the currently highlighted choice (single).

		In multi-choice with nothing toggled yet, fall back to the HIGHLIGHTED row — pressing
		Enter (or Tab) on a row the user is sitting on should send that row, not an empty answer.
		"""
		try:
			if self._multiple:
				sel = self.query_one(SelectionList)
				if sel.selected:
					return ", ".join(self._choices[i] for i in sel.selected)
				h = sel.highlighted
				return self._choices[h] if h is not None and 0 <= h < len(self._choices) else ""
			ol = self.query_one(OptionList)
			i = ol.highlighted if ol.highlighted is not None else 0
			return self._choices[i] if 0 <= i < len(self._choices) else ""
		except Exception:  # noqa: BLE001
			return ""

	def submit(self, value: str = None) -> None:
		if self._answered:
			return
		self._answered = True
		self._resolve(value if value is not None else self.selection_text())

	def dismiss_prompt(self) -> None:
		"""Dismiss: "none of these choices work for me" (Esc or the Dismiss button). Resolves
		the prompt with the dismiss sentinel via the same submit path as the choices."""
		self.submit(DISMISS_ANSWER)

	def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
		# single-choice: Enter (or click) on an option sends it directly
		self.submit(str(event.option.prompt))

	def on_key(self, event) -> None:
		if self._answered:
			return
		if event.key == "escape":
			event.stop()
			event.prevent_default()
			self.dismiss_prompt()
		elif event.key == "tab":
			event.stop()
			event.prevent_default()
			self._to_input(self.selection_text())
		elif self._multiple and event.key == "enter":
			event.stop()
			self.submit()


class PermissionPrompt(Vertical):
	"""Neutral Approve / Approve all / Deny list for a permission ask (↑/↓ + Enter). Lives in
	the input slot (REPLACES the input box, like ChoicePrompt) so the user must act on it, and
	shows the command/context that needs approval so the decision isn't made blind."""

	_options = [("Approve", "allow"), ("Approve all", "allow_all"), ("Deny", "deny")]
	# what an approval is for (the permission engine's ptype) -> the tag shown on the card
	_KINDS = {
		"shell": "shell command", "target": "target out of scope", "read": "file read", "write": "file write",
		"subagent": "subagent", "stop_runner": "stop a runner",
	}

	def __init__(self, question: str, resolve, command: str = "", kind: str = "", options=()):
		super().__init__(classes="choice-box perm-card")
		self._question = question
		self._resolve = resolve
		self._command = command or ""
		self._kind = kind or ""
		self._answered = False
		# the runner's approvals, narrowest first, Deny last: each answers with its position, as two can be
		# labelled alike (a path that reads like the wording of the other); else the fixed three
		if options:
			self._options = [(label, str(i)) for i, label in enumerate(options)]

	def compose(self) -> ComposeResult:
		if self._kind:
			tag = self._KINDS.get(self._kind, self._kind.replace("_", " "))
			yield Static(Text(f" {tag.upper()} ", style="bold #11141b on #e0b050"), classes="perm-tag")
		yield Static(Text.from_markup(f"[b yellow]?[/] {escape(self._question)}"), classes="choice-q")
		# the command (or target/path) this approval is about, so the user sees what runs: a shell
		# command highlighted like the command line of a task card, anything else dim
		if self._command:
			shown = command_text(self._command) if self._kind == "shell" else Text(self._command, style="#7b8296")
			yield Static(shown, classes="perm-cmd")
		# labels hold paths and commands: shown as typed, never read as markup
		yield _ChoiceOptions(*[Text(label) for label, _ in self._options], classes="choice-list")
		yield _prompt_hint("↑/↓ to move · enter to select · esc to deny")

	def on_mount(self) -> None:
		# focus after the first refresh so it reliably takes focus from the input box (no mouse)
		self.call_after_refresh(self.focus_list)

	def focus_list(self) -> None:
		try:
			self.query_one(".choice-list").focus()
		except Exception:  # noqa: BLE001 - widget may be gone
			pass

	def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
		if self._answered:
			return
		self._answered = True
		label, value = self._options[event.option_index]
		self._resolve(value)

	def on_key(self, event) -> None:
		if event.key == "escape" and not self._answered:   # Esc denies, like the Deny row
			event.stop()
			event.prevent_default()
			self._answered = True
			self._resolve(self._options[-1][1])


class KeysScreen(ModalScreen):
	"""The keys and commands over the conversation: the arrows and page keys scroll it, any other key or a
	click closes it."""

	DEFAULT_CSS = """
	KeysScreen { align: center middle; background: black 50%; }
	KeysScreen > VerticalScroll {
		width: 100; max-width: 96%; height: auto; max-height: 90%;
		border: round #47516b; padding: 1 2; background: #11141b;
	}
	"""
	_SCROLL = ("up", "down", "pageup", "pagedown", "home", "end")

	def __init__(self, body):
		super().__init__()
		self._body = body

	def compose(self) -> ComposeResult:
		with VerticalScroll():
			yield Static(self._body)
			yield _prompt_hint("any key to close")

	def on_key(self, event) -> None:
		if event.key not in self._SCROLL:
			event.stop()
			self.dismiss()

	def on_click(self, event) -> None:
		self.dismiss()


class SubagentRow(Static):
	"""A clickable card that opens a subagent's own conversation view — shaped like the runner/tool
	cards: a robot-head identity glyph, an animated status slot, the subagent label, a ``(subagent)``
	kind tag and a ``· open`` affordance (clickable the moment it appears). The status slot shows the
	shared card spinner WHILE the subagent runs and a green check once it hands back; the 🤖 head stays
	fixed beside it, since a terminal cell can't rotate the emoji itself. Under the card, the start of
	the objective the subagent was given (its view opens on the whole prompt)."""
	OBJECTIVE_LINES = 3
	OBJECTIVE_CHARS = 300
	_SPIN = RunnerPanel._SPIN            # same frames as the runner cards, so a running subagent reads alike
	_RUN_COLOR = "#c2a0ff"               # the subagent accent (matches the jobs-panel glyph)
	_OK_COLOR = "#3fb950"                # the green check the runner cards settle on

	def __init__(self, label: str, sid: str, objective: str = ""):
		super().__init__(classes="subagent-row")
		self.label = label
		self.sid = sid
		self.objective = objective.strip()
		self.done = False
		self._started = time.monotonic()   # how long it ran, reported on the handback line
		self._spin_frame = 0
		self._spin_timer = None
		self.update(self._text())

	def _status(self) -> "tuple[str, str]":
		"""(glyph, style) of the head's status slot: the animated spinner while running, a green check once ended."""
		if self.done:
			return "✓", f"bold {self._OK_COLOR}"
		return self._SPIN[self._spin_frame % len(self._SPIN)], f"bold {self._RUN_COLOR}"

	def _text(self) -> Text:
		glyph, gstyle = self._status()
		text = Text()
		text.append("🤖 ", style=self._RUN_COLOR)   # robot-head identity, always present
		text.append(f"{glyph} ", style=gstyle)
		text.append(self.label, style="#8a8fa3")
		text.append(" (subagent)", style="#5b6070")
		text.append("  · open", style="#6b7187")
		if self.objective:
			lines = self.objective.splitlines()
			brief = "\n".join(lines[:self.OBJECTIVE_LINES])[:self.OBJECTIVE_CHARS]
			if len(lines) > self.OBJECTIVE_LINES or len(brief) < len("\n".join(lines)):
				brief += "…"
			text.append("\n" + "\n".join(f"  {line}" for line in brief.splitlines()), style="#6b7187")
		return text

	def on_mount(self) -> None:
		# animate the status spinner while the subagent runs; mark_done() stops it (a row created
		# already done — e.g. never, but defensively — leaves no repeating timer behind)
		if not self.done:
			self._spin_timer = self.set_interval(0.12, self._tick)

	def _tick(self) -> None:
		if self.done:
			return
		self._spin_frame += 1
		try:
			# repaint only a row in view: refreshing one scrolled away makes Textual map the whole
			# conversation to find it (same guard the runner cards use). A glyph swap keeps the width.
			if self.screen.can_view_partial(self):
				self.update(self._text(), layout=False)
		except Exception:  # noqa: BLE001 - not mounted / screen gone during teardown
			pass

	def mark_done(self) -> None:
		self.done = True
		if self._spin_timer is not None:
			self._spin_timer.stop()   # the slot is now a fixed check, not an animation
			self._spin_timer = None
		self.update(self._text())

	def elapsed_text(self) -> str:
		"""How long the subagent ran, formatted as the cards show it (e.g. '6m43s')."""
		return _duration(time.monotonic() - self._started)

	def on_click(self) -> None:
		self.app._open_subview(self.sid)


class BackBar(Static):
	"""Clickable bar shown while viewing a secondary (subagent) view; returns to main."""
	def on_click(self) -> None:
		self.app._show_main()


class RunningStrip(OptionList):
	"""The list of the background jobs panel: the children running right now — background jobs and
	subagents. It is driven by the app's live registry (not scraped from the conversation widgets),
	so a child that runs in the background without drawing a card still shows here. One row per
	running item. Keyboard-navigable: ↑/↓ to move, Enter to open (a subagent opens its transcript,
	a runner its card), Esc closes the panel."""

	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		self._keys: list[str] = []   # the item keys currently shown, in order (to detect a structure change)

	def sync(self, rows) -> None:
		"""Show ``rows`` = ``[(key, prompt_text), …]``. Rebuild only when the set/order of keys
		changed (keeping the highlight on the same item); otherwise refresh each prompt in place so
		the spinner/elapsed tick never thrashes the scroll or drops the selection."""
		keys = [key for key, _ in rows]
		if keys != self._keys:
			prev = self.highlighted
			prev_key = self._keys[prev] if (prev is not None and 0 <= prev < len(self._keys)) else None
			self.clear_options()
			self.add_options([Option(text, id=key) for key, text in rows])
			self._keys = keys
			if keys:
				self.highlighted = keys.index(prev_key) if prev_key in keys else 0
		else:
			for index, (_key, text) in enumerate(rows):
				self.replace_option_prompt_at_index(index, text)

	def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
		# Enter (or a click) on a row opens that child (subagent transcript / runner card).
		event.stop()
		if event.option.id is not None:
			self.app._running_open(event.option.id)

	def on_key(self, event) -> None:
		# Esc closes the panel and hands focus back to the input box.
		if event.key == "escape":
			event.stop()
			event.prevent_default()
			self.app._close_running()


class StatusLine(Static):
	"""The status line under the conversation: a click opens the background jobs panel while any run."""
	def on_click(self) -> None:
		if self.app._running_count:
			self.app.action_focus_running()


class MetaBar(Horizontal):
	"""The bar under the input; its content adapts to the width it gets."""
	def on_resize(self, _event) -> None:
		self.app._render_meta()


class ContextMeter(Static):
	"""The model + context % on the right of the meta bar: a click opens the context usage view."""
	def on_click(self) -> None:
		self.app.action_toggle_usage()


class Grip(Static):
	"""Draggable left edge of a right-docked side panel — drag to resize its width.
	Resizes its OWN parent panel (the findings panel or the background-tasks panel)."""
	_dragging = False

	def on_mouse_down(self, event) -> None:
		self._dragging = True
		self.capture_mouse()
		event.stop()

	def on_mouse_up(self, event) -> None:
		self._dragging = False
		self.release_mouse()
		event.stop()

	def on_mouse_move(self, event) -> None:
		if not self._dragging:
			return
		total = self.app.size.width
		width = max(24, min(total - 20, total - event.screen_x))
		if self.parent is not None:
			self.parent.styles.width = int(width)
