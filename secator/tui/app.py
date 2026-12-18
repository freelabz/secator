"""Generic Textual app shell for secator TUIs.

``TUIApp`` is a reusable, frontend-agnostic base: it drives a runner's item stream
into collapsible runner panels, renders findings/info lines via each OutputType's own
``__rich__``, and provides the shared chrome — status spinner, input, prompts/steers,
subviews, and the lazy findings side panel. Domain frontends subclass it and override
two seams: ``_route_write`` (where an item is mounted) and ``_render_domain`` (handle
domain-specific item types). The AI frontend lives in ``secator.tui.ai``.

Textual is an OPTIONAL dependency — this module is only imported on the TUI path.
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import Counter
from typing import NamedTuple

from rich.cells import cell_len
from rich.markup import escape
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.geometry import Region
from textual.selection import Selection
from textual.widgets import OptionList, SelectionList, Static, TextArea
from textual.widgets.option_list import Option

from secator.ai.interactivity import DISMISS_ANSWER
from secator.tui.links import open_target, target_at
from secator.tui.palette import LightPalette, light_terminal
from secator.tui.render import finding_text, message_text, severity_rank, severity_strip, user_markdown
from secator.tui.widgets import (
	BackBar, BlockPanel, ChoicePrompt, ContextMeter, ConversationScroll, Grip, KeysScreen, LevelLine, MetaBar,
	PermissionPrompt, PromptInput, RunnerPanel, RunningStrip, SelectableStatic, StatusLine, SlashCommand,
	slash_command_help, slash_help)


def _level_line(item, d, own):
	"""An info/warning/error as one compact line; an error's traceback folds under it (click / Enter)."""
	t = d.get("_type")
	tb, tb_title = (str(d.get("traceback") or ""), str(d.get("traceback_title") or "")) if t == "error" else ("", "")
	return LevelLine(message_text(item, d, show_source=not own), tb, tb_title,
	                 classes=("err" if t == "error" else "ai") if own else "out-line")


def turn_rule(seconds, cost) -> Text:
	"""``14:02 · 1m12s · $0.04``: when a turn ended, how long it took and what it cost."""
	minutes, secs = divmod(max(0, int(seconds)), 60)
	parts = [time.strftime("%H:%M"), f"{minutes}m{secs:02d}s" if minutes else f"{secs}s"]
	if cost > 0:
		parts.append(f"${cost:.3f}" if cost < 0.01 else f"${cost:.2f}")
	return Text(" · ".join(parts))


FINDINGS_CAP = 5000   # rows of the findings panel
FINDINGS_LATE = 60    # seconds back each refresh reads again, for a finding stored after a newer one
FINDINGS_REDRAW = 0.3   # seconds a burst of findings has to arrive before the list is redrawn


class PendingAsk(NamedTuple):
	"""The question a worker thread waits on: its answer goes in ``holder["value"]``, then ``done`` is set."""
	done: threading.Event
	holder: dict
	choices: list
	kind: str               # stopped | permission
	commands: bool = False  # a slash command of the run may answer it (the end-of-turn prompt)


def _plain(widget):
	"""The text a widget shows, for /find."""
	try:
		shown = widget.render()
	except Exception:  # noqa: BLE001 - not laid out yet
		return ""
	return getattr(shown, "plain", "") or (shown if isinstance(shown, str) else "")


def _rejected(result):
	"""Whether a tool result is the error of a call rejected before it ran (a bare ``{"error": ...}`` object)."""
	try:
		data = json.loads(result) if isinstance(result, str) else None
	except ValueError:
		return False
	return isinstance(data, dict) and bool(data.get("error"))


class TUIApp(App):
	# No window chrome: transparent backgrounds so the user's terminal shows through,
	# no outer box, and the input has no side borders — just a top rule to separate it.
	CSS = """
	Screen {
		background: transparent;
		scrollbar-background: transparent; scrollbar-background-hover: transparent;
		scrollbar-background-active: transparent; scrollbar-color: #20262f;
		scrollbar-color-hover: #2b3245; scrollbar-color-active: #2b3245; scrollbar-size-vertical: 1;
	}
	#views { height: 1fr; }
	#convo, .subview { background: transparent; padding: 0 1; height: 1fr; }
	#backbar { height: 1; padding: 0 1; }
	#backbar:hover { text-style: bold; }
	.subview-title { color: #c2a0ff; margin: 0 0 1 0; }
	.subagent-row { height: auto; margin: 1 0; }
	.subagent-row:hover { text-style: bold; }
	/* the subagent's verdict/handback at the end of its view: red-outlined conclusion box */
	.handback-panel { border: round #c0392b; margin: 1 0; padding: 0 1; height: auto; background: transparent; }
	.handback-title { margin: 0 0 1 0; }
	.handback-usage { color: #6b7187; margin: 1 0 0 0; }
	.ai { color: #cdd6e4; }
	/* the user's messages carry an accent bar, so the turns of a long session are easy to find */
	/* the user's messages: a slightly raised background (no side bar), behind their `›` marker */
	.user { color: #7fd1e0; margin: 1 0; background: #262b3a; padding: 0 1; }
	/* the end of a turn: a rule with its time, duration and cost */
	.turn-rule { color: #5b6070; border-top: solid #2b3245; margin: 1 0 0 0; text-align: right; height: 2; }
	.err { color: #ff6b6b; }
	.action { margin: 1 0; }
	.note { margin: 1 0; }

	/* Claude-like runner entry: dim one-line header, arrow right after the text */
	.runner-panel { margin: 1 0; height: auto; }
	/* the header text is padded to the card width: the count and duration sit at its right end */
	.runner-head { height: 1; width: auto; }
	.runner-head:hover { text-style: bold; }
	/* expanded content: a left rule (indent), not a box — stays integrated.
	   a little vertical breathing room above/below so it reads as relaxed, not cramped. */
	.runner-box {
		height: auto; margin: 1 0 1 1; padding: 0 0 0 1;
		border-left: solid #2b3245; background: transparent;
	}
	.runner-cmdwrap { height: auto; }
	.runner-cmd { color: #7b8296; margin: 0 0 1 0; }   /* command: dim text, no background */
	.runner-meta { margin: 0 0 1 0; }                  /* a query's result count + skip/limit/group */
	.runner-cmd:hover { text-style: bold; }            /* click to reveal the raw output */
	.runner-raw { height: auto; margin: 0 0 1 0; }     /* raw command output (hidden by default) */
	.runner-out { height: auto; }
	.out-line { color: #cdd6e4; }
	.out-raw { color: #9aa3b8; }
	.level-line:focus { background: #20262f; }   /* an error line with a folded traceback */
	/* a conversation-level info/warning/error gets a blank line above and below; a run of them
	   stays grouped (one gap around the group). Lines inside a runner panel stay compact. */
	.level-line.ai, .level-line.err { margin: 1 0; }
	.level-line.level-grouped-above { margin: 0 0 1 0; }   /* full margins: margin-top alone zeroes the rest */
	.level-line.level-grouped-below { margin: 1 0 0 0; }
	.level-line.level-grouped-above.level-grouped-below { margin: 0; }

	/* follow-up / permission suggestion list */
	.choice { height: auto; margin: 1 0; }
	.choice-q { color: #e6c15a; margin: 0 0 1 0; }
	.choice-list { height: auto; max-height: 12; border: none; background: transparent; }
	/* multi-select mark (○ / ✓, see _ChoiceSelections in widgets.py): dim when off, cyan on */
	.choice-list > .selection-list--button { color: #3a4150; background: transparent; }
	.choice-list > .selection-list--button-highlighted { color: #556070; background: transparent; }
	.choice-list > .selection-list--button-selected { color: #7fd1e0; background: transparent; }
	.choice-list > .selection-list--button-selected-highlighted { color: #7fd1e0; background: transparent; }
	/* focused list: bold accent bar on the highlighted row. Unfocused: options dimmed and no
	   highlight bar, so it reads as "not active — the first click only focuses it". */
	.choice-list > .option-list--option { color: #6b7187; }
	.choice-list > .option-list--option-highlighted { background: transparent; color: #9aa3b8; }
	.choice-list:focus > .option-list--option { color: #cdd6e4; }
	.choice-list:focus > .option-list--option-highlighted {
		background: #23405a; color: #e6ecf5; text-style: bold;
	}

	/* lazy findings side panel (ctrl+f); 1/3 width by default, drag the grip to resize */
	#findings-panel { dock: right; width: 34%; display: none; background: transparent; }
	#findings-grip { width: 1; height: 1fr; background: #2b3245; color: #6b7187; }
	#findings-grip:hover { background: #3d6fb4; }
	#findings-body { width: 1fr; padding: 0 1; }
	#findings-title { height: auto; color: #c2a0ff; margin: 0 0 1 0; }
	#findings-list { height: 1fr; background: transparent; border: none; padding: 0; }
	#findings-list > .option-list--option-highlighted { background: #171a24; }

	/* background jobs panel (ctrl+r, or a click on the status line's running count): the background
	   jobs and subagents running right now, docked right like the findings panel. Esc closes it. */
	#jobs-panel { dock: right; width: 40%; display: none; background: transparent; padding: 0 1;
		border-left: solid #2b3245; }
	#jobs-title { height: auto; color: #c2a0ff; margin: 0 0 1 0; }
	#running-strip { height: 1fr; background: transparent; border: none; padding: 0; scrollbar-size-vertical: 1; }
	#running-strip > .option-list--option { color: #cdd6e4; padding: 0 0 1 0; }
	#running-strip > .option-list--option-highlighted { background: transparent; }
	#running-strip:focus > .option-list--option-highlighted { background: #20262f; }

	Markdown { background: transparent; margin: 0; padding: 0; }
	/* a blank row above: the live status line does not read as the conversation's last line */
	#status { height: 1; color: #6b7187; padding: 0 1; margin-top: 1; }
	/* neutral, no background — just a lighter top rule to set off the chat box. No padding:
	   the prompt line sits right between the two rules. Grows with the multi-line input
	   (1 line by default, up to a few). */
	#input-box {
		border: none; border-top: solid #47516b; background: transparent; height: auto; padding: 0;
		border-title-align: right; border-title-color: #6b7187; border-title-background: transparent;
	}
	/* the choice box takes the input box's place while a choice ask is active — same top rule
	   so the delimiter doesn't move (hidden otherwise) */
	#choice-host {
		border: none; border-top: solid #47516b; background: transparent;
		height: auto; display: none; padding: 0 1;
		border-title-align: right; border-title-color: #6b7187; border-title-background: transparent;
	}
	/* the top rule lights up in the accent colour while the prompt has focus */
	#choice-host:focus-within { border-top: solid #7fd1e0; }
	/* guardrails bypassed: the input and choice boxes are framed in red, whatever has the focus */
	#input-box.dangerous, #choice-host.dangerous, #choice-host.dangerous:focus-within { border-top: heavy #ff6b6b; }
	#input-box.dangerous #input-caret { color: #ff6b6b; }
	.choice-box { height: auto; }
	.choice-foot { height: auto; }
	.choice-hint { color: #6b7187; width: 1fr; }
	.choice-hint-focused { display: none; }
	.choice-box:focus-within .choice-hint-focused { display: block; }
	.choice-box:focus-within .choice-hint-blurred { display: none; }
	.choice-dismiss { width: auto; color: #6b7187; padding: 0 1; }
	.choice-dismiss:hover { color: #cdd6e4; text-style: bold; }
	/* the command/target a permission ask is about, shown above the Approve/Deny list */
	.perm-cmd { color: #7b8296; margin: 0 0 1 0; height: auto; }
	/* an approval is the one moment the user must act: an amber card, not one more question */
	.perm-card { border: round #e0b050; padding: 0 1; margin: 0 0 1 0; }
	.perm-tag { height: 1; margin: 0 0 1 0; }
	#input-caret { width: 3; height: 1; color: #7fd1e0; text-style: bold; content-align: center top; }
	/* layered field: the input and the placeholder occupy the same space; placeholder on top */
	#input-field { width: 1fr; height: auto; layers: field hint; }
	#prompt-input {
		width: 1fr; height: auto; max-height: 8;
		border: none; background: transparent; color: #e6ecf5; padding: 0 1 0 0;
	}
	#prompt-input:focus { border: none; background: transparent; }
	/* TextArea paints the cursor's line + gutter with $boost (a dark bar) once you start
	   typing — keep them transparent so the input blends into the terminal background. */
	#prompt-input .text-area--cursor-line { background: transparent; }
	#prompt-input .text-area--cursor-gutter { background: transparent; }
	/* light cursor block (dark glyph under it) so the caret is visible on a dark terminal.
	   text-style: none kills the theme's default `reverse`, which would otherwise swap these
	   and render a near-black block (what made the cursor look black). */
	#prompt-input .text-area--cursor { background: #e6ecf5; color: #11141b; text-style: none; }
	/* the empty input row: the placeholder overlaid on the left (only as wide as its text, hidden
	   while the input has the focus, so it never covers the cursor) and, BESIDE the input (never over
	   it), the keys that matter right now pinned to the right on one line that never wraps. The
	   faintest grey that keeps a 3:1 contrast on a dark background: a terminal that enforces a minimum
	   contrast turns any fainter text (or `dim` text) bright white. */
	#input-row { layer: field; width: 1fr; height: auto; }
	#input-placeholder, #key-hints { height: 1; color: #666b80; text-wrap: nowrap; }
	#input-placeholder { layer: hint; width: auto; }
	#key-hints { width: auto; padding: 0 1 0 2; }
	/* meta bar under the input: dangerous + mode on the left, context % on the right.
	   a top rule separates it from the input/choice box above (the "bottom delimiter"); the
	   bar is the very next row under it, with the same 1-column gutter as the prompt. */
	#meta-bar { height: auto; padding: 0 1; background: transparent;
		border: none; border-top: solid #47516b; }
	#meta-left { width: 1fr; height: 1; text-wrap: nowrap; text-overflow: ellipsis; }
	#meta-right { width: auto; height: 1; padding: 0 0 0 2; content-align: right top; color: #6b7187; }
	#meta-right:hover { text-style: bold; }
	/* the line /find went to */
	.find-hit { background: #23405a; }
	"""
	BINDINGS = [
		# Ctrl+C copies when text is selected (never quits/cancels the run then), else quits.
		# Priority so it is decided here first — a focused input can't swallow it.
		Binding("ctrl+c", "copy_or_quit", "Copy / Quit", priority=True),
		# copy-only alias (many terminals keep Ctrl+Shift+C for themselves; harmless if so)
		Binding("ctrl+shift+c,super+c", "copy_selection", "Copy", show=False, priority=True),
		# jump to the latest messages (a focused choice/permission list consumes `down`
		# first for navigation, so this only fires when not selecting)
		("down", "scroll_latest", "Scroll to latest"),
		("ctrl+o", "expand_all", "Expand/collapse all"),
		("ctrl+f", "toggle_findings", "Findings panel"),
		("ctrl+r", "focus_running", "Background jobs"),
		("ctrl+l", "toggle_usage", "Context usage"),
		# page through the open view from anywhere, without animation (see check_action)
		Binding("pageup", "scroll_view('page_up')", show=False, priority=True),
		Binding("pagedown", "scroll_view('page_down')", show=False, priority=True),
		Binding("home", "scroll_view('home')", show=False, priority=True),
		Binding("end", "scroll_view('end')", show=False, priority=True),
	]
	# full-screen, integrated: use the terminal's own background/palette, no command
	# palette, no footer chrome
	ansi_color = True
	ENABLE_COMMAND_PALETTE = False

	# Client-side slash commands: {"/cmd": (args, description)}. Typed alone (or with their
	# arguments) they are handled here and never sent to the runner; dispatched to
	# ``_slash_<cmd>`` (dashes as underscores). Listed by /help, completed with Tab.
	SLASH_COMMANDS = {
		"/help": SlashCommand(
			"[command]", "list the commands and keys, or show one command's details",
			"Without an argument: every slash command and the keyboard shortcuts. "
			"With one (e.g. /help name): that command's usage and details."),
		"/name": SlashCommand(
			"<name>", "rename the conversation",
			"Shown on the input box's top rule and saved with the session."),
		"/find": SlashCommand(
			"[text]", "find text in the conversation; alone, the next match",
			"Jumps to the latest line that contains the text (case-insensitive), unfolding the cards "
			"around it. /find alone goes to the next older match, and wraps around."),
	}
	# Notable key bindings, listed by /help (the bindings themselves live in BINDINGS and
	# PromptInput._on_key).
	KEY_HELP = (
		("enter", "send the message (or answer the pending question)"),
		("alt+enter / shift+enter / ctrl+j", "new line"),
		("tab", "complete a /command"),
		("shift+tab / ctrl+g", "toggle guardrails (enforced / bypass)"),
		("ctrl+t", "cycle the mode (auto / scan / chat / exploit)"),
		("ctrl+o", "expand / collapse all cards"),
		("ctrl+f", "findings panel"),
		("ctrl+r", "background jobs panel (↑/↓ move · enter open · esc close), or click the running count"),
		("ctrl+l", "context usage: tokens by kind of content (or click the context %)"),
		("down", "scroll to the latest message"),
		("pageup / pagedown", "scroll the conversation by a page"),
		("home / end", "first / latest message (when the input is empty)"),
		("esc", "stop the current turn while the agent works; deny an approval; else back to the choice list"),
		("up / down", "recall the messages you sent (on the first / last line of the input); text typed first "
		 "searches them"),
		("?", "keys and commands (in an empty input)"),
		("ctrl+c", "copy the selection, else quit"),
	)

	# AI modes the mode-cycle steps through (auto = let the runner detect/keep its mode).
	_MODE_CYCLE = ("auto", "scan", "chat", "exploit")
	# A prompt at the end of a turn at least this long (seconds) rings the bell; an approval always does.
	BELL_AFTER = 10

	def __init__(self, runner_builder=None, title="secator", subtitle="", initial_prompt="",
	             initial_dangerous=False, initial_mode="auto", session_name="", startup_status="starting…",
	             lock_input=False):
		super().__init__()
		self._runner_builder = runner_builder
		self._title = title
		self._subtitle = subtitle
		self._session_name = session_name or ""   # shown on the top delimiter; renamed via /name
		self._initial_prompt = initial_prompt or ""
		# Status shown while the runner builds, before it reports its own (e.g. "Loading
		# sessions…" while resuming, so the wait isn't mistaken for the model answering).
		self._startup_status = startup_status or ""
		# Hide + disable the input until the runner first asks the user something (a resume
		# lists sessions first: there is nothing to type into until one is picked).
		self._input_locked = bool(lock_input)
		self._current: RunnerPanel | None = None
		self._container: RunnerPanel | None = None   # most-recent workflow/scan nesting parent
		self._containers: dict = {}   # runner_id -> live workflow/scan panel (parallel batch:
		#                               several stream at once, routed by item _context id)
		self._leaf_panels: dict = {}  # runner_id -> live leaf task/shell panel. A parallel batch
		#                               of same-tool tasks shares a _source, so items are routed
		#                               by their OWNING runner id (task_chunk_id) to avoid
		#                               cross-wiring both tasks' output into one panel.
		self._subviews: dict = {}   # secondary-view id -> VerticalScroll (hidden)
		self._write: VerticalScroll | None = None   # where incoming items are mounted
		self._steers: list[str] = []
		self._steers_lock = threading.Lock()
		self._pending_ask = None
		self._active_choice = None   # the live ChoicePrompt, so an input-box submit collapses it
		self._active_permission = None   # the live PermissionPrompt (Approve/Deny), in the input slot
		self._status_text = ""
		self._status_spinning = False
		self._status_since = time.monotonic()
		self._spin_frame = 0
		self.scroll_sensitivity_y = 3.0   # lines per mouse wheel step
		self._running_count = 0   # background jobs + subagents running now, shown on the status line
		self._findings_src = None   # (workspace_id, context, session_id) for lazy querying
		self._findings_loading = False
		self._findings_seen: dict = {}     # finding _uuid -> its row, to update it when the finding changes
		self._findings_rows: list = []     # [severity rank, arrival, text, severity] of the findings panel, sorted
		self._findings_severities = Counter()   # findings in the panel by severity
		self._findings_since = None        # newest _timestamp read from the store; None before the first load
		self._findings_total = 0           # findings the store counted at the first load
		self._findings_redraw = False      # a redraw of the findings list is queued
		self._findings_dirty = False       # the rows changed since the list was drawn
		self._line_buffers: dict = {}      # source -> {cmd, lines} buffered until its card renders
		self._pending_output: dict = {}    # (source, rid) -> {cmd, lines} not yet flushed to the display
		self._output_lock = threading.Lock()
		self._output_flush_queued = False
		self._output_flushing = asyncio.Lock()   # a render's flush and the queued one never interleave
		self._parent_source: str = ""      # the top-level runner's source (set by the item feed);
		#                                    its OWN notes/errors render top-level, not buffered
		self._shown_uuids: set = set()     # findings already rendered inline (skip dups, e.g. a
		#                                    live-streamed finding later re-read via query_workspace)
		# Startup race: the runner takes a few seconds to build (LLM/driver/system-prompt setup)
		# before it asks for the first prompt. Input typed in that window is held here and handed
		# to the first ask_user instead of being dropped into _steers. `-p` supplies the prompt,
		# so there's nothing to await.
		self._prefill: str = ""
		# (a locked input can't be typed into, so there is no prefill to hand over either)
		self._awaiting_first_prompt: bool = not bool(self._initial_prompt) and not self._input_locked
		# ---- meta bar (guardrail setting / mode / context %) ----
		# Live state the runner reports via tui_set_meta each turn; seeded from the CLI opts so
		# the bar is correct before the first LLM turn reports back.
		self._meta: dict = {
			"dangerous": bool(initial_dangerous),
			"mode": initial_mode or "auto",
			"ctx_pct": None,
			"model": None,
			"workspace": None,
			"iteration": None,       # current / max iteration of the run, shown before the context % (AI frontend feeds it)
			"max_iterations": None,
		}
		# Pending user-requested control changes (Shift+Tab / Ctrl+T), drained by the
		# runner via tui_poll_control at its loop boundary and applied to the live run.
		self._control: dict = {}
		self._control_lock = threading.Lock()
		self._interrupt = threading.Event()   # Esc while the agent works: stop the turn (see tui_interrupted)
		self._sent: list[str] = []   # messages the user sent, recalled with up / down in the input
		self._recall_at = None       # index in _sent being shown, None when not recalling
		self._draft = ""             # the input as it was before recalling
		self._find = ("", None)      # last /find text and the (widget, line) it went to
		self._partial = None         # the model's reply while it is written (see tui_partial)
		self._turn_started = time.monotonic() if self._initial_prompt else None   # when the running turn began
		self._cost = self._turn_cost = 0.0   # the run's cost so far, and when the running turn began
		from secator.config import CONFIG
		self._bell = CONFIG.addons.ai.tui_bell
		if light_terminal(CONFIG.addons.ai.tui_theme):
			self._filters.append(LightPalette())
		# Per-subagent latest {mode, ctx_pct} (from its token_usage items), for the read-only
		# meta bar shown while drilled into that subagent's view.
		self._subagent_meta: dict = {}
		self._viewing_subagent: str | None = None   # sid of the open subagent view, else None

	def compose(self) -> ComposeResult:
		# no top header — the bottom meta bar carries the session/mode state now
		yield BackBar(Text.from_markup("[#7fd1e0]← Back to conversation[/]"), id="backbar")
		yield Vertical(ConversationScroll(id="convo"), id="views")
		yield StatusLine("", id="status")
		# Background jobs panel: the children running right now (background jobs + subagents). Fed by
		# the live registry, not scraped from the conversation widgets, so a background-by-default
		# child still shows. ctrl+r (or a click on the running count) opens it.
		yield Vertical(Static("", id="jobs-title"), RunningStrip(id="running-strip"), id="jobs-panel")
		yield Horizontal(
			Grip("│", id="findings-grip"),
			Vertical(
				Static("Findings", id="findings-title"),
				OptionList(id="findings-list"),
				id="findings-body",
			),
			id="findings-panel",
		)
		# While a choice ask is active the choice box REPLACES the input box in the same slot
		# (both carry the same top rule, so the delimiter stays put); Tab swaps the selection
		# into the input to add details. Only one of the two is ever visible.
		yield Vertical(id="choice-host")
		yield Horizontal(
			Static("❯", id="input-caret"),
			# a layered field: the multi-line input, with the placeholder overlaid on top of it
			# (shown only while empty — TextArea has no native placeholder)
			Vertical(
				Horizontal(PromptInput(id="prompt-input"), Static(self._key_hints(), id="key-hints"), id="input-row"),
				Static("Message…", id="input-placeholder"),
				id="input-field",
			),
			id="input-box",
		)
		# meta bar: left = guardrail setting + current mode (cyclable via Shift+Tab /
		# Ctrl+T on the main conversation; read-only in a subagent drill-in);
		# right = main-loop model + % of its context window used.
		yield MetaBar(
			Static("", id="meta-left"),
			ContextMeter("", id="meta-right"),
			id="meta-bar",
		)

	def on_mount(self) -> None:
		self.title = self._title
		self.sub_title = self._subtitle
		self.query_one("#backbar").display = False
		self._write = self.query_one("#convo", VerticalScroll)
		if self._input_locked:
			self._set_input_locked(True)
		else:
			self.query_one("#prompt-input", PromptInput).focus()
		self._render_meta()
		self._set_session_name(self._session_name)
		self.set_interval(0.1, self._tick_spinner)    # animate the status spinner
		self.set_interval(3.0, self._tick_findings)   # auto-update the findings panel
		self.set_interval(1.0, self._tick_running)    # refresh the running count + the jobs panel
		if self._initial_prompt:
			# the -p prompt isn't typed into the input, so echo it once up front
			self.call_later(self._append, SelectableStatic(user_markdown(self._initial_prompt), classes="user"))
		if self._runner_builder is not None:
			# The runner build (LLM/driver/system-prompt setup) blocks for a few seconds before
			# it produces anything or asks for the first prompt — show a spinner so the input
			# doesn't look dead. The runner's own status / first prompt replaces it.
			self._set_status(self._startup_status)
			threading.Thread(target=self._consume, daemon=True).start()

	# worker: build + drive the runner. Items are rendered via the on_item hook the
	# builder wires in (the Task runner yields nothing to the iterator), so this loop
	# just pumps the generator to completion.
	def _consume(self) -> None:
		try:
			for _ in self._runner_builder():
				pass
		except Exception as e:  # noqa: BLE001
			self.call_from_thread(self._set_status, f"error: {e}", False)
		else:
			self.call_from_thread(self._set_status, "done", False)
		finally:
			# the run ended before asking anything (e.g. no session to resume): give the input back
			if self._input_locked:
				try:
					self.call_from_thread(self._set_input_locked, False)
				except RuntimeError:  # the app already exited
					pass

	def _set_input_locked(self, locked: bool) -> None:
		"""Hide + disable the input box (it can't be shown or focused), or bring it back."""
		self._input_locked = bool(locked)
		try:
			inp = self.query_one("#prompt-input", PromptInput)
			box = self.query_one("#input-box")
		except Exception:  # noqa: BLE001 - nodes may be gone during teardown
			return
		inp.disabled = self._input_locked
		if self._input_locked:
			box.display = False
			if self.focused is inp:
				self.set_focus(None)
		elif not self.query_one("#choice-host").display:
			box.display = True   # unless a choice / permission box holds the input slot
			inp.focus()

	# ---- thread-safe entries called from the worker thread ----
	def tui_render(self, item) -> None:
		self.call_from_thread(self._render, item)

	# the child-runner on_line hook feeds the task's command + raw stdout (display-only). Batched per
	# runner with at most one flush queued: a command's output never waits on the display, and a flood
	# of it never piles up in the event queue ahead of key presses.
	def tui_set_command(self, cmd: str, source: str = "", rid: str = "") -> None:
		self._queue_output(source, rid, cmd=cmd)

	def tui_render_line(self, line: str, source: str = "", rid: str = "") -> None:
		if isinstance(line, str) and line.strip():
			self._queue_output(source, rid, line=line)

	def _queue_output(self, source: str, rid: str, cmd: str = "", line: str = "") -> None:
		with self._output_lock:
			buf = self._pending_output.setdefault((source, rid), {"cmd": "", "lines": []})
			if cmd:
				buf["cmd"] = cmd
			if line and len(buf["lines"]) < 500:   # a panel keeps at most 500 raw lines
				buf["lines"].append(line)
			if self._output_flush_queued:
				return
			self._output_flush_queued = True
		self.call_later(self._flush_output)

	async def _flush_output(self) -> None:
		async with self._output_flushing:
			with self._output_lock:
				pending, self._pending_output = self._pending_output, {}
				self._output_flush_queued = False
			for (source, rid), buf in pending.items():
				await self._set_command(buf["cmd"], source, rid)
				for line in buf["lines"]:
					await self._render_line(line, source, rid)

	# a guardrail-denied action — shown as a collapsible "Blocked <desc>" entry
	def tui_render_block(self, description: str, reason: str = "", command: str = "", subagent=None) -> None:
		self.call_from_thread(self._render_block, description, reason, command, subagent)

	async def _render_block(self, description, reason="", command="", subagent=None) -> None:
		# route to the subagent's own view when the block happened inside a subagent,
		# else the main conversation (independent of the live write target)
		target = await self._ensure_subview(subagent) if subagent else self._convo()
		await target.mount(BlockPanel(description, reason, command))

	# ---- runner output routing (by source so a parallel batch doesn't cross-wire) ----
	def _container_for(self, d: dict) -> "RunnerPanel | None":
		# Pick the workflow/scan panel a nested item belongs to by its context id. When a
		# batch runs two workflows/scans in parallel their item streams INTERLEAVE, so a
		# single "most-recent container" global would funnel the first runner's late notes/
		# findings into the second's panel. Each item carries its owning runner's id in
		# _context.workflow_id / _context.scan_id — route on that; fall back to the most
		# recent container for items with no matching id (single-container case, leaf notes).
		ctx = d.get("_context") or {}
		for key in ("workflow_id", "scan_id"):
			cid = ctx.get(key)
			if cid and cid in self._containers:
				return self._containers[cid]
		return self._container

	def _owning_id(self, d: dict) -> str:
		"""The id of the runner that produced this item (task_chunk_id, else task_id). Matches
		a leaf/container panel's runner_id so a batch of same-_source tasks routes correctly."""
		ctx = d.get("_context") or {}
		return ctx.get("task_chunk_id") or ctx.get("task_id") or ""

	def _leaf_for_item(self, d: dict) -> "RunnerPanel | None":
		"""The batch leaf task/shell panel this item belongs to, matched by owning runner id.
		Parallel tasks that share a tool name (_source) would otherwise cross-wire via the
		source/_current heuristic — the id disambiguates them."""
		rid = self._owning_id(d)
		return self._leaf_panels.get(rid) if rid else None

	async def _sink_for_source(self, source: str) -> "RunnerPanel | None":
		# Where a command runner's output lands. In a workflow/scan it's the child's
		# sub-panel. For a leaf it's the current panel ONLY if its source matches — in a
		# PARALLEL batch several tasks stream at once while the global _current points at
		# whichever finished first, so matching by source (tool name) avoids cross-wiring.
		if self._container is not None:
			return await self._container.subpanel(source)
		cur = self._current
		if cur is not None and (getattr(cur, "source", "") == source or getattr(cur, "kind", "") == "query"):
			# a leaf whose source matches, or a query panel (its results have task
			# sources, not the query's — they still belong to the query panel)
			return cur
		return None   # no panel yet (batch card renders on completion) -> buffer

	def _buffer(self, source: str) -> dict:
		return self._line_buffers.setdefault(
			source, {"cmd": "", "lines": [], "findings": [], "notes": [], "failed": False})

	async def _set_command(self, cmd: str, source: str = "", rid: str = "") -> None:
		if not cmd:
			return
		# an item that knows its owning runner id goes ONLY to that panel — or its OWN id
		# buffer until the card renders. Never fall through to source routing: a same-tool
		# sibling's card would otherwise capture it. Source routing is for id-less items.
		if rid:
			panel = self._leaf_panels.get(rid)
			if panel is not None:
				panel.set_command(cmd)
			else:
				self._buffer(rid)["cmd"] = cmd
			return
		sink = await self._sink_for_source(source)
		if sink is not None:
			sink.set_command(cmd)
		else:
			self._buffer(source)["cmd"] = cmd

	async def _render_line(self, line: str, source: str = "", rid: str = "") -> None:
		if rid:
			panel = self._leaf_panels.get(rid)
			if panel is not None:
				panel.add_raw(line)
			else:
				self._buffer(rid)["lines"].append(line)
			return
		sink = await self._sink_for_source(source)
		if sink is not None:
			sink.add_raw(line)
		else:
			self._buffer(source)["lines"].append(line)

	def _flush_buffer(self, panel: RunnerPanel) -> None:
		# attach command/output/findings/notes that streamed before this panel's card
		# rendered (parallel batch: items arrive during execution, cards on completion).
		# Items are keyed by owning runner id (same-tool tasks share a source); drain BOTH
		# the id buffer AND the source buffer, since id-less items for the same card (if any)
		# land in the source buffer.
		bufs = []
		if panel.runner_id:
			b = self._line_buffers.pop(panel.runner_id, None)
			if b:
				bufs.append(b)
		if panel.source:
			b = self._line_buffers.pop(panel.source, None)
			if b:
				bufs.append(b)
		for buf in bufs:
			if buf["cmd"]:
				panel.set_command(buf["cmd"])
			for ln in buf["lines"]:
				panel.add_raw(ln)
			for f in buf["findings"]:
				panel.add_finding(f)
			for n in buf["notes"]:
				panel.add_note(n)
			if buf.get("failed"):
				panel.mark_failed()   # a buffered error -> red cross once the card renders

	# ---- mounting + views ----
	def _convo(self) -> VerticalScroll:
		# the main conversation (prompts/questions always go here)
		return self.query_one("#convo", VerticalScroll)

	async def _append(self, widget) -> None:
		# No explicit scroll: ConversationScroll follows the new item while the view is at the
		# bottom, and leaves it alone if the user scrolled up to read earlier output.
		target = self._write or self._convo()
		await target.mount(widget)

	async def _ensure_subview(self, sid: str) -> VerticalScroll:
		sv = self._subviews.get(sid)
		if sv is None:
			sv = ConversationScroll(classes="subview")
			sv.display = False
			self._subviews[sid] = sv
			await self.query_one("#views", Vertical).mount(sv)
		return sv

	def _open_subview(self, sid: str) -> None:
		sv = self._subviews.get(sid)
		if sv is None:
			return
		self._convo().display = False
		for s in self._subviews.values():
			s.display = False
		sv.display = True
		self.query_one("#backbar").display = True
		# A subview is a read-only drill-in (e.g. a subagent's own conversation) — there is
		# nothing to steer or answer there, so hide the input box to avoid implying otherwise.
		self.query_one("#input-box").display = False
		# the status line reflects the PARENT's live activity (e.g. "running task …") — hide it
		# here so a subagent's historical transcript doesn't look like it's still thinking.
		self.query_one("#status").display = False
		# the meta bar follows: show the subagent's read-only guardrail/mode/context
		self._viewing_subagent = sid
		self._render_meta()

	def _show_main(self) -> None:
		for s in self._subviews.values():
			s.display = False
		self._convo().display = True
		self.query_one("#backbar").display = False
		# Back on the main conversation: restore the input box and refocus it.
		self.query_one("#input-box").display = True
		self.query_one("#status").display = True   # the live status belongs to the main convo
		self.query_one("#prompt-input", PromptInput).focus()
		# restore the interactive (main-conversation) meta bar
		self._viewing_subagent = None
		self._render_meta()

	def _active_view(self) -> VerticalScroll:
		# the currently visible scroll (an open secondary view, else the main convo)
		for sv in self._subviews.values():
			if sv.display:
				return sv
		return self._convo()

	# ---- clipboard: copy-on-select + selection-aware Ctrl+C ----
	# Textual captures the mouse, so the terminal's own selection only works with Shift held,
	# and the terminal's Ctrl+C then reaches the app (which used to quit). Instead, the
	# in-app mouse selection copies itself on release (copy_to_clipboard below: OSC 52, which
	# also works over SSH, plus a native clipboard command when one is reachable), and Ctrl+C
	# with a selection copies instead of quitting.
	def _selected_text(self) -> str:
		"""The current selection: a mouse selection in the views, else a focused text
		area's own selection (the prompt input). Empty when nothing is selected."""
		try:
			text = self.screen.get_selected_text()
		except Exception:  # noqa: BLE001 - no screen yet / teardown
			text = None
		if text:
			return text
		focused = self.focused
		return (getattr(focused, "selected_text", "") or "") if focused is not None else ""

	def _has_selection(self) -> bool:
		try:
			if self.screen.selections:
				return True
		except Exception:  # noqa: BLE001
			pass
		return bool(getattr(self.focused, "selected_text", "") or "")

	_clipboard_hint_shown = False

	def copy_to_clipboard(self, text: str) -> None:
		"""Copy to the app clipboard AND, as far as possible, to the system / terminal one.

		Textual's own implementation only sets ``app.clipboard`` (what in-app paste reads)
		and writes a bare OSC 52, which many terminals, tmux and screen silently drop. Here
		the OSC 52 is wrapped for tmux / screen, and a native clipboard command (wl-copy,
		xclip / xsel, pbcopy, clip.exe) is tried in the background as well."""
		from secator.tui import clipboard
		self._clipboard = text
		driver = self._driver
		if driver is not None:
			for seq in clipboard.osc52_sequences(text):
				try:
					driver.write(seq)
				except Exception:  # noqa: BLE001 - never let a copy crash the TUI
					pass
		# called on the event loop thread only: no lock needed to bump the sequence
		self._native_copy_seq += 1
		seq = self._native_copy_seq
		threading.Thread(target=self._copy_native, args=(text, seq), daemon=True).start()

	_native_copy_lock = threading.Lock()  # serializes native writes (see _copy_native)
	_native_copy_seq = 0  # bumped per copy; a worker whose seq is stale skips its write

	def _copy_native(self, text: str, seq: int) -> None:
		from secator.tui import clipboard
		# One native write at a time, and a request superseded by a newer copy is dropped,
		# so a slow older write can never land after (and overwrite) the latest selection.
		with self._native_copy_lock:
			if seq != self._native_copy_seq:
				return
			copied = clipboard.copy_native(text)
		if copied or TUIApp._clipboard_hint_shown:
			return
		# No native clipboard reachable (e.g. in a container / over SSH): the copy now
		# depends on the terminal honouring OSC 52. Say so once per process, not per copy.
		TUIApp._clipboard_hint_shown = True
		install = clipboard.missing_tool_hint()
		if install:
			# a display is reachable (e.g. a container sharing the host X11 socket) but no
			# clipboard command is installed: installing one is the reliable fix
			msg = f"No system clipboard tool found: {install} so copies reach other apps."
		else:
			msg = (
				"Copied via the terminal (OSC 52) only. If pasting outside fails, enable OSC 52 "
				"clipboard access in your terminal (tmux: set -g set-clipboard on), or hold "
				"Shift to select with the terminal itself.")
		try:
			self.call_from_thread(self.notify, msg, timeout=8)
		except Exception:  # noqa: BLE001 - app shutting down
			pass

	def _copy(self, text: str) -> None:
		# rendered lines are padded to the view width: drop that trailing padding
		text = "\n".join(line.rstrip() for line in text.split("\n"))
		self.copy_to_clipboard(text)
		n = len(text)
		self.notify(f"Copied {n} character{'s' if n != 1 else ''} to clipboard", timeout=1.5)

	def on_text_selected(self, event: events.TextSelected) -> None:
		# fired on every mouse release; a plain click clears the selection (nothing to copy)
		text = self._selected_text() if self.screen.selections else ""
		if text:
			self._copy(text)

	def action_copy_selection(self) -> None:
		text = self._selected_text()
		if text:
			self._copy(text)

	async def action_copy_or_quit(self) -> None:
		if self._has_selection():
			# a selection is active: copy (if it has any text) but never quit / cancel the run
			self.action_copy_selection()
			return
		await self.action_quit()

	def action_scroll_latest(self) -> None:
		self._active_view().scroll_end(animate=False)

	def check_action(self, action: str, parameters: tuple) -> bool | None:
		if action == "scroll_view":
			# a focused list pages its own options, and home/end move the cursor of a typed message
			focused = self.focused
			if isinstance(focused, (OptionList, SelectionList)):
				return False
			if parameters[0] in ("home", "end") and isinstance(focused, TextArea) and focused.text:
				return False
		return True

	def action_scroll_view(self, how: str) -> None:
		# the keys overlay scrolls itself: these bindings come first, they would scroll the conversation under it
		view = self.screen.query_one(VerticalScroll) if isinstance(self.screen, KeysScreen) else self._active_view()
		scroll = {"page_up": view.scroll_page_up, "page_down": view.scroll_page_down,
		          "home": view.scroll_home, "end": view.scroll_end}[how]
		scroll(animate=False)

	def action_expand_all(self) -> None:
		# ctrl+o: expand every runner panel; if all are already expanded, collapse them
		panels = list(self.query(RunnerPanel))
		if not panels:
			return
		expand = any(p._collapsed for p in panels)
		for p in panels:
			p.set_collapsed(not expand)

	# ---- background jobs (ctrl+r): the children running right now (jobs + subagents) ----
	# glyph + colour per item type: a subagent is visually distinct from a plain job/runner.
	_RUN_GLYPH = {"subagent": ("◆", "#c2a0ff")}
	_RUN_GLYPH_DEFAULT = ("▸", "#7fd1e0")

	def _running_snapshot(self) -> list:
		"""The children running right now, oldest first. The base TUI tracks none; the AI frontend
		overrides this with its live job/subagent registry."""
		return []

	def _running_open(self, key: str) -> None:
		"""Drill into the selected running item (overridden by the AI frontend)."""

	def _running_row_text(self, item) -> "Text":
		"""One panel row: the type glyph (subagent vs job) and the label, then the type and the elapsed."""
		glyph, gstyle = self._RUN_GLYPH.get(item.kind, self._RUN_GLYPH_DEFAULT)
		t = Text()
		t.append(f"{glyph} ", style=f"bold {gstyle}")
		t.append(item.label or item.kind, style="#cdd6e4")
		t.append(f"\n  {item.kind} · {self._elapsed_text(time.monotonic() - item.started)}", style="#6b7187")
		return t

	def _tick_running(self) -> None:
		"""~1s: refresh the running count on the status line, and the jobs panel while it is open."""
		try:
			panel = self.query_one("#jobs-panel")
			strip = self.query_one("#running-strip", RunningStrip)
		except Exception:  # noqa: BLE001 - nodes gone during teardown
			return
		items = self._running_snapshot()
		if len(items) != self._running_count:
			self._running_count = len(items)
			self.query_one("#status", Static).update(self._status_line())
		if not panel.display:
			return
		title = f"Background jobs ({len(items)})" if items else "Background jobs\n[#6b7187]Nothing running.[/]"
		self.query_one("#jobs-title", Static).update(Text.from_markup(title))
		strip.sync([(item.key, self._running_row_text(item)) for item in items])

	def action_focus_running(self) -> None:
		"""ctrl+r / a click on the running count: open the background jobs panel, or close it."""
		panel = self.query_one("#jobs-panel")
		if panel.display:
			self._close_running()
			return
		self.query_one("#findings-panel").display = False   # both dock right: one side panel at a time
		panel.display = True
		self._tick_running()
		strip = self.query_one("#running-strip", RunningStrip)
		if self._running_count:
			if strip.highlighted is None:
				strip.highlighted = 0
			strip.focus()

	def _close_running(self) -> None:
		self.query_one("#jobs-panel").display = False
		self._focus_input()

	def action_toggle_usage(self) -> None:
		"""ctrl+l / a click on the context %: the context usage view (provided by the AI frontend)."""

	def _focus_input(self) -> None:
		"""Return focus to the active composer control: the choice/permission list when one occupies
		the input slot, else the text input (when it is visible — a read-only drill-in hides it)."""
		try:
			active = self._active_permission or self._active_choice
			if active is not None and self.query_one("#choice-host").display:
				active.focus_list()
			elif self.query_one("#input-box").display:
				self.query_one("#prompt-input", PromptInput).focus()
		except Exception:  # noqa: BLE001
			pass

	# ---- findings side panel (lazy, queried by _context.session_id) ----
	def set_findings_source(self, workspace_id, context, session_id) -> None:
		# called from the worker thread when the runner resolves its session
		self._findings_src = (workspace_id, dict(context or {}), session_id)

	def action_toggle_findings(self) -> None:
		panel = self.query_one("#findings-panel")
		panel.display = not panel.display
		if panel.display:
			self._reset_findings()   # opened: read every finding again, the ones that changed meanwhile included
			if self._findings_src is None:
				self._set_findings_title(None, note="no findings source yet")
			else:
				self._refresh_findings()

	def _refresh_findings(self) -> None:
		# kick an incremental load (adds only unseen findings) off the UI thread
		if self._findings_src is None or self._findings_loading:
			return
		self._findings_loading = True
		threading.Thread(target=self._load_findings, daemon=True).start()

	def _tick_findings(self) -> None:
		# auto-update while the panel is open (new findings appear as tasks run)
		try:
			if self.query_one("#findings-panel").display:
				self._refresh_findings()
		except Exception:  # noqa: BLE001
			pass

	def _set_findings_title(self, total, note: str = "") -> None:
		label = Text("Findings" if total is None else f"Findings ({total})")
		if note:
			label.append(f"  {note}", style="dim")
		strip = severity_strip(self._findings_severities)
		if strip:
			label.append("\n").append_text(strip)
		self.query_one("#findings-title", Static).update(label)

	def _reset_findings(self) -> None:
		self._findings_seen, self._findings_rows, self._findings_severities = {}, [], Counter()
		self._findings_since, self._findings_total, self._findings_dirty = None, 0, True

	def _add_finding_rows(self, rows, total=None) -> None:
		"""Add (doc, text) rows to the findings panel, or update the row of a finding already shown: the list
		stays sorted, worst severity first."""
		changed = False
		for d, text in rows:
			uid = d.get("_uuid")
			severity = str(d.get("severity") or "").lower()
			row = self._findings_seen.get(uid) if uid else None
			if row is not None:   # shown already: the finding may have changed (its severity, its details)
				if (row[3], str(row[2])) != (severity, str(text)):
					self._findings_severities[row[3]] -= 1
					self._findings_severities[severity] += 1
					row[0], row[2], row[3] = severity_rank(severity), text, severity
					changed = True
				continue
			if len(self._findings_rows) >= FINDINGS_CAP:
				continue
			row = [severity_rank(severity), len(self._findings_rows), text, severity]
			if uid:
				self._findings_seen[uid] = row
			self._findings_severities[severity] += 1
			self._findings_rows.append(row)
			changed = True
		self._findings_total = max(total or 0, self._findings_total)
		self._findings_dirty = self._findings_dirty or changed
		if not self._findings_redraw:   # a burst of findings redraws the list once
			self._findings_redraw = True
			if changed:
				self.set_timer(FINDINGS_REDRAW, self._redraw_findings)
			else:   # the title only (the total): no burst to wait for
				self.call_later(self._redraw_findings)

	def _redraw_findings(self) -> None:
		self._findings_redraw = False
		self._findings_rows.sort(key=lambda row: row[:2])
		try:
			found = self.query_one("#findings-list", OptionList)
		except Exception:  # noqa: BLE001 - the app is shutting down
			return
		if self._findings_dirty:
			self._findings_dirty = False
			highlighted = found.highlighted
			found.clear_options()
			found.add_options([Option(row[2]) for row in self._findings_rows])
			found.highlighted = highlighted
		count = len(self._findings_rows)
		note = f"showing first {count}" if count >= FINDINGS_CAP else ""
		self._set_findings_title(max(self._findings_total, count), note=note)

	def _load_findings(self) -> None:
		# runs off the UI thread: read the findings of this session the panel does not have yet, in batches.
		# Only the first load reads them all: each refresh then reads what was stored since the newest one
		# shown (a window back, for a finding stored late), and the findings the run shows arrive live.
		wsid, context, sid = self._findings_src
		try:
			from secator.query import QueryEngine
			from secator.output_types import FINDING_TYPES
			engine = QueryEngine(wsid or "", context=dict(context))
			# only real findings: exclude the ai/conversation type (targets, info/warning/
			# error, stat and other execution types aren't findings and never match)
			types = [c.get_name() for c in FINDING_TYPES if c.get_name() != "ai"]
			query = {"_context.session_id": sid, "_type": {"$in": types}}
			since, total = self._findings_since, None
			if since is None:
				total = engine.count(query)
			else:
				query["_timestamp"] = {"$gt": since - FINDINGS_LATE}
			for batch in engine.iterate(query, batch_size=200):
				stamps = [d.get("_timestamp") for d in batch if isinstance(d.get("_timestamp"), (int, float))]
				if stamps:
					self._findings_since = max(stamps + ([self._findings_since] if self._findings_since else []))
				if batch:   # a finding shown already is read again: its row follows its changes
					self.call_from_thread(self._add_finding_rows, [(d, finding_text(None, d)) for d in batch], total)
			if self._findings_since is None:
				self._findings_since = 0.0   # nothing stored yet: the next refresh reads only what comes
			if total is not None:
				self.call_from_thread(self._add_finding_rows, [], total)
		except Exception as e:  # noqa: BLE001
			self.call_from_thread(self._set_findings_title, None, note=f"error: {e}")
		finally:
			self._findings_loading = False

	# ---- status line: what the main conversation is doing right now ----
	# the pulsing dot: a fade between accent shades, one step per tick
	_PULSE = ("#7fd1e0", "#6cb3c2", "#5995a3", "#467785", "#3a5f6b", "#467785", "#5995a3", "#6cb3c2")

	def _set_status(self, text: str, spinning: bool = True) -> None:
		if text and not self._status_text:
			self._status_since = time.monotonic()   # the elapsed time counts from the start of the activity
		self._status_text = text or ""
		self._status_spinning = bool(spinning) and bool(text)
		self.query_one("#status", Static).update(self._status_line())
		self.query_one("#key-hints", Static).update(self._key_hints())

	def _key_hints(self) -> Text:
		# the keys in a muted accent, their meaning in the grey of the row
		if self._status_text and self._status_spinning:
			hints = (("esc", " stop"), ("enter", " steer"))
		else:
			hints = (("↑", " recall"), ("/", " commands"), ("?", " keys"))
		text = Text()
		for i, (key, meaning) in enumerate(hints):
			text.append(" · " if i else "").append(key, style="#5995a3").append(meaning)
		return text

	@staticmethod
	def _elapsed_text(seconds: float) -> str:
		seconds = max(0, int(seconds))
		return f"{seconds}s" if seconds < 60 else f"{seconds // 60}m{seconds % 60:02d}s"

	def _status_line(self) -> Text:
		"""A pulsing dot, a short verb and the elapsed time (red on an error), then the number of
		background jobs running: what the conversation itself does not show."""
		text, line = self._status_text, Text()
		if text.startswith("error"):
			line.append(f"✖ {text}", style="#ff6b6b")
		elif text and not self._status_spinning:
			line.append(f"✓ {text}", style="#6b7187")
		elif text:
			line.append("● ", style=f"bold {self._PULSE[self._spin_frame % len(self._PULSE)]}")
			line.append(text, style="#9aa3b8")
			line.append(f" · {self._elapsed_text(time.monotonic() - self._status_since)}", style="#6b7187")
		if self._running_count:
			line.append("   " if text else "")
			line.append(f"{self._running_count} running", style="#7fd1e0")
		return line

	def _tick_spinner(self) -> None:
		if not self._status_spinning or not self._status_text:
			return
		self._spin_frame += 1
		try:
			# same one-row size every frame: no relayout
			self.query_one("#status", Static).update(self._status_line(), layout=False)
		except Exception:  # noqa: BLE001 - the status node may be gone during teardown
			pass

	# ---- session name (shown on the top delimiter, renamed via /name) ----
	def _set_session_name(self, name: str) -> None:
		"""Show the (cropped) conversation name on the far right of the top delimiter."""
		self._session_name = name or ""
		label = self._session_name
		if len(label) > 32:
			label = label[:31] + "…"
		for wid in ("#input-box", "#choice-host"):
			try:
				self.query_one(wid).border_title = Text(label)   # a str would be parsed as markup
			except Exception:  # noqa: BLE001 - not composed yet
				pass

	def tui_set_session_name(self, name: str) -> None:
		"""Thread-safe: the runner reports the resolved session name (e.g. after it loads)."""
		self.call_from_thread(self._set_session_name, name)

	# ---- meta bar (guardrail setting / mode / iterations / context %) ----
	# eighth-block partials (1/8 .. 7/8, left-aligned) for the sub-cell fill of the context bar's last cell
	_BAR_EIGHTHS = "▏▎▍▌▋▊▉"
	_BAR_TRACK = "#3a4150"

	@classmethod
	def _ctx_bar(cls, pct: int, color: str, cells: int = 5) -> str:
		"""A smooth block-gradient context bar: ``cells`` solid blocks, the fill in ``color`` over a
		dim track, with the boundary cell partially filled by an eighth-block for sub-cell resolution
		(like Claude Code's context meter) instead of the old on/off gauge. Kept to the old five-cell
		footprint so the meta bar still fits a narrow terminal; the eighth-blocks carry the smoothness."""
		frac = max(0.0, min(1.0, pct / 100)) * cells
		full = int(frac)
		out = f"[{color}]{'█' * full}[/]" if full else ""
		left = cells - full
		rem = frac - full
		if rem > 1e-9 and left > 0:   # the partial boundary cell: fill in colour over the track background
			out += f"[{color} on {cls._BAR_TRACK}]{cls._BAR_EIGHTHS[min(len(cls._BAR_EIGHTHS) - 1, int(rem * 8))]}[/]"
			left -= 1
		if left > 0:               # the unfilled track, as solid dim blocks so the bar reads as one piece
			out += f"[{cls._BAR_TRACK}]{'█' * left}[/]"
		return out

	@classmethod
	def _pct_text(cls, pct) -> str:
		if pct is None:
			return "[#6b7187]— context[/]"
		pct = max(0, min(999, int(round(pct))))
		# color-code fullness: dim under half, amber past half, red when nearly full
		color = "#6b7187" if pct < 50 else ("#d7a93b" if pct < 85 else "#ff6b6b")
		return f"{cls._ctx_bar(pct, color)} [{color}]{pct}% context[/]"

	@staticmethod
	def _iters_text(iteration, max_iterations) -> str:
		"""The 'iterations: n/max' segment shown before the context %, in a calm teal that reads
		apart from the context %'s grey/amber/red. Empty (hidden) when the budget isn't known yet."""
		if not max_iterations or iteration is None:
			return ""
		# a soft blue, distinct from the context %'s grey/amber/red, and with a light-terminal counterpart
		return f"[#7aa2d6]iterations: {int(iteration)}/{int(max_iterations)}[/]   [#3a4150]·[/]   "

	@staticmethod
	def _model_text(model, max_len=32) -> str:
		"""Short model label for the meta bar: provider prefix dropped, long ids truncated."""
		if not model:
			return ""
		name = model.rsplit("/", 1)[-1] or model
		if len(name) > max_len:
			name = name[:max_len - 1] + "…"
		return f"[#6b7187]{escape(name)}[/]   [#3a4150]·[/]   "

	@staticmethod
	def _workspace_text(name, max_len=24) -> str:
		"""Workspace segment for the meta bar, shown after the mode: long names truncated."""
		name = str(name or "")
		if not name:
			return ""
		if len(name) > max_len:
			name = name[:max_len - 1] + "…"
		return f"   [#3a4150]·[/]   [#6b7187]workspace:[/] [#7fd1e0]{escape(name)}[/]"

	def _render_meta(self) -> None:
		"""Redraw the meta bar. Interactive (cyclable) on the main conversation; read-only
		while drilled into a subagent view (its mode/guardrails can't be changed)."""
		try:
			left = self.query_one("#meta-left", Static)
			right = self.query_one("#meta-right", Static)
		except Exception:  # noqa: BLE001 - not composed yet
			return
		sid = self._viewing_subagent
		workspace = self._workspace_text(self._meta.get("workspace"))
		if sid is not None:
			# read-only subagent view: a spawned runner is never dangerous (defense in depth),
			# and its mode/context come from its own token_usage reports.
			sm = self._subagent_meta.get(sid, {})
			mode = sm.get("mode") or self._meta.get("mode") or "auto"
			danger = "[#e0b050]▶▶ guardrails enforced[/]"
			mode_seg = f"[#6b7187]mode:[/] [#7fd1e0]{escape(mode)}[/]"
			left.update(Text.from_markup(f"{danger}   [#3a4150]·[/]   {mode_seg}{workspace}"))
			right.update(Text.from_markup(
				self._iters_text(sm.get("iteration"), sm.get("max_iterations")) + self._pct_text(sm.get("ctx_pct"))))
			right.tooltip = None
			return
		m = self._meta
		if m.get("dangerous"):
			danger = "[#ff6b6b]▶▶ bypass guardrails[/]"
		else:
			danger = "[#e0b050]▶▶ guardrails enforced[/]"
		mode = m.get("mode") or "auto"
		mode_seg = f"[#6b7187]mode:[/] [#7fd1e0]{escape(mode)}[/]"
		extra = self._meta_extra()
		extra = f"   [#3a4150]·[/]   {extra}" if extra else ""
		right_text = Text.from_markup(
			self._model_text(m.get("model"))
			+ self._iters_text(m.get("iteration"), m.get("max_iterations"))
			+ self._pct_text(m.get("ctx_pct")))
		# the key hints are dropped when the bar is too narrow to show everything with them
		for hints in ((" [#5b6070](shift+tab)[/]", " [#5b6070](ctrl+t)[/]"), ("", "")):
			left_text = Text.from_markup(
				f"{danger}{hints[0]}   [#3a4150]·[/]   {mode_seg}{hints[1]}{workspace}{extra}")
			# the right side's gap (its padding) counts too
			if left_text.cell_len <= left.parent.content_size.width - right_text.cell_len - right.styles.gutter.width:
				break
		left.update(left_text)
		right.update(right_text)
		right.tooltip = Text(m["model"]) if m.get("model") else None
		for box in ("#input-box", "#choice-host"):   # a session that bypasses its guardrails is framed in red
			self.query_one(box).set_class(bool(m.get("dangerous")), "dangerous")

	def _meta_extra(self) -> str:
		"""Extra markup appended to the main meta bar (frontend-specific indicators)."""
		return ""

	def tui_set_meta(self, dangerous=None, mode=None, mode_is_auto=None, ctx_pct=None,
	                 is_subagent=False, sid=None, model=None, workspace=None, cost=None) -> None:
		"""Thread-safe: the runner reports its live guardrail/mode/context/model/workspace state, and its cost."""
		self.call_from_thread(
			self._set_meta, dangerous, mode, mode_is_auto, ctx_pct, is_subagent, sid, model, workspace, cost)

	def _set_meta(self, dangerous, mode, mode_is_auto, ctx_pct, is_subagent, sid, model=None, workspace=None,
	              cost=None) -> None:
		if cost is not None:
			self._cost = float(cost or 0)
		if is_subagent and sid:
			sm = self._subagent_meta.setdefault(sid, {})
			if mode is not None:
				sm["mode"] = "auto" if mode_is_auto else mode
			if ctx_pct is not None:
				sm["ctx_pct"] = ctx_pct
		else:
			# Don't clobber an optimistic value the user just set that's still queued in
			# _control (the runner polls control, THEN reports meta a line later — reporting
			# the pre-toggle state would flip the bar back until the next turn).
			with self._control_lock:
				pending = dict(self._control)
			if dangerous is not None and "dangerous" not in pending:
				self._meta["dangerous"] = bool(dangerous)
			if mode is not None and "mode" not in pending:
				self._meta["mode"] = "auto" if mode_is_auto else (mode or "auto")
			if ctx_pct is not None:
				self._meta["ctx_pct"] = ctx_pct
			if model:
				self._meta["model"] = model
			if workspace:
				self._meta["workspace"] = workspace
		self._render_meta()

	def tui_poll_control(self) -> dict:
		"""Called by the runner at its loop boundary: drain pending user control changes
		(guardrail toggle / mode switch) so it can apply them to the live run."""
		with self._control_lock:
			out, self._control = self._control, {}
		return out

	def tui_pending_control(self) -> dict:
		"""Thread-safe: the user control changes the runner has not polled yet, left for it."""
		with self._control_lock:
			return dict(self._control)

	def on_prompt_input_cycle_dangerous(self, event) -> None:
		# Shift+Tab: flip the guardrail setting. Optimistic UI + a queued control change the
		# runner applies at its next loop boundary (and confirms via tui_set_meta).
		new = not self._meta.get("dangerous")
		self._meta["dangerous"] = new
		with self._control_lock:
			self._control["dangerous"] = new
		self._render_meta()

	def on_prompt_input_show_keys(self, event) -> None:
		self.push_screen(KeysScreen(slash_help(self.SLASH_COMMANDS, self.KEY_HELP)))

	def on_prompt_input_cycle_mode(self, event) -> None:
		# Ctrl+T: step through auto -> scan -> chat -> exploit -> auto.
		cur = self._meta.get("mode") or "auto"
		try:
			nxt = self._MODE_CYCLE[(self._MODE_CYCLE.index(cur) + 1) % len(self._MODE_CYCLE)]
		except ValueError:
			nxt = self._MODE_CYCLE[0]
		self._meta["mode"] = nxt
		with self._control_lock:
			self._control["mode"] = nxt
		self._render_meta()

	# ---- item rendering (generic) ----
	async def _route_write(self, d: dict) -> VerticalScroll:
		"""Return the scroll an item should mount into. Base: the main convo. A frontend
		can override to route items to a secondary view (e.g. a subagent transcript)."""
		return self._convo()

	async def _render_domain(self, d: dict) -> bool:
		"""Handle a frontend-specific item type. Return True if handled (base: no)."""
		return False

	def _should_skip_finding(self, d: dict) -> bool:
		"""Frontend hook: True to suppress rendering this finding (base: never)."""
		return False

	def _card_for_note(self, d: dict):
		"""Frontend hook: the card a note about one tool call belongs on (base: none)."""
		return None

	async def _render(self, item) -> None:
		await self._flush_output()   # a card's streamed output lands before the card itself or its end
		d = item.toDict() if hasattr(item, "toDict") else dict(item)
		self._write = await self._route_write(d)
		if await self._render_domain(d):
			return
		t = d.get("_type")
		if t in ("info", "warning", "error"):
			src = d.get("_source") or ""
			own = bool(src) and src == self._parent_source
			renderable = _level_line(item, d, own)
			card = self._card_for_note(d)
			if card is not None:   # a note about one tool call (e.g. a query's paging) goes on its card
				card.add_note(renderable)
				return
			# The parent (ai) task's OWN note/error must show in the conversation — checked
			# FIRST, before any container/sink route. No card ever renders with the parent's
			# source, so routing it to a sink (e.g. a query panel, which _sink_for_source
			# matches for ANY source) or buffering it would hide it forever (e.g. a model
			# NotFoundError showing nothing).
			if own:
				await self._append(renderable)
				return
			is_err = t == "error"   # an error flips the runner's status icon to a red cross
			container = self._container_for(d)
			if container is not None:
				# child-task note (e.g. "XML results saved") nests in that task's sub-panel;
				# a workflow-level note (_source == the workflow) stays on the container.
				if src and src != container.source:
					panel = await container.subpanel(src)
				else:
					panel = container
				panel.add_note(renderable)
				if is_err:
					panel.mark_failed()
				return
			# A leaf note/error: route by the OWNING runner id FIRST (parallel same-tool batch
			# tasks share a _source, so source routing alone would mark the WRONG panel failed).
			# Mirrors the finding routing below. Id-less items fall through to source routing.
			oid = self._owning_id(d)
			if oid:
				leaf = self._leaf_panels.get(oid)
				if leaf is not None:
					leaf.add_note(renderable)
					if is_err:
						leaf.mark_failed()
				else:
					buf = self._buffer(oid)
					buf["notes"].append(renderable)   # batch: card not yet rendered
					if is_err:
						buf["failed"] = True
				return
			sink = await self._sink_for_source(src)
			if sink is not None:
				sink.add_note(renderable)
				if is_err:
					sink.mark_failed()
			elif src:
				buf = self._buffer(src)
				buf["notes"].append(renderable)   # batch: card not yet rendered
				if is_err:
					buf["failed"] = True
			elif self._current is not None:
				self._current.add_note(renderable)              # source-less leaf note/error
				if is_err:
					self._current.mark_failed()
			else:
				renderable.set_classes("ai level-line")   # source-less, no runner: a conversation line
				await self._append(renderable)
			return
		if t in ("progress", "stat", "state", "target"):  # execution / plumbing types
			return
		# frontend hook: a finding already surfaced another way (e.g. an AI add_finding row
		# that renders it expandable) is suppressed here so it isn't shown twice.
		if self._should_skip_finding(d):
			return
		# dedup: a finding can arrive live (child on_item display hook) and again when the
		# AI re-reads it via query_workspace — only render it once. Guard on a TRUTHY uuid
		# (an unpersisted finding has _uuid="" — never treat those as the same finding).
		uid = d.get("_uuid")
		if uid:
			if uid in self._shown_uuids:
				return
			self._shown_uuids.add(uid)
		# a finding → render with its own __rich__ (secator-identical). Inside a workflow/
		# scan it nests under the child task's sub-panel (by _source); a single task /
		# query panel gets it directly; in a parallel batch it's buffered by _source until
		# that task's card renders (otherwise it would cross-wire to a stale _current).
		renderable = finding_text(item, d)
		if self._findings_since is not None:   # the panel was loaded: it gets the finding now, not at its next read
			self._add_finding_rows([(d, renderable)])
		src = d.get("_source") or ""
		container = self._container_for(d)
		if container is not None:
			sp = await container.subpanel(src or "results")
			sp.add_finding(renderable)
			container.bump()
			return
		# a parallel batch of same-tool tasks shares a _source — route by the OWNING runner id
		# so each task's findings land on its own card. An item that knows its id goes ONLY to
		# that panel (or its id buffer until the card renders); it must NOT fall through to
		# source routing, where a same-tool sibling's card would capture it.
		oid = self._owning_id(d)
		if oid:
			leaf = self._leaf_panels.get(oid)
			if leaf is not None:
				leaf.add_finding(renderable)
			else:
				self._buffer(oid)["findings"].append(renderable)
			return
		sink = await self._sink_for_source(src)
		if sink is not None:
			sink.add_finding(renderable)
		elif src:
			self._buffer(src)["findings"].append(renderable)
		else:
			await self._append(Static(renderable, classes="out-line"))

	def _start_runner(self, panel: RunnerPanel, is_container: bool) -> None:
		# A new runner card is rendering. Finish the previous LEAF so sequential tasks still
		# flip "Running"->"Ran" as the next starts — but DON'T finish live containers: in a
		# parallel batch several workflows/scans stream at once and are finished together at
		# the turn boundary (_finish_current). Register a container so its interleaved child
		# items route to it by id (see _container_for).
		cur = self._current
		if cur is not None and cur not in self._containers.values():
			cur.finish()
		self._current = panel
		if is_container:
			self._container = panel
			self._containers[panel.runner_id or str(id(panel))] = panel
		else:
			self._container = None
			if panel.runner_id:
				self._leaf_panels[panel.runner_id] = panel

	def _finish_current(self) -> None:
		# turn boundary (response/stopped/subagent spawn): finish the current leaf AND every
		# live container, then clear the registry for the next turn.
		if self._current is not None:
			self._current.finish()
		for c in self._containers.values():
			c.finish()
		self._current = None
		self._container = None
		self._containers = {}

	# ---- input / prompts / steers ----
	def _update_placeholder(self) -> None:
		# the overlaid placeholder is shown only while the input is empty AND unfocused — so it
		# doesn't sit on top of (and hide) the cursor once the input itself is focused. Driven by
		# the PromptInput's own focus/blur/change (NOT app-wide descendant-focus events, which
		# fired on every focus change in the app and interfered with click-to-expand on runners).
		try:
			ta = self.query_one("#prompt-input", PromptInput)
			self.query_one("#input-placeholder").display = (not ta.text) and (not ta.has_focus)
			self.query_one("#key-hints").display = not ta.text   # typing gives the input the whole row
		except Exception:  # noqa: BLE001
			pass

	def on_text_area_changed(self, event) -> None:
		self._update_placeholder()

	async def on_event(self, event) -> None:
		# Ctrl+click opens the URL / path under the mouse (the terminal's own Ctrl+click never
		# fires: the app captures the mouse). Textual turns a mouse up into a Click only when a
		# widget took the mouse down: clearing it keeps the click from also toggling a card.
		if isinstance(event, events.MouseUp) and event.ctrl and not event.is_forwarded:
			x, y = event.screen_offset
			target = self._link_at(x, y)
			if target and self._mouse_down_widget is self.screen.get_widget_at(x, y)[0]:
				self._mouse_down_widget = None
				try:
					open_target(target)
				except OSError as exc:
					self.notify(f"Could not open {target}: {exc}", severity="warning", timeout=3)
		await super().on_event(event)

	def _link_at(self, x: int, y: int):
		"""The URL or existing path at screen cell (x, y): a Rich link style (Markdown links),
		else the word under the mouse in the widget's text (whole lines, so a wrapped URL is
		whole), else in the row as drawn (widgets that are not plain text)."""
		try:
			link = self.screen.get_style_at(x, y).link
			if link:
				return link
			widget, offset = self.screen.get_widget_and_offset_at(x, y)
			if widget is None:
				return None
			if offset is not None:
				text, _ = widget.get_selection(Selection(None, None)) or ("", "")
				lines = text.splitlines()
				return target_at(lines[offset.y], offset.x) if offset.y < len(lines) else None
			region = self.screen.find_widget(widget).region
			strip = widget.render_lines(Region(0, y - region.y, region.width, 1))[0]
			cells, index = x - region.x, 0
			for char in strip.text:
				cells -= cell_len(char)
				if cells < 0:
					break
				index += 1
			return target_at(strip.text, index)
		except Exception:  # noqa: BLE001 - a click must never crash the app
			return None

	def on_click(self, event) -> None:
		# A click anywhere in the input box focuses the input. Needed because the placeholder
		# overlay (on the `hint` layer, above the input) swallows the click while the box is
		# empty, so the click never reaches the TextArea. Scoped to #input-box, so clicks on
		# runner lines / choices are unaffected.
		node = getattr(event, "widget", None)
		while node is not None:
			if getattr(node, "id", None) == "input-box":
				try:
					self.query_one("#prompt-input", PromptInput).focus()
				except Exception:  # noqa: BLE001
					pass
				return
			node = node.parent

	async def on_prompt_input_submitted(self, event: PromptInput.Submitted) -> None:
		text = event.value.strip()
		try:
			self.query_one("#prompt-input", PromptInput).text = ""
		except Exception:  # noqa: BLE001
			pass
		if not text:
			return
		self._recall_at = None
		if not self._sent or self._sent[-1] != text:
			self._sent.append(text)
		# Client slash commands (/name, /help, ...) are handled here instead of being sent to
		# the agent — don't echo them as a prompt or steer. Only KNOWN commands are taken, so a
		# message that merely starts with "/" (e.g. a path) still goes to the agent.
		if await self._dispatch_slash(text):
			return
		self._echo_user(text)
		pend = self._pending_ask
		if pend is not None:
			cp = self._active_choice
			# a value an active choice list put in the input is LITERAL — don't reinterpret a
			# numeric choice (e.g. choices=["2","1"], input "2") as a 1-based index into choices
			answer = text if (cp is not None and text in pend.choices) else self._resolve_answer(text, pend)
			if cp is not None:   # restore the normal input row (the choice box took its slot)
				self._restore_input()
			self._resolve_pending(answer)
			return
		# Typed before the runner finished starting up and asked for the first prompt — hold it
		# (the first ask_user consumes it). Without this it would leak into _steers and be lost
		# as the initial prompt, forcing the user to type it again.
		if self._awaiting_first_prompt and not self._prefill:
			self._prefill = text
			return
		with self._steers_lock:
			self._steers.append(text)

	@staticmethod
	def slash_handler_name(cmd: str) -> str:
		"""The method a registered slash command dispatches to: ``/model-view`` -> ``_slash_model_view``."""
		return "_slash_" + cmd[1:].replace("-", "_")

	async def _dispatch_slash(self, text: str) -> bool:
		"""Run ``text`` as a client slash command if it is one. Returns True when handled."""
		parts = text.split(None, 1) if text.startswith("/") else []
		cmd = parts[0] if parts else ""
		entry = self.SLASH_COMMANDS.get(cmd)
		if entry is None:
			return False
		arg = parts[1].strip() if len(parts) > 1 else ""
		# A command that takes no arguments only matches on its own ("/model-view please …"
		# is a message), and `/help <x>` only when <x> is a command ("/help me scan x" is a
		# message) — so typing a real prompt that starts with a command word still reaches
		# the agent.
		if arg and (not entry[0] or (cmd == "/help" and self._help_target(arg) not in self.SLASH_COMMANDS)):
			return False
		await self.slash_handler(cmd)(text)
		return True

	def slash_handler(self, cmd: str):
		"""The coroutine function a registered slash command runs, called with the text typed."""
		return getattr(self, self.slash_handler_name(cmd))

	@staticmethod
	def _help_target(arg: str) -> str:
		return arg if arg.startswith("/") else f"/{arg}"

	def tui_note(self, text: str) -> None:
		"""Thread-safe: a notice of the runner the user should see, not part of the conversation."""
		self.call_from_thread(self._append_note, Text(text, style="#e0b050"))

	async def _append_note(self, renderable) -> None:
		"""Mount client-command output (/help, /name, ...) in the view the user is looking at
		— not the last item's write target, which may be a hidden subview."""
		view = self._active_view()
		await view.mount(Static(renderable, classes="note"))
		view.scroll_end(animate=False)

	async def _slash_help(self, text: str) -> None:
		"""`/help [command]`: list the slash commands + keys, or one command's details."""
		arg = text.split(None, 1)[1].strip() if len(text.split(None, 1)) > 1 else ""
		body = slash_command_help(arg, self.SLASH_COMMANDS) if arg else slash_help(self.SLASH_COMMANDS, self.KEY_HELP)
		await self._append_note(body)

	async def _slash_name(self, text: str) -> None:
		await self._handle_name_command(text)

	def recall_message(self, current: str, older: bool):
		"""The sent message before (``older``) or after the one the input shows, the draft past the newest;
		None when there is none. A draft typed before the first recall is a search: only the messages that
		contain it (case-insensitive) are recalled."""
		if self._recall_at is None:
			if not older or not self._sent:
				return None
			self._draft, self._recall_at = current, len(self._sent)
		needle = self._draft.strip().casefold()
		step = -1 if older else 1
		at = self._recall_at + step
		while 0 <= at < len(self._sent) and needle not in self._sent[at].casefold():
			at += step
		if at < 0:
			return None
		if at >= len(self._sent):
			self._recall_at = None
			return self._draft
		self._recall_at = at
		return self._sent[at]

	async def _slash_find(self, text: str) -> None:
		"""`/find [text]`: go to the latest line with ``text``; alone, to the next older match."""
		parts = text.split(None, 1)
		query, last = (parts[1].strip(), None) if len(parts) > 1 else self._find
		if not query:
			await self._append_note(Text.from_markup("[#6b7187]usage: /find <text>[/]"))
			return
		needle, view = query.casefold(), self._active_view()
		for panel in view.query(RunnerPanel):   # what a folded card holds is searched too
			if panel._raw_static is not None and needle in panel._raw_text.plain.casefold():
				panel._raw_static.update(panel._raw_text)   # hidden raw output is repainted only on reveal
			if any(needle in _plain(w).casefold() for w in panel.pending_widgets()):
				mounting = panel.flush_pending()
				if mounting is not None:
					await mounting
		hits = [(w, i) for w in view.query(Static) for i, line in enumerate(_plain(w).splitlines())
		        if needle in line.casefold()]
		if not hits:
			self._find = (query, None)
			self.notify(f"No match for {query!r}", timeout=3)
			return
		hits.reverse()   # latest first
		at = (hits.index(last) + 1) % len(hits) if last in hits else 0
		hit, line = hits[at]
		if last is not None:
			last[0].remove_class("find-hit")
		hit.add_class("find-hit")
		self._find = (query, (hit, line))
		for node in hit.ancestors:   # unfold the cards around it, and the raw output it is in
			if getattr(node, "_collapsed", False) and hasattr(node, "toggle"):
				node.toggle()
			if isinstance(node, RunnerPanel) and node._raw_collapsed and hit is node._raw_static:
				node.toggle_raw()

		def scroll():
			view.scroll_to_widget(hit, top=True, animate=False)
			view.scroll_relative(y=line, animate=False)
		self.call_after_refresh(scroll)
		self.notify(f"{query!r}: match {at + 1} of {len(hits)}", timeout=3)

	async def _handle_name_command(self, text: str) -> None:
		"""`/name <name>`: rename the conversation. Updates the top-delimiter label now and
		queues the rename for the runner to persist (it stamps every item with the name)."""
		name = text[len("/name "):].strip() if text != "/name" else ""
		if not name:
			await self._append_note(Text.from_markup("[#6b7187]usage: /name <conversation name>[/]"))
			return
		self._set_session_name(name)
		with self._control_lock:
			self._control["session_name"] = name
		await self._append_note(Text.from_markup(f"[#6b7187]↻ renamed conversation to [b]{escape(name)}[/][/]"))

	# ---- choice box (lives in the input slot while a choice ask is active) ----
	# Widgets hidden while a "solo" choice (the resume session picker) is shown, so only the
	# list is visible — restored when the choice resolves. The input box is hidden anyway.
	_SOLO_HIDDEN = ("#views", "#status", "#meta-bar")

	def _show_choices(self, choices, multiple, solo=False) -> None:
		"""Replace the input row with a choice box (same slot) until the user acts on it.

		When ``solo`` (the resume session picker), also hide the conversation and meta bar
		so ONLY the session list shows — there's no chat to steer yet on resume.
		"""
		host = self.query_one("#choice-host", Vertical)
		host.remove_children()
		self._active_choice = ChoicePrompt(choices, multiple, self._resolve_choice, self._choice_to_input)
		host.mount(self._active_choice)
		self.query_one("#input-box").display = False
		self._solo_choice = solo
		if solo:
			for wid in self._SOLO_HIDDEN:
				self.query_one(wid).display = False
		host.display = True
		# focus the list once the box is laid out, so the keyboard drives it immediately
		self.call_after_refresh(self._active_choice.focus_list)

	def _resolve_choice(self, value) -> None:
		"""A choice sent directly (Enter on an option / multi-confirm): echo, restore, resolve."""
		if self._pending_ask is None:
			return
		# Escape submits the DISMISS_ANSWER sentinel to end the turn — don't render it
		# as a user message (it would show the literal "__dismiss__"). Normal choices
		# are still echoed.
		if value != DISMISS_ANSWER:
			self._echo_user(value, markdown=False)
		self._restore_input()
		self._resolve_pending(value)

	def _show_permission(self, question, command, ask_type="", options=()) -> None:
		"""Replace the input row with an Approve/Deny box (same slot as the choice box)."""
		host = self.query_one("#choice-host", Vertical)
		host.remove_children()
		self._active_permission = PermissionPrompt(
			question, self._resolve_permission, command=command, kind=ask_type, options=options)
		host.mount(self._active_permission)
		self.query_one("#input-box").display = False
		host.display = True

	def _resolve_permission(self, value) -> None:
		"""An Approve/Approve all/Deny selection: restore the input row and unblock the worker. An ask with
		choices answers with the choice picked (the box answers with its position)."""
		pend = self._pending_ask
		if pend is None:
			return
		self._active_permission = None
		self._restore_input()
		self._resolve_pending(pend.choices[value] if isinstance(value, int) else value)

	def _choice_to_input(self, text) -> None:
		"""Tab: hand the current selection to the input box so the user can add more details."""
		if self._input_locked:
			return   # e.g. the resume session picker: nothing to add free text to
		try:
			inp = self.query_one("#prompt-input", PromptInput)
		except Exception:  # noqa: BLE001
			return
		inp.text = text
		inp.move_cursor(inp.document.end)
		self.query_one("#choice-host").display = False
		self.query_one("#input-box").display = True
		inp.focus()

	def _back_to_choices(self) -> None:
		"""Esc from the input box (while a choice ask is active): return to the choice box."""
		if self._active_choice is None:
			return
		self.query_one("#input-box").display = False
		self.query_one("#choice-host").display = True
		self._active_choice.focus_list()

	def _restore_input(self) -> None:
		self.query_one("#choice-host", Vertical).remove_children()
		self.query_one("#choice-host").display = False
		if self._input_locked:
			self._set_input_locked(False)   # first answer given (e.g. a session picked)
		self.query_one("#input-box").display = True
		if getattr(self, "_solo_choice", False):
			for wid in self._SOLO_HIDDEN:
				self.query_one(wid).display = True
			self._solo_choice = False

	def _echo_user(self, text, markdown=True) -> None:
		"""Show a message the user just sent. It always goes to the main conversation (never
		the live write target, which may be a hidden subagent view), and always jumps to the
		bottom: once there, the view follows the reply too, even if the user had scrolled up
		before sending. A picked choice (``markdown=False``) is a label, shown as it reads."""
		convo = self._convo()
		body = user_markdown(text) if markdown else Text.assemble(("› ", "bold cyan"), str(text))
		convo.mount(SelectableStatic(body, classes="user"))
		convo.scroll_end(animate=False)

	def tui_replay_history(self, messages, decrypt=None, events=()) -> None:
		"""Render a restored conversation into the convo view on resume (thread-safe).
		``decrypt`` (optional) maps sensitive-data placeholders back for display, as live.
		``events`` are the notices the run showed, each at its place in ``messages``."""
		self.call_from_thread(self._replay_history, messages or [], decrypt, events)

	async def _replay_history(self, messages, decrypt=None, events=()) -> None:
		"""Replay prior turns so the user sees where they left off, rendered like the live
		view: user prompts as bubbles, assistant text as Markdown, each tool call as a
		collapsible card holding its arguments and its result (linked by tool_call id), the
		reason a `stop` call ended the turn as Markdown, and the run's notices (retries,
		warnings, errors) where they were shown. Messages the loop injects under the ``user``
		role (per-iteration instructions) are hidden, as they are live; the model-facing
		history itself is left untouched."""
		from secator.ai.history import classify_user_message
		from secator.tui.render import markdown_text
		from secator.tui.widgets import FINDING_ACTIONS, ToolCallPanel, replayed_finding_action, result_items

		def show(text):
			if not decrypt or not text:
				return text
			try:
				return decrypt(text)
			except Exception:  # noqa: BLE001 - display only
				return text

		results = {}
		for m in messages:
			if isinstance(m, dict) and m.get("role") == "tool" and m.get("tool_call_id"):
				results[m["tool_call_id"]] = m.get("content")
		found = {}   # the findings read so far, by _uuid: what a replayed finding action shows
		convo, widgets = self._convo(), []   # mounted in one go: one layout pass for the whole session
		events = sorted(events, key=lambda e: e.get("at") or 0)
		for i, m in enumerate([*messages, None]):
			while events and (m is None or (events[0].get("at") or 0) <= i):
				widgets.append(_level_line(events[0], events.pop(0), own=True))
			if not isinstance(m, dict):
				continue
			role, content = m.get("role"), (m.get("content") or "")
			content = content.strip() if isinstance(content, str) else ""
			if role == "user":
				kind, text = classify_user_message(content)
				if kind == "internal":
					continue
				if kind == "summary":   # what the summary says folds under it
					widgets.append(LevelLine(Text.from_markup("[dim]↻ earlier conversation summarized[/]"),
					                         show(text), classes="note", label="summary"))
					continue
				if text.strip():
					self._sent.append(show(text.strip()))   # recalled with up, like the messages sent now
					widgets.append(SelectableStatic(user_markdown(show(text.strip())), classes="user"))
				if m.get("_blocked"):
					widgets.append(Static(Text.from_markup(
						"[orange3]⛔ Withheld from the model: the provider blocked it[/]"), classes="note"))
			elif role == "assistant":
				if content:
					widgets.append(SelectableStatic(markdown_text(show(content)), classes="ai"))
				for tc in (m.get("tool_calls") or []):
					fn = (tc.get("function") or {}) if isinstance(tc, dict) else {}
					name = fn.get("name") or "tool"
					args = fn.get("arguments")
					if isinstance(args, str):
						try:
							args = json.loads(args)
						except ValueError:
							args = {"arguments": args}
					result = results.get(tc.get("id")) if isinstance(tc, dict) else None
					# shown live as the end of the turn, not a card; a rejected call keeps its card and its error
					if name == "stop" and isinstance(args, dict) and not _rejected(result):
						reason = str(args.get("reason") or "").strip()
						if reason:
							widgets.append(SelectableStatic(markdown_text(show(reason)), classes="ai"))
						continue
					if decrypt and isinstance(args, dict):
						try:
							args = json.loads(show(json.dumps(args)))
						except ValueError:
							pass
					row = replayed_finding_action(name, args, result, found, show) \
						if name in FINDING_ACTIONS and isinstance(args, dict) else None
					widgets.append(row or ToolCallPanel(str(name), args, result, decrypt=show))
					# the findings a query read, by _uuid (the only results that keep it)
					for item in (result_items(result, show) or (0, []))[1] if name == "query_workspace" else ():
						if isinstance(item, dict) and item.get("_uuid"):
							found[item["_uuid"]] = item
		if widgets:
			await convo.mount_all(widgets)
		convo.scroll_end(animate=False)

	def on_key(self, event) -> None:
		# Esc closes the background jobs panel wherever the focus is (the panel may have no row to focus).
		if event.key == "escape" and self.query_one("#jobs-panel").display:
			event.stop()
			event.prevent_default()
			self._close_running()
			return
		# Esc in the input box while a choice ask is active returns to the choice box (the input
		# row is only visible in that state after the user pressed Tab).
		if event.key == "escape" and self._active_choice is not None:
			try:
				if not self.query_one("#choice-host").display:
					event.stop()
					event.prevent_default()
					self._back_to_choices()
			except Exception:  # noqa: BLE001
				pass
			return
		# Esc while the agent works (nothing asked, the status line spinning): stop the turn.
		if event.key == "escape" and self._working():
			event.stop()
			event.prevent_default()
			self._interrupt.set()
			self._set_status("Stopping")

	def _working(self) -> bool:
		# a turn runs from the answer that started it to the next question (an approval does not end it): its
		# status can be blank meanwhile, e.g. while an approved command runs
		turn = self._status_spinning or self._turn_started is not None
		return self._pending_ask is None and turn and not self._awaiting_first_prompt and not self._interrupt.is_set()

	def tui_partial(self, text: str) -> None:
		"""Called by the runner while the model writes its reply: show it so far (plain text, the full
		reply replaces it as Markdown). Empty: drop it (a retried call starts over)."""
		self.call_from_thread(self._show_partial, text)

	async def _show_partial(self, text: str) -> None:
		if not text:
			self._drop_partial()
		elif self._partial is None:
			self._partial = Static(Text(text), classes="ai partial")
			await self._convo().mount(self._partial)
		else:
			self._partial.update(Text(text))

	def _drop_partial(self) -> None:
		if self._partial is not None:
			self._partial.remove()
			self._partial = None

	def tui_interrupted(self, clear: bool = False) -> bool:
		"""Called by the runner: whether the user asked to stop the turn; ``clear`` takes the request."""
		stopped = self._interrupt.is_set()
		if clear:
			self._interrupt.clear()
		return stopped

	def _resolve_pending(self, value) -> None:
		"""Unblock the worker waiting in tui_ask_user with `value`."""
		pend = self._pending_ask
		if pend is None:
			return
		pend.holder["value"] = value
		if pend.kind != "permission":   # an answer starts a turn; an approval goes on with the one running
			self._turn_started, self._turn_cost = time.monotonic(), self._cost
		self._pending_ask = None
		self._active_choice = None
		self._set_status("", False)
		pend.done.set()
		try:
			self.query_one("#prompt-input", PromptInput).focus()
		except Exception:  # noqa: BLE001
			pass

	@staticmethod
	def _resolve_answer(text, pend: PendingAsk):
		"""The answer ``text`` typed in the input box stands for. An approval with choices (narrowest first,
		the denial last) answers with one of them."""
		choices = pend.choices
		if pend.kind == "permission":
			t = text.strip().lower()
			if t in ("a", "allow", "y", "yes"):
				return choices[0] if choices else "allow"
			if t in ("aa", "allow_all", "all"):
				return choices[max(len(choices) - 2, 0)] if choices else "allow_all"
			return choices[-1] if choices else "deny"
		if choices and text.isdigit():
			i = int(text) - 1
			if 0 <= i < len(choices):
				return choices[i]
		return text

	# thread-safe hooks called by the interactivity backend / maybe_status
	def tui_set_status(self, text: str) -> None:
		self.call_from_thread(self._set_status, text, True)

	def tui_clear_status(self) -> None:
		self.call_from_thread(self._set_status, "", False)

	def tui_poll_steers(self):
		with self._steers_lock:
			out, self._steers = self._steers, []
		return out

	def tui_ask_user(self, question, choices, prompt_type="stopped", multiple=False, command="", poll=None,
	                 commands=False, **context):
		"""Wait for the user's answer; ``poll()`` is called every second meanwhile (in this thread).

		A ``poll()`` that returns True takes the turn (``{"woken": True}``) once the input is empty: what the
		user is typing is never lost, its submit answers the prompt as usual. With ``commands`` a slash command
		of the run may answer it (see ``PendingAsk``).
		"""
		pend = PendingAsk(threading.Event(), {}, list(choices or []), prompt_type, commands)
		self.call_from_thread(
			self._show_prompt, question, pend, bool(multiple),
			command or "", bool(context.get("solo", False)), str(context.get("ask_type") or ""))
		while not pend.done.wait(None if poll is None else 1):
			if poll() and self.call_from_thread(self._withdraw_idle_prompt, pend):
				return {"woken": True}
		return {"answer": pend.holder.get("value")}

	def _withdraw_idle_prompt(self, pend: PendingAsk) -> bool:
		"""Take back the prompt ``pend`` unless the user is typing an answer; whether it was taken back."""
		if self._pending_ask is not pend or self.query_one("#prompt-input", PromptInput).text.strip():
			return False
		if self._active_choice is not None:
			self._restore_input()
		self._pending_ask = self._active_choice = None
		return True

	def _show_prompt(self, question, pending: PendingAsk, multiple=False, command="", solo=False, ask_type="") -> None:
		self._pending_ask = pending
		self._interrupt.clear()   # a stop asked for now has nothing left to stop
		self._drop_partial()      # a reply that never came (a refusal, a failure) is not left half written
		choices, ptype = pending.choices, pending.kind
		worked = time.monotonic() - self._turn_started if self._turn_started is not None else 0
		if self._bell and not self._awaiting_first_prompt and (ptype == "permission" or worked >= self.BELL_AFTER):
			self.bell()   # the user may be in another window: an approval, or a long turn that ended
		if ptype != "permission" and self._turn_started is not None:
			self._convo().mount(Static(turn_rule(worked, self._cost - self._turn_cost), classes="turn-rule"))
			self._turn_started = None
		self._set_status("", False)   # nothing is running while we wait for the user
		# First ask after startup: if the user already typed a prompt while the runner was
		# building, answer with it immediately instead of waiting (and stop holding prefill).
		if self._awaiting_first_prompt:
			self._awaiting_first_prompt = False
			if self._prefill:
				prefill, self._prefill = self._prefill, ""
				self._resolve_pending(self._resolve_answer(prefill, pending))
				return
		if ptype == "permission":
			# Approve / Approve all / Deny — REPLACES the input box (same slot as the choice
			# box), showing the command/target that needs approval so it isn't decided blind.
			self._show_permission(question, command, ask_type, [str(choice) for choice in choices])
		elif choices:
			# the choice box REPLACES the input row (same slot) until the user acts on it
			self._show_choices(choices, multiple, solo=solo)
		else:
			# a plain end-of-turn follow-up: no "What's next?" / "waiting" noise — the
			# focused input is enough. Just make sure it's shown and focused.
			if self._input_locked:
				self._set_input_locked(False)
			try:
				self.query_one("#prompt-input", PromptInput).focus()
			except Exception:  # noqa: BLE001
				pass
