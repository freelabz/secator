"""Named colours of the TUI: one set for a dark terminal background, one for a light one.

The TUI draws on the terminal's own background (``ansi_color``). Rich styles name a colour of ``COLORS``
(``COLORS.dim``), CSS a ``$tui-<name>`` variable (``$tui-dim``); both read the set picked for the terminal.
"""
import os
from dataclasses import asdict, dataclass

from secator.config import CONFIG


@dataclass(frozen=True)
class Theme:
	bright: str      # the input text, a highlighted choice
	text: str        # replies and values
	muted: str       # raw output, secondary values
	subtle: str      # card titles, field names
	command: str     # a command line, a traceback
	dim: str         # hints, counts, durations
	faint: str       # the faintest hints
	hint: str        # input placeholder and separators of a change
	accent: str      # the user's side: their messages, links, the selected mode
	key: str         # a key in the key hints
	pulse: tuple     # the status dot's fade, one shade per tick
	model: str       # the model's side: banners, placeholders, subagents
	info: str
	grip: str        # the findings panel grip under the mouse
	warn: str
	question: str    # the question of a choice box
	change: str      # a finding changed in place, a context past half
	running: str
	verdict: str     # a reason, a subagent's verdict
	error: str
	ok: str
	handback: str    # the border of a subagent's handback
	border: str
	separator: str   # the dots between meta bar segments, a context bar's track
	line: str        # rules and side bars
	select_bg: str   # the highlighted row of a focused list, a /find hit
	hover_bg: str    # a focused line or row
	panel_bg: str    # the highlighted row of the findings panel
	user_bg: str     # behind the user's messages
	on_bright: str   # text on a bright block: the input cursor, a permission tag


DARK = Theme(
	bright="#e6ecf5", text="#cdd6e4", muted="#9aa3b8", subtle="#8a8fa3", command="#7b8296", dim="#6b7187",
	faint="#5b6070", hint="#666b80", accent="#7fd1e0", key="#5995a3",
	pulse=("#7fd1e0", "#6cb3c2", "#5995a3", "#467785", "#3a5f6b", "#467785", "#5995a3", "#6cb3c2"),
	model="#c2a0ff", info="#7aa2d6", grip="#3d6fb4", warn="#e0b050", question="#e6c15a", change="#d7a93b",
	running="#e0882e", verdict="#d98a7a", error="#ff6b6b", ok="#3fb950", handback="#c0392b", border="#47516b",
	separator="#3a4150", line="#2b3245", select_bg="#23405a", hover_bg="#20262f", panel_bg="#171a24",
	user_bg="#262b3a", on_bright="#11141b")
# Darker text and accents, lighter rules and highlights; contrast at least 3:1 on a light background.
LIGHT = Theme(
	bright="#1f2430", text="#2f3542", muted="#4f5668", subtle="#555c6e", command="#5a6175", dim="#5c6378",
	faint="#6b7187", hint="#80859a", accent="#0f7f94", key="#156778",
	pulse=("#0f7f94", "#127386", "#156778", "#185b6a", "#1b4f5c", "#185b6a", "#156778", "#127386"),
	model="#7a3fd1", info="#2f5fa8", grip="#2f5fa8", warn="#8a6100", question="#8a6100", change="#8a6100",
	running="#b35c00", verdict="#a8483a", error="#c62828", ok="#1a7f37", handback="#c0392b", border="#9aa3b8",
	separator="#b8c0cf", line="#c5ccd9", select_bg="#d6e4f2", hover_bg="#eef1f6", panel_bg="#e8ecf4",
	user_bg="#e2e6ee", on_bright="#f5f7fb")


def light_terminal(theme="auto"):
	"""Whether to draw for a light background: the ``theme`` setting, else the terminal's ``COLORFGBG``."""
	if theme in ("light", "dark"):
		return theme == "light"
	background = os.environ.get("COLORFGBG", "").split(";")[-1]
	return background in ("7", "15")  # white / bright white


# The terminal's background does not change while the TUI runs: the set is picked once.
COLORS = LIGHT if light_terminal(CONFIG.addons.ai.tui_theme) else DARK


def css_variables(theme=COLORS):
	"""The ``tui-<name>`` CSS variables of a theme's colours."""
	return {f"tui-{name.replace('_', '-')}": value for name, value in asdict(theme).items() if isinstance(value, str)}
