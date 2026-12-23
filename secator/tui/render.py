"""Rendering helpers for the secator TUI.

Generic (not AI-specific): turn secator items into Textual-ready Rich renderables,
reusing each OutputType's own ``__rich__`` so findings look exactly like secator's
console (info / warning / error get a compact level line instead). Reusable by any TUI
frontend (the AI task today, normal task / workflow output later).
"""
import re

from rich.markup import escape
from rich.text import Text

from secator.tui.palette import COLORS
from secator.utils import rich_from_markup


def markdown_text(content: str):
	"""Render AI markdown with secator's own renderer (``CustomMarkdown``) so TUI responses
	look like the console (e.g. left-justified headings) instead of Textual's native Markdown.

	Returns a Rich renderable to drop into a Textual ``Static`` (width-aware: it reflows to the
	widget on render). Collapses 3+ blank lines to one, matching the console path.
	"""
	from secator.rich import CustomMarkdown
	text = re.sub(r"\n{3,}", "\n\n", content or "")
	return CustomMarkdown(text)


def user_markdown(content: str):
	"""Render a user-side message like the replies (Markdown), behind the bold cyan ``›``
	marker on its first line. Wrap it in a ``SelectableStatic`` to keep it selectable."""
	from rich.table import Table
	grid = Table.grid()
	grid.add_column(no_wrap=True)
	grid.add_column(ratio=1, overflow="fold")
	grid.add_row(Text("› ", style="bold cyan"), markdown_text(content))
	return grid


def flatten_renderable(renderable, width: int, console=None) -> "tuple[Text, int]":
	"""Render any Rich renderable (Markdown, tables, …) at ``width`` into a styled ``Text``.

	Textual can only select / copy text out of ``Text`` / ``Content`` visuals; anything else
	(e.g. the Markdown AI replies) is drawn as an opaque Rich visual where a mouse selection
	extracts nothing. Pre-rendering to line-broken ``Text`` keeps the exact look while making
	it selectable. Returns ``(text, line_count)``.
	"""
	from rich.console import Console
	width = max(int(width or 0), 1)
	if console is None:
		console = Console(width=width, force_terminal=True, color_system="truecolor")
	options = console.options.update(width=width, max_width=width, height=None, highlight=False)
	lines = console.render_lines(renderable, options, pad=False)
	text = Text(end="")
	for i, line in enumerate(lines):
		if i:
			text.append("\n")
		for seg in line:
			if not seg.control:
				text.append(seg.text, seg.style)
	return text, len(lines)


def command_text(cmd: str) -> Text:
	"""Render a '$ <cmd>' line with bash syntax highlighting.

	Uses Rich's Syntax highlighter (pygments), which returns a Text here. Cost is
	~0.1 ms per command and runs ONCE per runner (only the command line — never the raw
	output), so it adds no perceptible overhead. Falls back to dim plain text on error.
	"""
	t = Text("$ ", style="dim")
	try:
		from rich.syntax import Syntax
		hl = Syntax(cmd, "bash", theme="ansi_dark", background_color="default").highlight(cmd)
		hl.rstrip()   # highlight() appends a trailing newline
		t.append_text(hl)
	except Exception:  # noqa: BLE001
		t.append(cmd, style="dim")
	return t


def rehydrate(d: dict):
	"""Rebuild an OutputType from a plain dict (e.g. query results arrive as dicts) so
	we can use its own __rich__ rendering."""
	from secator.output_types import FINDING_TYPES
	t = d.get("_type")
	for cls in FINDING_TYPES:
		try:
			if cls.get_name() == t:
				return cls.load(d)
		except Exception:  # noqa: BLE001
			return None
	return None


def finding_text(item, d: dict) -> Text:
	"""Render a finding EXACTLY like secator's console: use the OutputType's own
	__rich__ (icons, fields, colors). Falls back to a compact line if that fails."""
	obj = item if hasattr(item, "__rich__") else rehydrate(d)
	if obj is not None:
		try:
			s = obj.__rich__()
			if isinstance(s, str):
				text = rich_from_markup(s)   # stray markup in target-controlled fields: show literally
				return text if text is not None else Text(s)
			return s
		except Exception:  # noqa: BLE001
			pass
	return Text.from_markup(finding_markup(d))


# info / warning / error: (marker, marker style, message colour)
LEVEL_STYLES = {
	"info": ("ℹ", f"bold {COLORS.info}", COLORS.muted),
	"warning": ("!", f"bold {COLORS.warn}", COLORS.warn),
	"error": ("✗", f"bold {COLORS.error}", COLORS.error),
}


def message_text(item, d: dict, show_source: bool = True) -> Text:
	"""Render an info/warning/error as one compact line: a level marker, the message (its
	markup applied, or shown literally when it is not markup) and the dim source. An error's
	traceback is NOT included: the caller shows it on demand."""
	t = d.get("_type")
	marker, marker_style, color = LEVEL_STYLES.get(t, LEVEL_STYLES["info"])
	# a Warning keeps its markup (or its escaped literal message) in message_color
	msg = str(getattr(item, "message_color", None) or d.get("message_color") or d.get("message", ""))
	body = rich_from_markup(msg)
	if body is None:
		body = Text(msg)
	body.style = color
	text = Text(f"{marker} ", style=marker_style)
	text.append_text(body)
	src = (d.get("_context") or {}).get("node_id") or d.get("_source") or ""
	if src and show_source:
		text.append(f"  ({src})", style=COLORS.faint)
	return text


# severity of a finding -> (rank in the findings panel, the color secator's console shows it in)
SEVERITIES = {
	"critical": (0, "bold red"), "high": (1, "red"), "medium": (2, "yellow"), "low": (3, "green"),
	"info": (4, "magenta"), "unknown": (5, "dim magenta"),
}


def severity_rank(severity: str) -> int:
	"""Where a finding of this severity sorts: worst first, findings without one (ports, URLs) last."""
	return SEVERITIES.get(severity, (len(SEVERITIES), ""))[0]


def severity_strip(counts) -> Text:
	"""``● 2 critical  ● 5 high …``: the findings by severity, worst first; empty when none has one."""
	strip = Text()
	for severity, (_, color) in SEVERITIES.items():
		if counts.get(severity):
			strip.append("  " if strip else "").append("● ", style=color).append(f"{counts[severity]} {severity}", style=color)
	return strip


def finding_markup(d: dict) -> str:
	"""Compact fallback markup when an OutputType can't be rehydrated/rendered."""
	t = d.get("_type", "")
	src = escape(str(d.get("_source", "")))

	def e(k):
		return escape(str(d.get(k, "")))

	if t == "vulnerability":
		sev = (d.get("severity") or "unknown").lower()
		c = {"critical": "red", "high": "red", "medium": "yellow",
		     "low": "yellow", "info": "cyan"}.get(sev, "dim")
		return f"[{c}]●[/] [{c}]VULN[/]  ·  {e('name')}  ·  [{c}]{sev}[/]  ·  {e('matched_at')}  [dim]({src})[/]"
	if t == "port":
		return f"[green]●[/] [green]PORT[/]  ·  {e('port')}/tcp  ·  {e('state')}  ·  {e('host')}  [dim]({src})[/]"
	if t == "url":
		return f"[green]●[/] [green]URL[/]   ·  {e('status_code')}  ·  {e('url')}  [dim]({src})[/]"
	if t == "tag":
		return f"[cyan]●[/] [cyan]TAG[/]   ·  {e('name')}  ·  {e('match')}  [dim]({src})[/]"
	return f"[dim]● {escape(t)}[/]  {escape(str(d))[:100]}"
