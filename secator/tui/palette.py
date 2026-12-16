"""Colors of the TUI on a light terminal.

The TUI draws on the terminal's own background (``ansi_color``) with colors picked for a dark one:
pale text, light accents and dark highlight bars. On a light background, ``LightPalette`` swaps each
of them for a darker or lighter counterpart as the screen is drawn, CSS and Rich styles alike.
"""
import os

from rich.color import Color
from rich.segment import Segment
from rich.style import Style
from textual.filter import LineFilter

# dark-theme color -> its counterpart on a light background
LIGHT = {
	# text and muted text
	"#e6ecf5": "#1f2430", "#cdd6e4": "#2f3542", "#9aa3b8": "#4f5668", "#8a8fa3": "#555c6e",
	"#7b8296": "#5a6175", "#6b7187": "#5c6378", "#5b6070": "#6b7187", "#556070": "#6b7187",
	"#666b80": "#80859a",  # faint hints: still 3:1 on a light background
	# accents
	"#7fd1e0": "#0f7f94", "#6cb3c2": "#127386", "#5995a3": "#156778", "#467785": "#185b6a",
	"#3a5f6b": "#1b4f5c", "#c2a0ff": "#7a3fd1", "#7aa2d6": "#2f5fa8", "#3d6fb4": "#2f5fa8",
	"#e0b050": "#8a6100", "#e6c15a": "#8a6100", "#d7a93b": "#8a6100", "#e0882e": "#b35c00",
	"#d98a7a": "#a8483a", "#ff6b6b": "#c62828", "#3fb950": "#1a7f37",
	# borders and highlight backgrounds
	"#47516b": "#9aa3b8", "#3a4150": "#b8c0cf", "#2b3245": "#c5ccd9", "#23405a": "#d6e4f2",
	"#20262f": "#eef1f6", "#171a24": "#e8ecf4", "#262b3a": "#e2e6ee",
	# the input cursor: a light block with dark text becomes a dark block with light text
	"#11141b": "#f5f7fb",
}


def light_terminal(theme="auto"):
	"""Whether to draw for a light background: the ``theme`` setting, else the terminal's ``COLORFGBG``."""
	if theme in ("light", "dark"):
		return theme == "light"
	background = os.environ.get("COLORFGBG", "").split(";")[-1]
	return background in ("7", "15")  # white / bright white


class LightPalette(LineFilter):
	"""Swap the dark-theme colors of each drawn segment for their light counterparts."""

	def __init__(self, enabled=True):
		super().__init__(enabled=enabled)
		self._colors = {dark: Color.parse(light) for dark, light in LIGHT.items()}
		self._styles = {}

	def _swap(self, color):
		triplet = color.triplet if color is not None else None
		return self._colors.get(triplet.hex) if triplet is not None else None

	def _style(self, style):
		if style not in self._styles:
			fg, bg = self._swap(style.color), self._swap(style.bgcolor)
			self._styles[style] = style + Style(color=fg, bgcolor=bg) if fg or bg else style
		return self._styles[style]

	def apply(self, segments, background):
		return [Segment(text, self._style(style), control) if style is not None else Segment(text, style, control)
		        for text, style, control in segments]
