"""The TUI's colours are named once, in its palette: a theme swaps the whole set."""
import re
from pathlib import Path

from secator.tui import palette

HEX = re.compile(r"#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?\b")
TUI = Path(palette.__file__).parent


def test_no_raw_hex_colour_outside_the_palette():
	found = [f"{path.name}:{n}: {line.strip()}" for path in sorted(TUI.glob("*.py")) if path.name != "palette.py"
	         for n, line in enumerate(path.read_text().splitlines(), 1) if HEX.search(line)]
	assert not found, "name the colour in secator/tui/palette.py:\n" + "\n".join(found)


def test_both_themes_name_hex_colours():
	for theme in (palette.DARK, palette.LIGHT):
		values = [v for v in vars(theme).values() if isinstance(v, str)] + list(theme.pulse)
		assert all(re.fullmatch(r"#[0-9a-f]{6}", v) for v in values), theme
	assert len(palette.DARK.pulse) == len(palette.LIGHT.pulse)
