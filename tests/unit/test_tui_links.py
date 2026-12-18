"""The ai TUI: Ctrl+click opens the URL or file path under the mouse; a plain click does not."""
import asyncio

import pytest

pytest.importorskip("textual")

from rich.markdown import Markdown  # noqa: E402
from rich.text import Text  # noqa: E402
from textual import events  # noqa: E402
from textual.widgets import Static  # noqa: E402

from secator.output_types import Vulnerability  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.app import take_mouse_down  # noqa: E402
from secator.tui.links import target_at  # noqa: E402
from secator.tui.render import finding_text  # noqa: E402
from secator.tui.widgets import ActionPanel, LevelLine, SelectableStatic, ToolCallPanel  # noqa: E402


@pytest.mark.parametrize("text,index,expected", [
	("see https://example.com/a.", 8, "https://example.com/a"),
	("(https://example.com/x_(y))", 5, "https://example.com/x_(y)"),
	("(https://example.com/x)", 5, "https://example.com/x"),
	("see https://example.com/a", 1, None),
	("open /nonexistent/192.0.2.1.txt", 8, None),
	("a relative/path here", 4, None),
])
def test_target_at(text, index, expected):
	assert target_at(text, index) == expected


def test_target_at_finds_existing_paths(tmp_path, monkeypatch):
	report = tmp_path / "report.md"
	report.write_text("x")
	assert target_at(f"wrote {report}.", 8) == str(report)
	assert target_at(f"'{report}:12'", 3) == str(report)   # quotes and a :line suffix
	assert target_at(f"dir {tmp_path}/ ok", 6) == f"{tmp_path}/"
	monkeypatch.setenv("HOME", str(tmp_path))
	assert target_at("see ~/report.md", 6) == str(report)


async def _click(pilot, widget, offset, ctrl=False):
	# like the terminal driver: mouse down + up posted to the app, which makes the Click
	# (Pilot.click forwards to the screen directly, past App.on_event)
	x, y = widget.region.offset + offset
	for cls in (events.MouseDown, events.MouseUp):
		pilot.app.post_message(cls(None, x, y, 0, 0, 1, False, False, ctrl, screen_x=x, screen_y=y))
		await pilot.pause()


async def _click_body(tmp_path, monkeypatch):
	opened = []
	monkeypatch.setattr("secator.tui.app.open_target", opened.append)
	report = tmp_path / "report.json"
	report.write_text("{}")
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(60, 30)) as pilot:
		app._awaiting_first_prompt = False
		url = "https://example.com/a/long/path/that/wraps/past/the/width/of/the/view"
		reply = SelectableStatic(Markdown("Read [the docs](https://example.com/docs) first."))
		wrapped = Static(Text(f"Fetched {url}"))
		path = Static(Text(f"Saved {report}"))
		drawn = Static(Markdown("Raw https://example.com/raw here"))
		error = LevelLine(Text("! failed on https://example.com/err"), "Traceback ...")
		await app._convo().mount(reply, wrapped, path, drawn, error)
		await pilot.pause(0.1)

		await _click(pilot, reply, (1, 0))   # a plain click opens nothing
		assert opened == []
		await _click(pilot, reply, (1, 0), ctrl=True)   # "Read" is no link
		await _click(pilot, reply, (7, 0), ctrl=True)
		await _click(pilot, wrapped, (5, 1), ctrl=True)   # the URL's second row: the whole URL
		await _click(pilot, path, (3, 1), ctrl=True)   # a long path wraps under "Saved"
		await _click(pilot, drawn, (6, 0), ctrl=True)
		assert opened == ["https://example.com/docs", url, str(report), "https://example.com/raw"]

		await _click(pilot, error, (14, 0), ctrl=True)   # opens, the traceback stays folded
		assert opened[-1] == "https://example.com/err" and error._collapsed
		await _click(pilot, error, (14, 0))   # a plain click still unfolds it
		assert len(opened) == 5 and not error._collapsed

		fetch = ToolCallPanel("fetch_url", {"url": f"{url}/page"}, "page text")
		await app._convo().mount(fetch)
		await pilot.pause(0.1)
		await _click(pilot, fetch, (35, 0), ctrl=True)   # the ellipsised URL of a card title opens whole
		assert opened[-1] == f"{url}/page" and fetch._collapsed


def test_ctrl_click_opens_urls_and_paths(tmp_path, monkeypatch):
	asyncio.run(_click_body(tmp_path, monkeypatch))


async def _finding_body(monkeypatch):
	opened = []
	monkeypatch.setattr("secator.tui.app.open_target", opened.append)
	vuln = Vulnerability(
		name="Acme RCE", id="CVE-2021-0001", severity="critical", matched_at="https://example.com/app",
		reference="https://example.com/advisory")
	text = finding_text(vuln, vuln.toDict())
	wide = text.cell_len - len(text.plain) + 2   # the 🚨 heading the line is two cells wide, after the "+ " mark
	marker, matched = wide + text.plain.index("🡕"), wide + text.plain.index("https://example.com/app") + 3
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		card = ActionPanel("+", text)   # the finding action row is the finding's own line
		await app._convo().mount(card)
		await pilot.pause(0.05)
		line = card.query_one(".runner-head")
		await _click(pilot, line, (marker, 0))   # a plain click opens nothing
		assert opened == []
		await _click(pilot, line, (marker, 0), ctrl=True)   # the reference link behind the marker
		await _click(pilot, line, (matched, 0), ctrl=True)   # the URL the finding matched
		assert opened == ["https://example.com/advisory", "https://example.com/app"]

		long_url = "https://example.com/" + "a" * 150
		cut = ActionPanel("~", Text(f"x {long_url}"), [("status", None, "EXPLOITED")])
		await app._convo().mount(cut)
		await pilot.pause(0.05)
		assert "…" in cut.query_one(".runner-head").render().plain
		await _click(pilot, cut.query_one(".runner-head"), (30, 0), ctrl=True)   # an ellipsised URL opens whole
		assert opened[-1] == long_url


def test_ctrl_click_opens_a_finding_reference_and_url(monkeypatch):
	asyncio.run(_finding_body(monkeypatch))


async def _mouse_down_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(60, 30)) as pilot:
		line = Static("some text")
		await app._convo().mount(line)
		await pilot.pause(0.05)
		x, y = line.region.offset
		pilot.app.post_message(events.MouseDown(None, x, y, 0, 0, 1, False, False, False, screen_x=x, screen_y=y))
		await pilot.pause()
		return take_mouse_down(app, Static("other")), take_mouse_down(app, line), take_mouse_down(app, line)


def test_take_mouse_down_pins_textuals_private_attribute():
	"""Ctrl+click relies on Textual's private record of the widget that took the mouse down: an upgrade that
	renames it fails here."""
	assert asyncio.run(_mouse_down_body()) == (False, True, False)
