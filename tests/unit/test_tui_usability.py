"""The ai TUI: Esc stops a turn, up / down recall sent messages, /find, the bell, and the light palette."""
import asyncio
import threading

import pytest

pytest.importorskip("textual")

from rich.segment import Segment  # noqa: E402
from rich.style import Style  # noqa: E402
from textual.color import Color  # noqa: E402
from textual.widgets import Static  # noqa: E402

from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.palette import LIGHT, LightPalette, light_terminal  # noqa: E402
from secator.tui.widgets import PromptInput, RunnerPanel  # noqa: E402


def _run(coro):
	asyncio.run(coro)


def _app():
	return AITUI(None, session="ai", mode="auto")


async def _esc_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		await pilot.press("escape")   # nothing runs: Esc does nothing
		assert app.tui_interrupted() is False
		app._set_status("Thinking")
		await pilot.press("escape")
		assert app._status_text == "Stopping"
		assert app.tui_interrupted() is True and app.tui_interrupted(clear=True) is True
		assert app.tui_interrupted() is False
		app._interrupt.set()   # a prompt shown after a stop clears it: the next turn is not stopped
		app._show_prompt("What's next?", (threading.Event(), {}, [], "stopped"))
		assert app.tui_interrupted() is False


def test_esc_while_the_agent_works_asks_the_runner_to_stop_the_turn():
	_run(_esc_body())


async def _recall_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		inp = app.query_one("#prompt-input", PromptInput)
		inp.focus()
		for text in ("scan example.com", "now the ports"):
			inp.text = text
			await pilot.press("enter")
		inp.text = "half typed"
		await pilot.press("up")
		assert inp.text == "now the ports"
		await pilot.press("up")
		assert inp.text == "scan example.com"
		await pilot.press("up")   # nothing older: it stays
		assert inp.text == "scan example.com"
		await pilot.press("down")
		assert inp.text == "now the ports"
		await pilot.press("down")   # past the newest: the draft is back
		assert inp.text == "half typed"


def test_up_and_down_recall_the_messages_sent():
	_run(_recall_body())


async def _find_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		convo = app._convo()
		panel = RunnerPanel("task", "httpx")
		await convo.mount(Static("the first admin panel", classes="ai"))
		await convo.mount(panel)
		await panel.query_one(".runner-out").mount(Static("found admin login", classes="out-line"))
		await convo.mount(Static("unrelated line", classes="ai"))
		await pilot.pause(0.05)
		assert panel._collapsed
		await app._slash_find("/find ADMIN")   # latest match first, inside a folded card: unfolded
		query, hit = app._find
		assert (query, str(hit.render())) == ("ADMIN", "found admin login") and hit.has_class("find-hit")
		assert not panel._collapsed
		await app._slash_find("/find")   # the next older match
		_, older = app._find
		assert str(older.render()) == "the first admin panel" and not hit.has_class("find-hit")
		await app._slash_find("/find")   # wraps around
		assert app._find[1] is hit
		await app._slash_find("/find nothing-like-this")
		assert app._find == ("nothing-like-this", None)


def test_find_goes_to_the_latest_match_and_unfolds_its_card():
	_run(_find_body())


async def _bell_body(ptype, worked, expected):
	app = _app()
	rings = []
	app.bell = lambda: rings.append(1)
	async with app.run_test(size=(100, 30)):
		app._awaiting_first_prompt = False
		app._set_status("Thinking")
		app._status_since -= worked
		app._show_prompt("?", (threading.Event(), {}, [], ptype))
		assert bool(rings) is expected


@pytest.mark.parametrize("ptype, worked, expected", [
	("permission", 0, True),     # an approval always rings
	("stopped", 30, True),       # the end of a long turn rings
	("stopped", 1, False),       # a quick answer does not
])
def test_bell_on_approvals_and_long_turns(ptype, worked, expected):
	_run(_bell_body(ptype, worked, expected))


@pytest.mark.parametrize("theme, colorfgbg, light", [
	("light", "", True), ("dark", "0;15", False), ("auto", "0;15", True), ("auto", "15;0", False), ("auto", "", False),
])
def test_light_terminal(monkeypatch, theme, colorfgbg, light):
	monkeypatch.setenv("COLORFGBG", colorfgbg)
	assert light_terminal(theme) is light


def test_light_palette_swaps_the_dark_theme_colors_only():
	out = LightPalette().apply([
		Segment("muted", Style(color="#6b7187", bgcolor="#171a24")),
		Segment("other", Style(color="#123456")),
		Segment("plain"),
	], Color(255, 255, 255))
	assert out[0].style.color.triplet.hex == LIGHT["#6b7187"] and out[0].style.bgcolor.triplet.hex == LIGHT["#171a24"]
	assert out[1].style.color.triplet.hex == "#123456" and out[2].style is None
