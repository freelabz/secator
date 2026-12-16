"""AI TUI bottom-block layout tests.

The input block is compact: top rule, the prompt line(s), bottom rule, then the meta bar on
the very next row. No blank padding rows anywhere in that block, at any terminal width.
"""
import asyncio
import threading

import pytest

pytest.importorskip("textual")

from secator.tui.ai import AITUI  # noqa: E402


def _rows(app):
	"""(top, height) of the status line, input box, prompt and meta bar."""
	return {wid: (app.query_one(wid).region.y, app.query_one(wid).region.height)
		for wid in ("#status", "#input-box", "#prompt-input", "#meta-bar")}


async def _layout_body(width, text=""):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(width, 30)) as pilot:
		await pilot.pause(0.05)
		app._set_session_name("demo session")
		app._set_meta(False, "auto", True, 19, False, None, model="some-model", workspace="demo")
		app._set_status("thinking", spinning=False)
		app.query_one("#prompt-input").text = text
		await pilot.pause(0.1)
		lines = text.count("\n") + 1
		rows = _rows(app)
		status_y, _ = rows["#status"]
		box_y, box_h = rows["#input-box"]
		prompt_y, prompt_h = rows["#prompt-input"]
		meta_y, meta_h = rows["#meta-bar"]
		assert box_y == status_y + 1                      # top rule right under the status line
		assert (prompt_y, prompt_h) == (box_y + 1, lines)  # prompt line(s) right under the top rule
		assert box_h == 1 + lines + 1                     # rule + prompt + key hints, no padding rows
		assert app.query_one("#key-hints").region.y == prompt_y + lines  # the hints right under the prompt
		assert meta_y == box_y + box_h                    # bottom rule right under the hints
		assert meta_h == 2                                # bottom rule + the bar, no blank row
		assert meta_y + meta_h == app.size.height         # the bar is the last row
		# both rules span the full width
		assert app.query_one("#input-box").region.width == width
		assert app.query_one("#meta-bar").region.width == width
		# same 1-column gutter for the status line, the caret and the bar; the placeholder
		# (shown only while the input is empty and unfocused) lines up with the input text
		assert app.query_one("#status").content_region.x == 1
		assert app.query_one("#meta-left").content_region.x == 1
		assert app.query_one("#input-caret").region.x == 0
		if not text:
			app.set_focus(None)
			await pilot.pause(0.1)
			assert (app.query_one("#input-placeholder").content_region.x
				== app.query_one("#prompt-input").content_region.x)


@pytest.mark.parametrize("width", [80, 120, 190])
def test_input_block_is_compact(width):
	asyncio.run(_layout_body(width))


def test_input_block_grows_with_multiline_input():
	asyncio.run(_layout_body(120, "one\ntwo\nthree"))


async def _resize_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(190, 30)) as pilot:
		await pilot.pause(0.05)
		await pilot.resize_terminal(80, 24)
		await pilot.pause(0.1)
		box = app.query_one("#input-box").region
		meta = app.query_one("#meta-bar").region
		assert box.height == 3 and meta.y == box.bottom and meta.height == 2   # rule + prompt + key hints
		assert meta.width == 80 and meta.y + meta.height == 24


def test_input_block_stays_compact_after_resize():
	asyncio.run(_resize_body())


async def _choice_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 30)) as pilot:
		await pilot.pause(0.05)
		app._show_prompt("Pick one", (threading.Event(), {}, ["a", "b"], "stopped"), False)
		await pilot.pause(0.1)
		host = app.query_one("#choice-host")
		meta = app.query_one("#meta-bar").region
		assert host.display is True and app.query_one("#input-box").display is False
		# the first row under the choice box's rule is content, not padding
		assert host.content_region.y == host.region.y + 1
		assert meta.y == host.region.bottom and meta.y + meta.height == app.size.height


def test_choice_box_is_compact_above_the_bar():
	asyncio.run(_choice_body())


async def _hints_fit_body(width):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(width, 30)) as pilot:
		await pilot.pause(0.05)
		app._set_meta(False, "auto", True, 19, False, None, model="some-model", workspace="demo")
		await pilot.pause(0.1)
		left = app.query_one("#meta-left")
		right = app.query_one("#meta-right")
		shown = str(left.render())
		# the left text is never cut by the right side (incl. its gap): either it fits whole,
		# or the key hints were dropped to make it fit
		assert len(shown) <= left.content_region.width
		assert "…" not in shown
		assert left.region.right <= right.region.x


@pytest.mark.parametrize("width", [100, 111, 112, 113, 120])
def test_meta_bar_hints_fit_next_to_the_right_side(width):
	asyncio.run(_hints_fit_body(width))
