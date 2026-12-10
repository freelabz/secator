"""Text from the model, tools and targets is shown literally, never parsed as markup.

Bracketed text that is not markup (code like ``[e.__cause__, e.__context__]``, ``arr[0]``,
a stray ``[/]``) used to be parsed as a style tag: Textual raises on an unknown style when
it lays the widget out, which crashed the whole app.
"""
import asyncio
import html
import re

import pytest

pytest.importorskip("textual")

from secator.output_types import Error, Info, Warning  # noqa: E402
from rich.text import Text  # noqa: E402
from textual.containers import Vertical  # noqa: E402

from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.widgets import LevelLine  # noqa: E402

CODE = "[e.__cause__, e.__context__, getattr(e, 'reason', None)]"
NOT_MARKUP = [CODE, "a stray [/] tag", "arr[0]", "[1, 2]"]
TEXTS = NOT_MARKUP + ["[bold]not bold", "[link=http://x]y"]
TRACEBACK = f'  File "web.py", line 292, in _is_dns_failure\n    stack.extend({CODE})\nValueError: boom'


def _screen_text(app):
	svg = app.export_screenshot()
	return html.unescape(re.sub(r"<[^>]+>", "", svg)).replace("\xa0", " ")


def _show(feed, texts=TEXTS):
	"""Run ``feed(app, text)`` for each text in its own app; return each screen's text."""
	async def body(text):
		app = AITUI(None, session="ai", mode="scan")
		app._parent_source = "ai"
		async with app.run_test(size=(160, 40)) as pilot:
			await pilot.pause(0.05)
			await feed(app, text)
			for _ in range(3):
				await pilot.pause()
			return _screen_text(app)
	return {text: asyncio.run(body(text)) for text in texts}


def _assert_literal(screens):
	for text, screen in screens.items():
		assert text in screen, f"{text!r} not shown literally"


def _ai(at, content, **extra_data):
	return {"_type": "ai", "ai_type": at, "content": content, "extra_data": extra_data}


def test_chat_messages_literal():
	async def feed(app, text):
		await app._render(_ai("response", text))
		await app._render(_ai("error", f"model error {text}"))
	_assert_literal(_show(feed))


def test_tool_output_literal():
	async def feed(app, text):
		await app._render(_ai("shell", "cat x.py", runner_id="r1"))
		await app._render(_ai("shell_output", text, runner_id="r1"))
		await app._render(_ai("tool_result", "", error=True, tool_name="read_file", reason=text))
	_assert_literal(_show(feed))


def test_info_warning_error_messages_literal():
	# a message's VALID markup is still applied (as on the console); text that is not markup shows as is
	async def info(app, text):
		await app._render(Info(message=f"read {text}", _source="ai"))

	async def warning(app, text):
		await app._render(Warning(message=f"careful {text}", _source="ai"))

	async def error(app, text):
		await app._render({"_type": "error", "message": f"failed {text}", "_source": "ai"})
	screens = _show(info, NOT_MARKUP)
	_assert_literal(screens)
	assert all("ℹ read" in s for s in screens.values())   # the level marker renders
	_assert_literal(_show(warning, NOT_MARKUP))
	_assert_literal(_show(error, NOT_MARKUP))


def test_error_traceback_literal():
	async def feed(app, text):
		await app._render(Error(message="boom", traceback=TRACEBACK, _source="ai"))
		app.query_one(LevelLine).toggle()
	screens = _show(feed, [CODE])
	assert f"stack.extend({CODE}" in screens[CODE]


def _run_levels(interact=None):
	"""Render one info, warning and error (with a traceback); return (screen, error line)."""
	async def body():
		app = AITUI(None, session="ai", mode="scan")
		app._parent_source = "ai"
		async with app.run_test(size=(160, 40)) as pilot:
			await pilot.pause(0.05)
			await app._render(Info(message="Loaded 3 targets", _source="ai"))
			await app._render(Warning(message="Rate limit reached", _source="ai"))
			await app._render(Error(message="Connection refused", traceback=TRACEBACK, _source="ai"))
			await pilot.pause()
			err = [w for w in app.query(LevelLine) if w.traceback][0]
			if interact:
				await interact(pilot, err)
			for _ in range(3):
				await pilot.pause()
			return _screen_text(app), err
	return asyncio.run(body())


def test_level_lines_render_compact():
	screen, err = _run_levels()
	assert "ℹ Loaded 3 targets" in screen and "(ai)" not in screen   # the ai task's own lines: no source
	assert "! Rate limit reached" in screen
	assert "✗ Connection refused  ▶ show traceback" in screen
	assert "[INF]" not in screen and "[WRN]" not in screen and "[ERR]" not in screen
	assert err.can_focus


def test_error_traceback_hidden_by_default():
	screen, _ = _run_levels()
	assert "ValueError: boom" not in screen
	assert "show traceback" in screen


def test_error_traceback_shown_on_click():
	async def click(pilot, err):
		await pilot.click(err)
	screen, err = _run_levels(click)
	assert not err._collapsed and not err.has_focus   # the click leaves focus in the prompt
	assert "hide traceback" in screen
	assert "ValueError: boom" in screen and f"stack.extend({CODE})" in screen


def test_error_traceback_toggles_on_enter():
	async def enter(pilot, err):
		err.focus()
		await pilot.press("enter")
	screen, err = _run_levels(enter)
	assert "ValueError: boom" in screen and "hide traceback" in screen


def test_level_line_source_shown():
	from secator.tui.render import message_text
	d = {"_type": "warning", "message": "slow host", "_source": "httpx"}
	assert message_text(None, d).plain == "! slow host  (httpx)"


def test_level_lines_spaced_and_grouped():
	"""A run of level lines gets one blank line above and below it, none inside it."""
	async def body():
		app = AITUI(None, session="ai", mode="scan")
		app._parent_source = "ai"
		async with app.run_test(size=(160, 40)) as pilot:
			await pilot.pause(0.05)
			await app._render(_ai("response", "first"))
			await app._render(Info(message="Loaded 3 targets", _source="ai"))
			await app._render(Warning(message="Rate limit reached", _source="ai"))
			await app._render(Warning(message="Slow host", _source="ai"))
			await app._render(Error(message="Connection refused", traceback=TRACEBACK, _source="ai"))
			await app._render(_ai("response", "second"))
			for _ in range(3):
				await pilot.pause()
			return [w.region.y for w in app.query_one("#convo").children]
	ys = asyncio.run(body())
	assert ys == [0, 2, 3, 4, 5, 7]


def test_panel_notes_stay_compact():
	"""Level lines inside a runner panel get no margin and no grouping classes."""
	async def body():
		app = AITUI(None, session="ai", mode="scan")
		async with app.run_test(size=(160, 40)) as pilot:
			await pilot.pause(0.05)
			box = Vertical()
			await app._convo().mount(box)
			await box.mount(LevelLine(Text("! one")), LevelLine(Text("! two")))
			await pilot.pause()
			return [(w.styles.margin.top, w.styles.margin.bottom, w.has_class("level-grouped-above"))
			        for w in box.query(LevelLine)]
	assert asyncio.run(body()) == [(0, 0, False), (0, 0, False)]


def test_line_without_traceback_is_static():
	line = LevelLine(Text("ℹ note"))
	line.toggle()
	assert not line.can_focus and line._content().plain == "ℹ note"


def test_error_traceback_escaped_once():
	assert f"stack.extend({CODE}" in Error(message="boom", traceback=TRACEBACK).__repr__()


def test_choices_literal():
	async def feed_single(app, text):
		app._show_choices([text, "other"], multiple=False)

	async def feed_multi(app, text):
		app._show_choices([text, "other"], multiple=True)
	_assert_literal(_show(feed_single))
	_assert_literal(_show(feed_multi))


def test_meta_bar_and_session_name_literal():
	async def feed(app, text):
		app._set_session_name(f"conv {text}"[:30])
		app._meta["mode"] = text
		app._render_meta()
	screens = _show(feed)
	for text, screen in screens.items():
		assert f"conv {text}"[:30] in screen and f"mode:{text}" in screen


async def _user_markdown_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		app._echo_user("hello there")
		app._echo_user("check **this** first:\n\n- one\n- two")
		await pilot.pause(0.05)
		short, rich = app._convo().query(".user")
		# a plain one-liner keeps one row, marker first
		assert short.size.height == 1
		assert short.render().plain.rstrip() == "› hello there"
		# Markdown renders like the replies: no raw markers, list items as bullets
		lines = [line.rstrip() for line in rich.render().plain.splitlines()]
		assert lines[0] == "› check this first:", lines
		assert "**" not in rich.render().plain and "- one" not in rich.render().plain, lines
		assert any("•" in line and "one" in line for line in lines), lines
		bold = [s for s in rich.render().spans if "bold" in str(s.style)]
		assert any("this" in rich.render().plain[s.start:s.end] for s in bold), bold


def test_user_messages_render_markdown():
	asyncio.run(_user_markdown_body())


def test_user_markdown_wraps_long_tokens():
	# a long URL folds onto the next row instead of losing its tail to an ellipsis
	from secator.tui.render import flatten_renderable, user_markdown
	url = "https://example.com/ABCDEFGHIJ"
	text, rows = flatten_renderable(user_markdown(url), 20)
	assert rows == 2
	assert "…" not in text.plain
	assert "".join(line[2:].rstrip() for line in text.plain.splitlines()) == url


def test_user_messages_not_parsed_as_markup():
	# Markdown applies (``__x__`` is bold, as in replies) but Rich markup never does
	async def feed(app, text):
		app._echo_user(text)
	_assert_literal(_show(feed, [t for t in TEXTS if t != CODE]))


async def _choice_echo_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		app._echo_user("> **scan** example.com  —  2026-01-02 10:00", markdown=False)
		await pilot.pause(0.05)
		(row,) = app._convo().query(".user")
		# a picked choice is a label: shown as it reads, never as a quote or bold Markdown
		assert row.render().plain.rstrip() == "› > **scan** example.com  —  2026-01-02 10:00"


def test_picked_choices_echo_as_plain_text():
	asyncio.run(_choice_echo_body())
