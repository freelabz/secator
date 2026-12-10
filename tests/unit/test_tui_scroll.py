"""Scrolling a long conversation stays instant.

Page keys scroll the open view without animation, even from the prompt. A running card
scrolled out of view is not repainted by its spinner or by new findings (each repaint of
an off-screen widget makes Textual re-map the whole conversation), and catches up once it
is back in view. Raw command output kept hidden under a card is painted on reveal.
"""
import asyncio

import pytest

pytest.importorskip("textual")

from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.widgets import Head, PromptInput, RunnerPanel  # noqa: E402


def _ai(at, content="", ed=None, ctx=None):
	return {"_type": "ai", "ai_type": at, "content": content, "extra_data": ed or {}, "_context": ctx or {}}


async def _settle(pilot):
	for _ in range(3):
		await pilot.pause()


async def _long_convo(app, pilot, n=40):
	for i in range(n):
		await app._render(_ai("response", f"answer {i}\n\nmore text"))
	await _settle(pilot)


async def _page_keys_body():
	app = AITUI(None)
	async with app.run_test(size=(100, 30)) as pilot:
		convo = app._convo()
		await _long_convo(app, pilot)
		inp = app.query_one("#prompt-input", PromptInput)
		inp.focus()
		bottom = convo.max_scroll_y
		assert convo.scroll_y == bottom
		await pilot.press("pageup")
		assert convo.scroll_y < bottom and convo.scroll_target_y == convo.scroll_y   # moved at once, no animation
		await pilot.press("home")
		assert convo.scroll_y == 0
		await pilot.press("end")
		assert convo.scroll_y == bottom
		# with a typed message, home/end move the cursor instead
		inp.text = "scan example.com"
		await pilot.press("home")
		assert convo.scroll_y == bottom and inp.cursor_location == (0, 0)


def test_page_keys_scroll_the_conversation_instantly():
	asyncio.run(_page_keys_body())


async def _offscreen_card_body():
	app = AITUI(None)
	async with app.run_test(size=(100, 30)) as pilot:
		convo = app._convo()
		await _long_convo(app, pilot)
		await app._render(_ai("task", "httpx", {"description": "Probe", "runner_id": "r1", "targets": ["example.com"]},
		                      {"tool_call_id": "c1"}))
		panel = app.query(RunnerPanel).last()
		head = panel.query_one(".runner-head", Head)
		convo.scroll_home(animate=False)
		await _settle(pilot)
		assert not panel.done and not app.screen.can_view_partial(head)
		painted = []
		original = head.update
		head.update = lambda *a, **kw: (painted.append(a), original(*a, **kw))[1]
		panel._tick_spin()
		panel.add_finding("https://example.com [200]")
		assert painted == [] and panel._head_stale
		convo.scroll_end(animate=False)
		await _settle(pilot)
		panel._tick_spin()
		assert painted and "1" in str(head.render()) and not panel._head_stale


def test_offscreen_running_card_is_not_repainted():
	asyncio.run(_offscreen_card_body())


async def _hidden_raw_body():
	app = AITUI(None)
	async with app.run_test(size=(100, 30)) as pilot:
		await app._render(_ai("task", "httpx", {"description": "Probe", "runner_id": "r1", "targets": ["example.com"]},
		                      {"tool_call_id": "c1"}))
		panel = app.query(RunnerPanel).last()
		panel.set_collapsed(False)
		panel.set_command("httpx -u example.com")
		for i in range(3):
			panel.add_raw(f"https://example.com/{i} [200]")
		await _settle(pilot)
		panel.toggle_raw()
		await _settle(pilot)
		assert "https://example.com/2 [200]" in str(panel._raw_static.render())


def test_hidden_raw_output_is_painted_on_reveal():
	asyncio.run(_hidden_raw_body())


def test_wheel_step():
	assert AITUI(None).scroll_sensitivity_y == 3
