"""Quiet turns in the AI TUI timeline.

The model narrates meaningful steps only, so it often calls a runner with no text. A response
with no text mounts nothing (no blank line), and the runner cards it ran in a row stay live
while the run is open, then fold into one "Ran N commands" row once any other item closes it.
A single card between two narrations stays an ordinary card.
"""
import asyncio

import pytest

pytest.importorskip("textual")

from textual.widgets import Static  # noqa: E402

from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.widgets import RunGroup, RunnerPanel, SelectableStatic  # noqa: E402


def _shell(cmd, rid):
	return {"_type": "ai", "ai_type": "shell", "content": cmd, "extra_data": {"runner_id": rid}}


def _response(text):
	return {"_type": "ai", "ai_type": "response", "content": text, "extra_data": {}}


def _text(widget):
	return str(widget.render())


async def _run(items, check):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		for item in items:
			await app._render(item)
		await pilot.pause(0.05)
		await check(app, pilot)


def test_empty_narration_mounts_nothing():
	async def check(app, pilot):
		before = len(app._convo().children)
		await app._render(_response(""))
		await app._render(_response("  \n"))
		await pilot.pause(0.05)
		assert len(app._convo().children) == before
		assert not app.query(SelectableStatic)

	asyncio.run(_run([], check))


def test_cards_without_narration_fold_once_the_run_closes():
	items = [_response("Probing the host.")]
	for i in range(3):   # a failing command retried: no text between the calls
		items += [_shell(f"curl -s http://x/{i}", f"r{i}"), _response("")]

	async def check(app, pilot):
		cards = list(app.query(RunnerPanel))
		assert len(cards) == 3
		assert not app.query(RunGroup)                     # open: the cards show live
		assert all(card.display for card in cards)
		await app._render(_response("The host only answers on /admin."))
		await pilot.pause(0.05)
		group = app.query_one(RunGroup)
		assert _text(group).startswith("Ran 3 commands")
		assert "▶" in _text(group)
		assert group.cards == cards
		assert not any(card.display for card in cards)     # closed: folded to one row
		convo = app._convo().children
		assert convo.index(group) == convo.index(cards[0]) - 1   # the row sits where the run started
		group.toggle()
		await pilot.pause(0.05)
		assert "▼" in _text(group)
		assert all(card.display for card in cards)
		cards[0].toggle()                                  # each card still expands on its own
		assert not cards[0]._collapsed
		await pilot.click(RunGroup)                        # a click folds it again
		await pilot.pause(0.05)
		assert not any(card.display for card in cards)

	asyncio.run(_run(items, check))


def test_single_card_between_narrations_stays_a_card():
	items = [
		_response("Checking the port."), _shell("nc -z x 22", "r1"), _response(""),
		_response("Port 22 is open."), _shell("ssh -V", "r2"),
		{"_type": "ai", "ai_type": "stopped", "content": "", "extra_data": {}},
	]

	async def check(app, pilot):
		assert not app.query(RunGroup)
		assert all(card.display for card in app.query(RunnerPanel))

	asyncio.run(_run(items, check))


def test_stop_and_user_message_close_the_run():
	items = [_shell("id", "r1"), _shell("uname -a", "r2"),
	         {"_type": "ai", "ai_type": "stopped", "content": "", "extra_data": {}}]

	async def check(app, pilot):
		assert _text(app.query_one(RunGroup)).startswith("Ran 2 commands")
		await app._render(_shell("whoami", "r3"))
		await app._render(_shell("pwd", "r4"))
		app._echo_user("go on")
		await pilot.pause(0.05)
		assert len(app.query(RunGroup)) == 2

	asyncio.run(_run(items, check))


def test_subagent_view_groups_its_own_cards():
	ctx = {"subagent": True, "session_id": "s1"}
	items = [{**_shell(f"cmd {i}", f"r{i}"), "_context": ctx} for i in range(2)]
	items.append({"_type": "ai", "ai_type": "response", "content": "found it", "extra_data": {}, "_context": ctx})

	async def check(app, pilot):
		sv = app._subviews["s1"]
		group = sv.query_one(RunGroup)
		assert _text(group).startswith("Ran 2 commands")
		assert not app._convo().query(RunGroup)
		assert isinstance(sv.children[-1], Static)

	asyncio.run(_run(items, check))
