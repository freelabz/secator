"""The background jobs panel of the ai TUI: the children running RIGHT NOW (background jobs and
subagents), fed by the item lifecycle registry — not scraped from the conversation widgets — so a
background-by-default child that draws no card inline is still listed.

Guards: running items are listed, finished ones are not, only direct children (a subagent's own
jobs stay out of the parent panel), a background job and its later card share one row (correlated by
tool_call_id), and selecting a subagent row opens its transcript via the existing subview.
"""
import asyncio

import pytest

pytest.importorskip("textual")

from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.app import PendingAsk  # noqa: E402
from secator.tui.widgets import RunningStrip  # noqa: E402


def _run(coro):
	asyncio.run(coro)


def _bg(job_id, status, tool, desc, tool_call_id="c1"):
	"""A background-job lifecycle item (emitted on start and on each status change)."""
	return {"_type": "ai", "ai_type": "background_job", "content": f"job {job_id}",
	        "extra_data": {"job_id": job_id, "status": status, "tool": tool, "description": desc},
	        "_context": {"tool_call_id": tool_call_id, "session_id": "root"}}


def _subagent_card(sid, desc, tool_call_id="c1"):
	"""The subagent spawn card shown in the parent conversation (ai_type=task + subagent marker)."""
	return {"_type": "ai", "ai_type": "task", "content": "ai",
	        "extra_data": {"subagent": desc, "subagent_session_id": sid, "runner_id": "r-" + sid,
	                       "description": desc},
	        "_context": {"tool_call_id": tool_call_id, "session_id": "root"}}


def _handback(sid, tool_call_id="c1"):
	"""The parent-side handback that ends a subagent (ai_type=response + its session id)."""
	return {"_type": "ai", "ai_type": "response", "content": "done: confirmed",
	        "extra_data": {"subagent_session_id": sid, "usage": {}},
	        "_context": {"tool_call_id": tool_call_id, "session_id": "root"}}


def _task_card(desc, runner_id, tool_call_id):
	"""A plain (non-subagent) runner card for a dispatched task."""
	return {"_type": "ai", "ai_type": "task", "content": "nmap",
	        "extra_data": {"description": desc, "runner_id": runner_id, "config_name": "nmap"},
	        "_context": {"tool_call_id": tool_call_id, "session_id": "root"}}


def _keys(app):
	return set(app._run_registry)


def _kinds(app):
	return {it.kind for it in app._run_registry.values()}


async def _registry_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# nothing runs: empty registry, no running count on the status line
		app._tick_running()
		assert app._running_snapshot() == []
		assert app._running_count == 0

		# a background SUBAGENT starts: its job-start record lists it (provisional kind), then its
		# spawn card (same tool_call_id) enriches the SAME row with kind=subagent + the child session
		await app._render(_bg("bg-1", "running", "run_subagent", "Exploit apache", "c1"))
		assert _keys(app) == {"c1"}
		await app._render(_subagent_card("sub-apache", "Exploit apache", "c1"))
		assert _keys(app) == {"c1"}, "the job and its card must share one row (not two)"
		item = app._run_registry["c1"]
		assert item.kind == "subagent" and item.sid == "sub-apache"
		assert item.label == "Exploit apache"

		# a second, plain background TASK runs in parallel (distinct tool_call_id)
		await app._render(_bg("bg-2", "running", "run_task", "Port scan", "c2"))
		await app._render(_task_card("Port scan", "r-nmap", "c2"))
		assert _keys(app) == {"c1", "c2"}
		assert app._run_registry["c2"].kind == "task" and app._run_registry["c2"].panel is not None

		# both rows now, oldest first; the status line counts them
		app._tick_running()
		await pilot.pause(0.05)
		assert app._running_count == 2 and "2 running" in app._status_line().plain
		snap = app._running_snapshot()
		assert [it.key for it in snap] == ["c1", "c2"]

		# the subagent hands back -> its row leaves the panel (RUNNING ONLY: no finished items)
		await app._render(_handback("sub-apache", "c1"))
		assert _keys(app) == {"c2"}, "a finished subagent must drop out of the panel"

		# the background task reports done -> it leaves too; the count is hidden at 0
		await app._render(_bg("bg-2", "done", "run_task", "Port scan", "c2"))
		assert _keys(app) == set()
		app._tick_running()
		await pilot.pause(0.05)
		assert app._running_count == 0 and "running" not in app._status_line().plain


def test_running_registry_lifecycle():
	_run(_registry_body())


async def _direct_children_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# a direct background subagent
		await app._render(_bg("bg-1", "running", "run_subagent", "Exploit apache", "c1"))
		# the subagent's OWN background job + card (carry its session as `subagent` in context):
		# these feed the subagent's subview, and must NOT appear in the parent panel
		grandchild_bg = _bg("bg-1", "running", "run_task", "subagent's own scan", "c9")
		grandchild_bg["_context"] = {"tool_call_id": "c9", "session_id": "sub-apache", "subagent": True}
		await app._render(grandchild_bg)
		grandchild_card = _task_card("subagent's own scan", "r-x", "c9")
		grandchild_card["_context"] = {"tool_call_id": "c9", "session_id": "sub-apache", "subagent": True}
		await app._render(grandchild_card)
		assert _keys(app) == {"c1"}, "only direct children belong in the panel, not a subagent's own jobs"


def test_running_strip_direct_children_only():
	_run(_direct_children_body())


async def _no_tool_call_id_body():
	"""A record that carried no tool_call_id must not double-list a subagent: the spawn card
	(keyed by its session) is the sole entry. A non-subagent job without an id still lists (keyed
	by its job id)."""
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# subagent with NO tool_call_id on either record
		bg = _bg("bg-1", "running", "run_subagent", "Exploit apache", tool_call_id="")
		bg["_context"] = {"session_id": "root"}
		await app._render(bg)
		card = _subagent_card("sub-apache", "Exploit apache", tool_call_id="")
		card["_context"] = {"session_id": "root"}
		await app._render(card)
		subs = [it for it in app._run_registry.values() if it.kind == "subagent"]
		assert len(subs) == 1 and subs[0].sid == "sub-apache", "a subagent must list once, keyed by its session"
		# a non-subagent background job with no id still shows (keyed by its job id)
		bg2 = _bg("bg-2", "running", "run_task", "Port scan", tool_call_id="")
		bg2["_context"] = {"session_id": "root"}
		await app._render(bg2)
		assert "bg-2" in app._run_registry and app._run_registry["bg-2"].kind == "task"


def test_running_strip_handles_missing_tool_call_id():
	_run(_no_tool_call_id_body())


async def _drill_in_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		strip = app.query_one("#running-strip", RunningStrip)
		panel = app.query_one("#jobs-panel")
		await app._render(_bg("bg-1", "running", "run_subagent", "Exploit apache", "c1"))
		await app._render(_subagent_card("sub-apache", "Exploit apache", "c1"))
		app._tick_running()
		await pilot.pause(0.05)
		assert not panel.display   # the panel opens on demand only

		# ctrl+r opens the panel and focuses its list for keyboard navigation
		app.action_focus_running()
		await pilot.pause(0.05)
		assert panel.display and strip.has_focus
		assert strip.highlighted == 0

		# selecting the subagent row opens its transcript via the existing subview + back bar
		app._running_open("c1")
		await pilot.pause(0.05)
		assert app._subviews["sub-apache"].display
		assert app.query_one("#backbar").display
		assert not app.query_one("#input-box").display   # read-only drill-in
		assert not panel.display   # opening a row closes the panel

		# back to the conversation restores the input; the subagent still counts as running
		app._show_main()
		app._tick_running()
		await pilot.pause(0.05)
		assert app._running_count == 1
		assert app.query_one("#input-box").display


def test_running_strip_subagent_drill_in():
	_run(_drill_in_body())


async def _focus_back_to_choice_body():
	"""Leaving the panel hands focus to the active composer control: the choice list when one
	occupies the input slot (not the hidden text input), else the text input."""
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render(_bg("bg-1", "running", "run_subagent", "Exploit apache", "c1"))
		await app._render(_subagent_card("sub-apache", "Exploit apache", "c1"))
		app._tick_running()
		await pilot.pause(0.05)
		# a choice prompt takes the composer slot (the input box is hidden while it is up)
		app._show_prompt("Pick one", PendingAsk(None, {}, ["a", "b"], "choice"), multiple=False)
		await pilot.pause(0.1)
		assert app.query_one("#choice-host").display and not app.query_one("#input-box").display
		app.action_focus_running()
		await pilot.pause(0.05)
		assert app.query_one("#running-strip", RunningStrip).has_focus
		# Esc from the panel list returns focus to the choice list, not the hidden text input
		app._focus_input()
		await pilot.pause(0.1)
		assert app._active_choice is not None
		assert app.query_one("#choice-host").has_focus_within


def test_running_strip_focus_returns_to_active_composer():
	_run(_focus_back_to_choice_body())


async def _row_text_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render(_bg("bg-1", "running", "run_subagent", "Exploit apache", "c1"))
		await app._render(_subagent_card("sub-apache", "Exploit apache", "c1"))
		await app._render(_bg("bg-2", "running", "run_task", "Port scan", "c2"))
		sub = app._run_registry["c1"]
		task = app._run_registry["c2"]
		sub_text = app._running_row_text(sub).plain
		task_text = app._running_row_text(task).plain
		# the type is shown and is visually distinct (subagent glyph ◆ vs job glyph ▸)
		assert "subagent ·" in sub_text and "◆" in sub_text and "Exploit apache" in sub_text
		assert "task ·" in task_text and "▸" in task_text and "Port scan" in task_text
		# both carry a ticking elapsed ("…s")
		assert sub_text.rstrip().endswith("s") and task_text.rstrip().endswith("s")


def test_running_row_text():
	_run(_row_text_body())
