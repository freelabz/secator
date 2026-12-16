"""The ai TUI status line, background jobs panel and context usage view.

The status line shows a pulsing dot, a short verb and the elapsed time, plus the number of background
jobs running; it never recaps the running task nor the model and token counts (those are in the meta
bar). A subagent counts as one job: its own children never reach the parent's status or count. The
context usage view ranks the history by kind of content, largest first.
"""
import asyncio
import json
from types import SimpleNamespace

import pytest

pytest.importorskip("textual")

from secator.tui.ai import AITUI, usage_text  # noqa: E402


def _run(coro):
	asyncio.run(coro)


def _ai(at, content="", ed=None, ctx=None):
	return {"_type": "ai", "ai_type": at, "content": content, "extra_data": ed or {},
	        "_context": {"session_id": "root", **(ctx or {})}}


def _bg(job_id, tool, desc, tool_call_id, ctx=None):
	return _ai("background_job", f"job {job_id}", {"job_id": job_id, "status": "running", "tool": tool,
	           "description": desc}, {"tool_call_id": tool_call_id, **(ctx or {})})


def _subagent_card(sid, desc, tool_call_id):
	return _ai("task", "ai", {"subagent": desc, "subagent_session_id": sid, "runner_id": "r-" + sid,
	           "description": desc, "objective": "Find a way into the admin panel of example.com"},
	           {"tool_call_id": tool_call_id})


async def _status_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(110, 32)) as pilot:
		await pilot.pause(0.05)
		app._set_status("Thinking")
		assert app._status_line().plain == "● Thinking · 0s"
		# a task card of the main conversation does not recap the task on the status line
		await app._render(_ai("task", "nuclei", {"description": "Vulnerability templates", "runner_id": "r1",
		                       "targets": ["https://example.com"]}, {"tool_call_id": "c1"}))
		assert app._status_line().plain == "● Thinking · 0s"
		# background jobs are counted next to the verb, and alone once the turn ends
		await app._render(_bg("bg-1", "run_task", "Port scan", "c2"))
		await app._render(_bg("bg-2", "run_subagent", "Exploit admin", "c3"))
		app._tick_running()
		assert app._status_line().plain == "● Thinking · 0s   2 running"
		app._set_status("", False)
		assert app._status_line().plain == "2 running"
		app._set_status("error: boom", False)
		assert app._status_line().plain.startswith("✖ error: boom")


def test_status_line_shows_a_verb_the_elapsed_time_and_the_running_count():
	_run(_status_body())


def test_tui_status_line_keeps_one_short_verb_per_turn(monkeypatch):
	"""The model call's status carries the model and token counts: the TUI shows a verb instead."""
	from secator.ai import interactivity
	from secator.ai.interactivity import Tui, format_llm_status
	shown = []

	class App:
		def tui_set_status(self, text):
			shown.append(text)

		def tui_set_meta(self, **meta):
			pass

		def tui_ask_user(self, *args, **kwargs):
			return {"answer": "go"}

	monkeypatch.setattr(interactivity, "get_tui", lambda: App())
	frontend = Tui()
	detail = format_llm_status(1200, 200000, {"system": 1000, "user": 200}, model="openai/some-model")
	with frontend.status(detail, "Thinking"):
		pass
	with frontend.status(detail, "Thinking"):
		pass
	assert len(shown) == 2 and shown[0] == shown[1] and shown[0] in Tui.VERBS
	assert not any("some-model" in text or "1.2k" in text for text in shown)
	list(frontend.ask(interactivity.Prompt(kind="stopped", question="next?")))
	assert frontend._verb == ""   # a new turn picks a new verb


def test_subagent_status_never_reaches_the_tui(monkeypatch):
	from secator.ai import interactivity
	from secator.ai.interactivity import Frontend

	class Run:
		subagent = True

	calls = []
	monkeypatch.setattr(interactivity, "get_tui", lambda: object())
	monkeypatch.setattr(interactivity, "maybe_status", lambda *a, **k: calls.append(a))
	frontend = Frontend()
	frontend.run = Run()
	with frontend.status("Thinking", "Thinking"):
		pass
	assert calls == []


async def _jobs_panel_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(110, 32)) as pilot:
		await pilot.pause(0.05)
		await app._render(_bg("bg-1", "run_subagent", "Exploit admin", "c1"))
		await app._render(_subagent_card("sub1", "Exploit admin", "c1"))
		await app._render(_bg("bg-2", "run_task", "Port scan", "c2"))
		await app._render(_ai("task", "naabu", {"description": "Port scan", "runner_id": "r2",
		                       "targets": ["example.com", "192.0.2.10"]}, {"tool_call_id": "c2"}))
		# the subagent's own model call, job and card: its usage adds up on its row, never a job of the parent
		sub = {"subagent": "Exploit admin", "session_id": "sub1"}
		await app._render(_ai("response", "checking", {"tokens": 1200, "cost": 0.0125}, sub))
		await app._render(_bg("bg-9", "run_task", "subagent fuzzing", "c9", sub))
		await app._render(_ai("task", "ffuf", {"description": "subagent fuzzing", "runner_id": "r9"},
		                      {"tool_call_id": "c9", **sub}))
		app._tick_running()
		assert app._running_count == 2
		# a click on the running count opens the panel: one row per job, the subagent with its usage
		await pilot.click("#status")
		await pilot.pause(0.05)
		assert app.query_one("#jobs-panel").display
		rows = [app._running_row_text(item).plain for item in app._running_snapshot()]
		assert len(rows) == 2
		assert "Exploit admin" in rows[0] and "1,200 tokens · $0.0125" in rows[0]
		assert "Find a way into the admin panel" in rows[0]
		assert "Port scan" in rows[1] and "naabu on 2 targets" in rows[1]
		# Esc closes it, ctrl+r opens it again
		await pilot.press("escape")
		await pilot.pause(0.05)
		assert not app.query_one("#jobs-panel").display
		await pilot.press("ctrl+r")
		await pilot.pause(0.05)
		assert app.query_one("#jobs-panel").display


def test_jobs_panel_lists_background_jobs_and_subagents_with_their_usage():
	_run(_jobs_panel_body())


def test_usage_view_ranks_the_categories_and_shows_the_cache_apart():
	usage = {"model": "anthropic/some-model", "window": 108192,
	         "categories": {"system prompt": 5000, "tool results": 20000, "user messages": 1000},
	         "totals": {"ai_tokens": 50000, "ai_cost": 0.5}}
	text = usage_text(usage, {"prompt_tokens": 26000, "cached_tokens": 13000, "cache_write_tokens": 2300},
	                  {"tokens": 1000, "cost": 0.25}, 100).plain
	lines = text.splitlines()
	ranked = [line.split()[0] for line in lines if "━" in line]
	assert ranked == ["tool", "system", "user"]
	assert "26,000 of 100,000 usable tokens (26%)" in text
	assert "20.0%" in text and "cached" not in "\n".join(line for line in lines if "━" in line)
	assert "latest call: 50% of the prompt read from cache · 2,300 written" in text
	assert "51,000 tokens billed" in text and "$0.7500" in text


async def _usage_open_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(110, 32)) as pilot:
		await pilot.pause(0.05)
		app.tui_set_usage_source(lambda: {"model": "m", "window": 108192, "categories": {"system prompt": 10}})
		await pilot.click("#meta-right")
		await pilot.pause(0.05)
		assert app._usage_view().display and not app._convo().display
		assert "system prompt" in str(app.query_one("#usage-body").render())
		await pilot.press("escape")
		await pilot.pause(0.05)
		assert not app._usage_view().display and app._convo().display
		await pilot.press("ctrl+l")
		await pilot.pause(0.05)
		assert app._usage_view().display


def test_usage_view_opens_on_a_click_on_the_context_and_on_its_key():
	_run(_usage_open_body())


def test_tokens_by_category_splits_the_history():
	from secator.ai.history import tokens_by_category
	call = {"id": "c1", "type": "function", "function": {"name": "run_task", "arguments": json.dumps(
		{"name": "httpx", "targets": ["example.com"]})}}
	messages = [
		{"role": "system", "content": "rules " * 50},
		{"role": "user", "content": "scan example.com"},
		{"role": "user", "content": json.dumps({"iteration": 1, "max": 5, "instruction": "go on"})},
		{"role": "assistant", "content": "on it", "tool_calls": [call]},
		{"role": "tool", "tool_call_id": "c1", "content": "[]"},
	]
	out = tokens_by_category(messages, "gpt-4o")
	assert set(out) == {"system prompt", "user messages", "loop instructions", "assistant messages", "tool calls",
	                    "tool results"}
	assert out["tool calls"] > 0 and out["system prompt"] > out["user messages"]


async def _open_subagent_body(keyboard):
	"""A background subagent's spawn card is read with its job's items, after its own items stream in: its
	row must open its view before the card arrives, on a mouse click and on Enter."""
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(110, 32)) as pilot:
		await pilot.pause(0.05)
		await app._render(_bg("bg-1", "run_subagent", "Exploit admin", "c1"))
		sub = {"subagent": "Exploit admin", "session_id": "sub1", "tool_call_id": "c1"}
		await app._render(_ai("prompt", "Find a way into the admin panel of example.com", {}, sub))
		await app._render(_ai("usage", "", {"tokens": 300, "cost": 0.001}, sub))
		await app._render(_ai("response", "checking", {"tokens": 200, "cost": 0.002}, sub))
		assert app._subagent_usage["sub1"]["tokens"] == 500
		await pilot.press("ctrl+r")
		await pilot.pause(0.1)
		if keyboard:
			await pilot.press("enter")
		else:
			await pilot.click("#running-strip", offset=(4, 0))
		await pilot.pause(0.1)
		assert app._subviews["sub1"].display and not app._convo().display
		assert not app.query_one("#jobs-panel").display   # opening a row closes the panel
		await pilot.click("#backbar")
		await pilot.pause(0.05)
		assert app._convo().display and not app._subviews["sub1"].display


@pytest.mark.parametrize("keyboard", [False, True])
def test_jobs_panel_row_opens_the_subagent_view(keyboard):
	_run(_open_subagent_body(keyboard))


async def _empty_panel_escape_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(110, 32)) as pilot:
		await pilot.pause(0.05)
		await pilot.press("ctrl+r")
		await pilot.pause(0.05)
		assert app.query_one("#jobs-panel").display
		await pilot.press("escape")
		await pilot.pause(0.05)
		assert not app.query_one("#jobs-panel").display


def test_escape_closes_the_empty_jobs_panel():
	_run(_empty_panel_escape_body())


def test_permission_prompt_keeps_the_turn_verb(monkeypatch):
	from secator.ai import interactivity
	from secator.ai.interactivity import Prompt, Tui

	class App:
		def tui_set_status(self, text):
			pass

		def tui_set_meta(self, **meta):
			pass

		def tui_ask_user(self, *args, **kwargs):
			return {"answer": "deny"}

	monkeypatch.setattr(interactivity, "get_tui", lambda: App())
	from secator.ai.guardrails.engine import PermissionEngine
	frontend = Tui()
	frontend.run = SimpleNamespace(permission_engine=PermissionEngine(config={}))
	with frontend.status("", "Thinking"):
		pass
	verb = frontend._verb
	list(frontend.ask(Prompt(kind="permission", question="run it?", ptype="subagent")))
	assert frontend._verb == verb


async def _one_full_view_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(110, 32)) as pilot:
		await pilot.pause(0.05)
		await app._render(_bg("bg-2", "run_task", "Port scan", "c2"))
		await app._render(_ai("task", "naabu", {"description": "Port scan", "runner_id": "r2"}, {"tool_call_id": "c2"}))
		app.action_toggle_usage()
		await pilot.pause(0.05)
		# a runner row opens its card in the conversation, leaving the usage view
		app._running_open("c2")
		await pilot.pause(0.05)
		assert app._convo().display and not app._usage_view().display
		# the model view never shows on top of the usage view
		app.action_toggle_usage()
		await app._slash_model_view("/model-view")
		await pilot.pause(0.05)
		assert app._model_view().display and not app._usage_view().display


def test_one_full_view_at_a_time():
	_run(_one_full_view_body())
