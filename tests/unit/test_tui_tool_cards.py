"""Live TUI cards for tools without a dedicated renderer.

``web_search`` and ``fetch_url`` yield their own ``Ai`` display item (``ai_type`` = the tool
name). The live view had a branch only for runner and finding tools, so these items reached
the TUI and were dropped: the call left no trace until a resume replayed it. They now render
as the same finished tool card the replay uses, titled by the summary of their console card
(what ran and what came back) and expanding to what the tool returned. External tools (loaded from a tools dir) only
yield their results, so the pipeline yields that display item for them.
"""
import asyncio
import io
from unittest.mock import patch

import pytest
import requests
import urllib3

pytest.importorskip("textual")

from secator.ai.actions import ActionContext  # noqa: E402
from secator.ai.tools.base import Call  # noqa: E402
from secator.ai.tools.pipeline import dispatch  # noqa: E402
from secator.output_types import Ai  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.widgets import ToolCallPanel  # noqa: E402

HITS = [{"_type": "url", "url": "https://example.com/poc", "title": "PoC"}]
PAGE = {
	"url": "https://example.com/", "status": 200, "title": "Example Domain",
	"content_type": "text/html", "text": "Example Domain\nThis domain is for use in examples.", "truncated": False,
}


def _page_response():
	"""The HTTP response of PAGE, as the fetch helper returns it."""
	html = "<html><head><title>Example Domain</title></head><body><p>This domain is for use in examples.</p></body></html>"
	resp = requests.Response()
	resp.status_code, resp.url, resp.encoding = PAGE["status"], PAGE["url"], "utf-8"
	resp.headers["Content-Type"] = PAGE["content_type"]
	resp.raw = urllib3.HTTPResponse(body=io.BytesIO(html.encode()), preload_content=False)
	return resp


def _tool_items(name, **args):
	"""The items a real tool call yields, through the pipeline's dispatch."""
	call = Call(name, args, id=f"call-{name}")
	ctx = ActionContext(targets=["example.com"], model="m")
	with patch("secator.ai.tools.search.web_search", return_value=(HITS, "duckduckgo")):
		with patch("secator.ai.tools.web.fetch", return_value=_page_response()):
			return list(dispatch(call, ctx))


async def _render(items):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		for item in items:
			await app._render(item)
		await pilot.pause(0.05)
		return [(p.tool_name, p.rname, p.done, p._args, p._result_text) for p in app.query(ToolCallPanel)]


def test_web_search_call_renders_a_tool_card():
	items = _tool_items("web_search", query="example cve poc", mode="exploit")
	assert any(isinstance(i, Ai) and i.ai_type == "web_search" for i in items)
	cards = asyncio.run(_render(items))
	assert cards == [
		("web_search", "example cve poc · 1 results via duckduckgo", True, {}, "PoC · https://example.com/poc")]


def test_fetch_url_call_renders_a_tool_card():
	items = _tool_items("fetch_url", url="https://example.com/")
	cards = asyncio.run(_render(items))
	assert cards == [("fetch_url", "https://example.com/", True, {},
	                  "200 Example Domain\n\nExample Domain\nThis domain is for use in examples.")]


async def _verb_row_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 40)) as pilot:
		card = ToolCallPanel("fetch_url", {"url": "https://example.com/a", "max_chars": 500}, "page text")
		card.done = False
		assert card._desc() == "Fetching web page · https://example.com/a"
		await app._convo().mount(card)
		await pilot.pause(0.05)
		head = card._header()
		assert head.plain.startswith("✓ Fetched web page · https://example.com/a") and "(tool" not in head.plain
		assert card._args == {"max_chars": 500}
		assert any(getattr(span.style, "link", None) == "https://example.com/a" for span in head.spans)


def test_fetch_url_card_reads_as_a_verb_row():
	asyncio.run(_verb_row_body())


def test_plan_renders_a_tool_card():
	# update_plan's item is a `plan`, not the tool's name: it used to leave no trace in the live view.
	steps = [{"text": "Map hosts", "status": "done"}, {"text": "Probe web", "status": "in_progress"}]
	items = _tool_items("update_plan", items=steps)
	cards = asyncio.run(_render(items))
	assert cards == [("plan", "Probe web · 1/2 done", True, {}, "✓ Map hosts\n◐ Probe web")]


def test_list_runners_and_note_render_tool_cards():
	items = [
		Ai(content="task history", ai_type="list_runners", extra_data={
			"runners": [{"name": "nmap", "status": "SUCCESS"}], "count": 1}),
		Ai(content="Note added to vulnerability XSS", ai_type="add_note", extra_data={"body": "Reflected in q"}),
	]
	assert asyncio.run(_render(items)) == [
		("list_runners", "task history · 1 found", True, {}, "nmap · SUCCESS"),
		("add_note", "Note added to vulnerability XSS", True, {}, "Reflected in q")]


def test_runner_history_card_tells_runs_apart():
	# Two runs of one task with the same status: their targets, start time and run id tell them apart.
	# A start time with an explicit offset is shown converted to UTC.
	runs = [
		{"name": "nmap", "status": "SUCCESS", "targets": ["a.example.com"], "start_time": 1767225600.0,
		 "elapsed_human": "12s", "run_id": "r1"},
		{"name": "nmap", "status": "SUCCESS", "targets": ["b.example.com", "c.example.com"],
		 "start_time": "2026-01-02T10:30:00+02:00", "run_id": "r2"},
	]
	items = [Ai(content="task history", ai_type="list_runners", extra_data={"runners": runs, "count": 2})]
	assert asyncio.run(_render(items))[0][4] == (
		"nmap · SUCCESS · a.example.com · 2026-01-01 00:00 UTC · 12s · r1\n"
		"nmap · SUCCESS · b.example.com, c.example.com · 2026-01-02 08:30 UTC · r2")


def test_note_body_shaped_like_an_error_result_is_not_a_failure():
	# A saved note whose body is a JSON object with an `error` key is the note's text, not a failed call.
	body = '{"error": "observed response"}'
	items = [Ai(content="Note added to vulnerability XSS", ai_type="add_note", extra_data={"body": body})]

	async def render():
		app = AITUI(None, session="ai", mode="chat")
		async with app.run_test(size=(120, 40)) as pilot:
			await pilot.pause(0.05)
			await app._render(items[0])
			await pilot.pause(0.05)
			return [(p.failed, p._result_text) for p in app.query(ToolCallPanel)]
	assert asyncio.run(render()) == [(False, body)]


def test_items_tagged_with_another_tool_call_stay_hidden():
	# A subagent's own loop items carry the call that spawned it (run_subagent); their
	# ai_type is not that tool's name, so they must not become tool cards.
	spawn_call = {"tool_call_id": "call-sub", "tool_call_name": "run_subagent"}
	internal = Ai(content="", ai_type="turn_completed", _context=spawn_call)
	untagged = Ai(content="", ai_type="chat_compacted")
	assert asyncio.run(_render([internal, untagged])) == []


_EXTERNAL_TOOL = '''
from secator.ai.tools.base import BaseTool
from secator.output_types import Info


class EchoTool(BaseTool):
	name = "echo_tool"
	schema = {"type": "function", "function": {"name": "echo_tool", "description": "Echo a message.",
		"parameters": {"type": "object", "properties": {"msg": {"type": "string"}}}}}

	def run(self, action, ctx):
		yield Info(message="echo: " + action.get("msg", ""))
'''


@pytest.fixture
def echo_tool(tmp_path, monkeypatch):
	"""Load a tiny external tool from a temp tools dir, removed again afterwards."""
	import sys
	from secator import loader
	from secator.ai.tools import base

	def reset():
		loader.discover_ai_tools.cache_clear()
		for tool in [t for t in base.TOOLS if t.external]:
			base.TOOLS.remove(tool)
			del base.TOOLS_BY_NAME[tool.name], base.TOOLS_BY_ACTION[tool.action], base.TOOL_SCHEMAS[tool.name]
		for key in [k for k in sys.modules if k.startswith("secator.ai.tools_ext.")]:
			del sys.modules[key]

	(tmp_path / "echo_tool.py").write_text(_EXTERNAL_TOOL)
	monkeypatch.setenv("SECATOR_AI_TOOLS_DIRS", str(tmp_path))
	reset()
	assert "echo_tool" in loader.discover_ai_tools()
	yield
	reset()


def test_external_tool_call_renders_a_tool_card(echo_tool):
	items = list(dispatch(Call("echo_tool", {"msg": "hi"}, id="c1"), ActionContext(targets=["example.com"], model="m")))
	ai = [i for i in items if isinstance(i, Ai)]
	assert len(ai) == 1 and ai[0].ai_type == "echo_tool"
	assert ai[0]._context["tool_call_id"] == "c1" and ai[0]._context["tool_call_name"] == "echo_tool"
	cards = asyncio.run(_render(items))
	assert cards == [("echo_tool", "msg=hi", True, {"msg": "hi"}, "msg=hi")]


def test_external_tool_call_with_description_is_titled_by_it(echo_tool):
	call = Call("echo_tool", {"msg": "hi", "description": "Say hi"}, id="c1")
	cards = asyncio.run(_render(list(dispatch(call, ActionContext(targets=[], model="m")))))
	assert len(cards) == 1 and cards[0][0] == "echo_tool" and cards[0][1] == "Say hi"


def test_external_tool_call_replays_as_one_tool_card(echo_tool):
	messages = [
		{"role": "user", "content": "echo hi"},
		{"role": "assistant", "content": "", "tool_calls": [
			{"id": "c1", "function": {"name": "echo_tool", "arguments": '{"msg": "hi"}'}}]},
		{"role": "tool", "tool_call_id": "c1", "content": "echo: hi"},
	]

	async def replay():
		app = AITUI(None, session="ai", mode="chat")
		async with app.run_test(size=(120, 40)) as pilot:
			await pilot.pause(0.05)
			await app._replay_history(messages)
			await pilot.pause(0.05)
			return [(p.tool_name, p._args) for p in app.query(ToolCallPanel)]

	assert asyncio.run(replay()) == [("echo_tool", {"msg": "hi"})]


def test_external_tool_named_like_an_ai_item_type_is_refused(echo_tool):
	from secator.ai.tools import register_ai_tool
	from secator.ai.tools.base import BaseTool

	class Stopped(BaseTool):
		name = "stopped"
		schema = {"type": "function", "function": {"name": "stopped"}}

		def run(self, action, ctx):
			yield from ()

	assert register_ai_tool(Stopped) is None
