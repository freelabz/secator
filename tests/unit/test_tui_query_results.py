"""A query card shows the results of its query.

The results of ``query_workspace`` go to the model only (they are copies of stored findings, hidden from clients):
the card showed the query and the number of results, and nothing more when opened. Its ``tool_result`` carries the
results the model got: the card now renders them as the console prints findings, live and on resume, with the
sensitive-data placeholders of the model-facing text shown as their values.
"""
import asyncio
import json
from types import SimpleNamespace

import pytest

pytest.importorskip("textual")

from secator.ai.actions import ActionContext  # noqa: E402
from secator.ai.encryption import SensitiveDataEncryptor  # noqa: E402
from secator.ai.prompts import format_tool_result  # noqa: E402
from secator.ai.tools.pipeline import execute  # noqa: E402
from secator.output_types import Ai, Port, Url, Vulnerability  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.render import finding_text  # noqa: E402
from secator.tui.widgets import RunnerPanel, ToolCallPanel  # noqa: E402

CALL = {"query": {}, "description": "All findings"}


def _findings():
	"""A vulnerability, a port and a url, as fresh objects: a query marks the context of what it reads."""
	return [
		Vulnerability(name="SQL injection", matched_at="http://app.example.com/login", severity="high", _source="nuclei"),
		Port(port=22, ip="10.0.0.1", host="app.example.com", _source="naabu"),
		Url(url="http://app.example.com/admin", status_code=200, _source="httpx"),
	]


def _query(encryptor):
	"""The items of a real query_workspace call over the findings, and its model-facing result."""
	ctx = ActionContext(targets=["app.example.com"], model="m", encryptor=encryptor, tools={"query_workspace"})
	ctx.results = _findings()
	tool_call = SimpleNamespace(id="c1", function=SimpleNamespace(name="query_workspace", arguments=json.dumps(CALL)))
	items, run = [], execute([tool_call], ctx)
	while True:
		try:
			items.append(next(run))
		except StopIteration as stop:
			return items, stop.value.results[0].content


def _saved(content):
	"""The saved history of the query call with its model-facing result ``content``."""
	return [
		{"role": "assistant", "content": "", "tool_calls": [
			{"id": "c1", "type": "function", "function": {"name": "query_workspace", "arguments": json.dumps(CALL)}}]},
		{"role": "tool", "tool_call_id": "c1", "name": "query_workspace", "content": content},
	]


def _expected():
	"""The findings as the console prints them."""
	return [finding_text(f, f.toDict()).plain for f in _findings()]


async def _card_lines(render, panel_type):
	"""The lines of the first card of ``panel_type`` once ``render`` drew the conversation."""
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(160, 40)) as pilot:
		await pilot.pause(0.05)
		await render(app)
		await pilot.pause(0.05)
		card = next(p for p in app.query(panel_type) if p.kind == "query")
		card.set_collapsed(False)
		await pilot.pause(0.05)
		return card.result_count, [line for s in card.query(".runner-out Static") for line in str(s.render()).splitlines()]


def test_live_query_card_shows_its_results_decrypted():
	encryptor = SensitiveDataEncryptor()
	items, content = _query(encryptor)
	assert "app.example.com" not in content   # the model reads placeholders
	assert not any(isinstance(i, dict) for i in items)   # the results themselves never reach a client

	async def render(app):
		app.tui_set_decrypt(encryptor.decrypt)
		for item in items:
			await app._render(item)
	count, lines = asyncio.run(_card_lines(render, RunnerPanel))
	assert count == 3
	assert lines == _expected()


def test_replayed_query_card_shows_its_results_decrypted():
	encryptor = SensitiveDataEncryptor()
	_, content = _query(encryptor)

	def replay(app):
		return app._replay_history(_saved(content), encryptor.decrypt)
	count, lines = asyncio.run(_card_lines(replay, ToolCallPanel))
	assert count == 3
	assert lines == _expected()


def test_query_card_counts_results_the_model_did_not_get_and_shows_other_items_as_json():
	# The model gets the first results of a long list (2 here, AI_MAX_RESULTS in a run); a row that is no finding
	# (e.g. one without a type) shows as JSON.
	items = [_findings()[0].toDict(), {"host": "app.example.com", "count": 3}] + [{}] * 148
	content = format_tool_result("query_workspace", "success", len(items), items, max_items=2)
	content = f"<workspace_data>\n{content}\n</workspace_data>"

	async def render(app):
		await app._render(Ai(content="{}", ai_type="query", extra_data={"results": 2}, _context={"tool_call_id": "c1"}))
		await app._render(Ai(content="[query_workspace] 2 result(s)", ai_type="tool_result", message={
			"role": "tool", "tool_call_id": "c1", "name": "query_workspace", "content": content}))
	_, lines = asyncio.run(_card_lines(render, RunnerPanel))
	assert lines == [_expected()[0], '{"host": "app.example.com", "count": 3}', "+148 more"]


def test_query_card_shows_the_results_before_a_cut():
	# A result cut to fit the model's context, or a saved message, is no longer valid JSON.
	content = format_tool_result("query_workspace", "success", 3, [f.toDict() for f in _findings()])
	content = content[:content.index('{"url":') + 20] + "\n\n[TRUNCATED]"
	_, lines = asyncio.run(_card_lines(lambda app: app._replay_history(_saved(content)), ToolCallPanel))
	assert lines == _expected()[:2] + ["+1 more"]


def test_query_card_counts_the_results_when_the_first_one_is_cut():
	content = format_tool_result("query_workspace", "success", 3, [f.toDict() for f in _findings()])
	content = content[:content.index('"results":[') + 20] + "\n\n[TRUNCATED]"
	_, lines = asyncio.run(_card_lines(lambda app: app._replay_history(_saved(content)), ToolCallPanel))
	assert lines == ["+3 more"]


def test_query_card_restores_values_after_decoding_each_result():
	# A restored value may hold a quote or a backslash: it is put back in the decoded item, not in the JSON text.
	value = 'ab"cd\\ef'
	content = format_tool_result("query_workspace", "success", 2, [{"secret": "[SECRET:0123456789ab]"}, {"n": 1}])

	def decrypt(text):
		return text.replace("[SECRET:0123456789ab]", value)
	for render, panel in (
		(lambda app: app._replay_history(_saved(content), decrypt), ToolCallPanel),
		(lambda app: _live(app, content, decrypt), RunnerPanel),
	):
		_, lines = asyncio.run(_card_lines(render, panel))
		assert lines == [json.dumps({"secret": value}), '{"n": 1}']


def test_subagent_query_card_uses_the_subagents_placeholders():
	# A subagent mints placeholders in its own map: its cards restore them with its decrypt, not the parent's.
	content = format_tool_result("query_workspace", "success", 1, [{"host": "[HOST:0123456789ab]"}])

	async def render(app):
		app.tui_set_decrypt(lambda text: text)
		await _live(app, content, lambda text: text.replace("[HOST:0123456789ab]", "new.example.com"), session="child")
	_, lines = asyncio.run(_card_lines(render, RunnerPanel))
	assert lines == ['{"host": "new.example.com"}']


async def _live(app, content, decrypt, session=""):
	"""A query and its result rendered live; ``session`` is the subagent that ran it."""
	ctx = {"tool_call_id": "c1", **({"session_id": session, "subagent": "sub"} if session else {})}
	app.tui_set_decrypt(decrypt, session_id=session or None)
	await app._render(Ai(content="{}", ai_type="query", extra_data={"results": 1}, _context=ctx))
	await app._render(Ai(content="[query_workspace] result(s)", ai_type="tool_result", message={
		"role": "tool", "tool_call_id": "c1", "name": "query_workspace", "content": content}, _context=ctx))


def test_a_note_about_one_query_goes_on_its_card_and_keeps_the_run_folded():
	"""A query's paging note shows on that query's card, not after the run of cards it belongs to."""
	from secator.output_types import Info
	from secator.tui.widgets import RunGroup
	note = "Showing results 0-100 of 159. Re-query with offset=100 for the next page."

	async def check():
		app = AITUI(None, session="ai", mode="chat")
		async with app.run_test(size=(160, 40)) as pilot:
			await pilot.pause(0.05)
			app._parent_source = "ai"   # the note is the ai task's own item, as in a run
			await app._render(Ai(content="{}", ai_type="query", extra_data={"results": 100}, _context={"tool_call_id": "c1"}))
			await app._render(Info(message=note, _source="ai", _context={"tool_call_id": "c1", "content": True}))
			await app._render(Ai(content="{}", ai_type="query", extra_data={"results": 2}, _context={"tool_call_id": "c2"}))
			await app._render(Ai(content="Done.", ai_type="response"))
			await pilot.pause(0.05)
			first = next(p for p in app.query(RunnerPanel) if p.kind == "query")
			first.set_collapsed(False)
			await pilot.pause(0.05)
			in_card = " ".join(str(s.render()) for s in first.query(".runner-out Static"))
			top = [str(w.render()) for w in app._convo().children if not isinstance(w, (RunGroup, RunnerPanel))
			       and hasattr(w, "render")]
			return in_card, top, len(app.query(RunGroup))
	in_card, top, groups = asyncio.run(check())
	assert "Showing results 0-100 of 159" in in_card
	assert not any("Showing results" in line for line in top)
	assert groups == 1   # the two query cards still fold under one "Ran 2 commands" row
