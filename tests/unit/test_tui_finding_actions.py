"""AI finding-action rows: the finding's own one-line rendering, marked with a diff glyph ('+' added,
'~' changed), then what changed, the same live and on a replayed session."""
import asyncio
import json

import pytest

pytest.importorskip("textual")

from secator.ai.prompts import format_tool_result  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.ai.tools.verdicts import FINDING_ACTIONS  # noqa: E402
from secator.tui.widgets import ActionPanel, ToolCallPanel, action_mark  # noqa: E402

VULN = {
	"_type": "vulnerability", "_uuid": "v-1", "name": "Acme RCE", "severity": "critical",
	"matched_at": "https://example.com/app", "status": "", "_context": {}}


def _ai(at, content="", **extra_data):
	return {"_type": "ai", "ai_type": at, "content": content, "extra_data": extra_data}


def _row(panel):
	return panel.query_one(".runner-head").render().plain


async def _live(items, width=160):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(width, 40)) as pilot:
		await pilot.pause(0.05)
		for item in items:
			await app._render(item)
		await pilot.pause(0.1)
		panels = list(app.query(ActionPanel))
		return [(_row(p), p) for p in panels]


def test_added_row_is_the_finding_line():
	url = {"_type": "url", "url": "https://example.com/login", "status_code": 200, "_context": {}}
	(row, panel), = asyncio.run(_live([_ai("add_finding", "x", finding=url)]))
	assert row.startswith("+ ") and "https://example.com/login" in row and "Added" not in row, row
	assert panel.mark == "+" and not panel.expandable and "▶" not in row


def test_update_shows_old_to_new():
	after = {**VULN, "severity": "high"}
	item = _ai("update_finding", "Updated finding v-1 (severity).", finding=after, previous={"severity": "critical"})
	(row, panel), = asyncio.run(_live([item]))
	assert row.startswith("~ 🚨 [Acme RCE] [high] https://example.com/app"), row
	assert row.rstrip().endswith("· severity: critical → high"), row
	assert "Updated" not in row


def test_update_without_its_previous_values_shows_the_finding():
	after = {**VULN, "severity": "high"}
	(row, _), = asyncio.run(_live([_ai("update_finding", "Updated finding v-1 (severity).", finding=after)]))
	assert row.startswith("~ 🚨 [Acme RCE] [high]") and "·" not in row, row


def test_mark_exploited_shows_the_status_and_expands_to_the_poc():
	after = {**VULN, "status": "EXPLOITED", "poc": "curl https://example.com/app"}
	attempt = {"_type": "exploit_attempt", "poc": "curl https://example.com/app", "reason": ""}
	(row, panel), = asyncio.run(_live([_ai("mark_vuln_exploited", "Marked", finding=after, attempt=attempt,
	                                      previous_status="", status="EXPLOITED")]))
	assert row.startswith("~ 🚨 [Acme RCE] [critical]") and "· status → EXPLOITED" in row and "▶" in row, row
	assert "Exploited" not in row and panel.expandable


def test_mark_false_positive_shows_old_status():
	after = {**VULN, "status": "FALSE_POSITIVE", "is_false_positive": True}
	(row, panel), = asyncio.run(_live([_ai("mark_vuln_false_positive", "Marked", finding=after,
	                                      previous_status="EXPLOIT FAILED", status="FALSE_POSITIVE",
	                                      reason="not reachable")]))
	assert "· status: EXPLOIT FAILED → FALSE_POSITIVE" in row and panel.expandable, row
	assert any("reason: not reachable" in str(d.content) for d in panel.details)


def test_status_after_comes_from_the_item():
	# a failure after a success: the tool says the vuln stays EXPLOITED, the row does not re-derive it
	after = {**VULN, "status": "EXPLOITED"}
	(row, _), = asyncio.run(_live([_ai("mark_vuln_exploit_failed", "Recorded", finding=after,
	                                  previous_status="EXPLOITED", status="EXPLOITED")]))
	assert "· status → EXPLOITED" in row, row


def test_exploit_in_progress_shows_exploiting():
	(row, _), = asyncio.run(_live([_ai("mark_vuln_exploit_in_progress", "Exploiting", finding=VULN,
	                                  previous_status="", status="EXPLOITING")]))
	assert "· status → EXPLOITING" in row, row


def test_add_vuln_poc_row():
	after = {**VULN, "poc": "id\nuid=0(root)"}
	(row, panel), = asyncio.run(_live([_ai("add_vuln_poc", "Recorded", finding=after)]))
	# a PoC is an addition -> '+', like add_finding (the diff palette: + added, ~ changed, - removed)
	assert row.startswith("+ 🚨 [Acme RCE]") and "· PoC added" in row and panel.expandable, row


def test_long_row_is_ellipsised_and_keeps_its_change():
	after = {**VULN, "name": "Acme " + "very long name " * 3, "matched_at": "https://example.com/" + "a" * 120,
	         "status": "EXPLOITED"}
	(row, panel), = asyncio.run(_live([_ai("mark_vuln_exploited", "Marked", finding=after)], width=100))
	assert "\n" not in row.rstrip() and "…" in row and "· status → EXPLOITED" in row, row
	assert panel.expandable   # the whole finding is in the body


def _tc(call_id, name, args):
	return {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def _tool(call_id, name, results):
	return {"role": "tool", "tool_call_id": call_id, "name": name,
	        "content": format_tool_result(name, "success", len(results), results)}


async def _replay(messages, events=()):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(160, 40)) as pilot:
		await pilot.pause(0.05)
		await app._replay_history(messages, events=list(events))
		await pilot.pause(0.1)
		return [_row(p) for p in app.query(ActionPanel)], len(app.query(ToolCallPanel))


_URL = {"_type": "url", "url": "https://example.com/login", "status_code": 200}
_MESSAGES = [
	{"role": "user", "content": "go"},
	{"role": "assistant", "content": "", "tool_calls": [
		_tc("c1", "add_finding", {"_type": "url", "fields": {"url": "https://example.com/login"}}),
		_tc("c2", "mark_vuln_exploited", {"_uuid": "v-1", "poc": "curl https://example.com/app"}),
		_tc("c3", "add_finding", {"_type": "url", "fields": {}})]},
	_tool("c1", "add_finding", [_URL]),
	_tool("c2", "mark_vuln_exploited", [{"_type": "exploit_attempt", "vuln_name": "Acme RCE"}]),
	{"role": "tool", "tool_call_id": "c3", "name": "add_finding", "content": json.dumps({"error": "bad"})},
]


def _event(call_id, at, **extra_data):
	return {**_ai(at, "x", **extra_data), "at": 1, "_context": {"tool_call_id": call_id}}


def test_replay_renders_the_saved_action_items_like_live():
	events = [
		_event("c1", "add_finding", finding=_URL),
		_event("c2", "mark_vuln_exploited", finding={**VULN, "status": "EXPLOITED", "poc": "curl"},
		       previous_status="", status="EXPLOITED"),
		{"_type": "warning", "message": "retrying", "at": 1}]
	rows, cards = asyncio.run(_replay(_MESSAGES, events))
	assert len(rows) == 2 and cards == 1, rows   # the rejected call keeps its tool card
	assert rows[0].startswith("+ ") and "https://example.com/login" in rows[0], rows
	assert "· status → EXPLOITED" in rows[1] and "▶" in rows[1], rows


def test_replay_of_an_older_session_keeps_the_tool_cards():
	rows, cards = asyncio.run(_replay(_MESSAGES))
	assert rows == [] and cards == 3


def test_action_mark_is_a_diff_glyph():
	assert action_mark("add_finding") == "+"
	assert action_mark("add_vuln_poc") == "+"          # a PoC is an addition, not a change
	changed = set(FINDING_ACTIONS) - {"add_finding", "add_vuln_poc"}
	assert all(action_mark(tool) == "~" for tool in changed)   # an update or a verdict changes a finding in place
	assert set(ActionPanel.MARKS) == {"+", "~"}
