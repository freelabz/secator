"""AI finding-action rows: the finding's own one-line rendering, marked with a diff glyph ('+' added,
'~' changed, '-' removed), then what changed, the same live and on a replayed session."""
import asyncio
import json

import pytest

pytest.importorskip("textual")

from secator.ai.prompts import format_tool_result  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.widgets import ActionPanel, MARK_STATUS, action_mark  # noqa: E402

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


def test_update_from_an_older_transcript_names_its_fields():
	after = {**VULN, "severity": "high"}
	(row, _), = asyncio.run(_live([_ai("update_finding", "Updated finding v-1 (severity).", finding=after)]))
	assert row.rstrip().endswith("· severity → high"), row


def test_mark_exploited_shows_the_status_and_expands_to_the_poc():
	after = {**VULN, "status": "EXPLOITED", "poc": "curl https://example.com/app"}
	attempt = {"_type": "exploit_attempt", "poc": "curl https://example.com/app", "reason": ""}
	(row, panel), = asyncio.run(_live([_ai("mark_vuln_exploited", "Marked", finding=after, attempt=attempt,
	                                      previous_status="")]))
	assert row.startswith("~ 🚨 [Acme RCE] [critical]") and "· status → EXPLOITED" in row and "▶" in row, row
	assert "Exploited" not in row and panel.expandable


def test_mark_false_positive_shows_old_status():
	after = {**VULN, "status": "FALSE_POSITIVE", "is_false_positive": True}
	(row, panel), = asyncio.run(_live([_ai("mark_vuln_false_positive", "Marked", finding=after,
	                                      previous_status="EXPLOIT FAILED")]))
	assert "· status: EXPLOIT FAILED → FALSE_POSITIVE" in row, row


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


async def _replay(messages):
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(160, 40)) as pilot:
		await pilot.pause(0.05)
		await app._replay_history(messages)
		await pilot.pause(0.1)
		return [_row(p) for p in app.query(ActionPanel)]


def test_replay_renders_like_live():
	url = {"_type": "url", "url": "https://example.com/login", "status_code": 200}
	attempt = {"_type": "exploit_attempt", "vuln_name": "Acme RCE", "matched_at": "https://example.com/app",
	           "poc": "curl https://example.com/app"}
	messages = [
		{"role": "user", "content": "go"},
		{"role": "assistant", "content": "", "tool_calls": [
			_tc("c1", "query_workspace", {"query": {"_type": "vulnerability"}}),
			_tc("c2", "add_finding", {"_type": "url", "fields": {"url": "https://example.com/login"}}),
			_tc("c3", "update_finding", {"_uuid": "v-1", "fields": {"severity": "high"}}),
			_tc("c4", "mark_vuln_exploited", {"_uuid": "v-1", "poc": "curl https://example.com/app"}),
			_tc("c5", "add_finding", {"_type": "url", "fields": {}})]},
		_tool("c1", "query_workspace", [{k: v for k, v in VULN.items() if k != "_context"}]),
		_tool("c2", "add_finding", [url]),
		{"role": "tool", "tool_call_id": "c3", "name": "update_finding", "content": "done"},
		_tool("c4", "mark_vuln_exploited", [attempt]),
		{"role": "tool", "tool_call_id": "c5", "name": "add_finding", "content": json.dumps({"error": "bad"})},
	]
	rows = asyncio.run(_replay(messages))
	assert len(rows) == 3, rows   # the rejected call keeps its tool card
	assert rows[0].startswith("+ ") and "https://example.com/login" in rows[0], rows
	assert rows[1].startswith("~ 🚨 [Acme RCE] [high]") and "· severity: critical → high" in rows[1], rows
	assert "· status → EXPLOITED" in rows[2] and "[high]" in rows[2] and "▶" in rows[2], rows


def test_action_mark_is_a_diff_glyph():
	# the diff palette: '+' a finding/PoC added, '~' one changed in place, '-' one removed
	assert action_mark("add_finding") == "+"
	assert action_mark("add_vuln_poc") == "+"          # a PoC is an addition, not a change
	assert action_mark("update_finding") == "~"
	assert all(action_mark(tool) == "~" for tool in MARK_STATUS)   # every status change is a '~'
	assert action_mark("remove_finding") == "-" and action_mark("delete_finding") == "-"
	# each mark has a colour in the panel's diff palette
	assert set(ActionPanel.MARKS) == {"+", "~", "-"}
