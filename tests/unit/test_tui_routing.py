"""TUI item-routing tests.

Guards the rules that decide WHICH panel each streamed item lands in — especially the
parallel-batch case, where a task's output/findings/errors arrive (via the display
hooks) BEFORE its card renders, so they must be buffered by _source and flushed into
the right panel instead of leaking to the top level or cross-wiring to a stale panel.
"""
import asyncio
import threading

import pytest

pytest.importorskip("textual")

from secator.ai.interactivity import DISMISS_ANSWER  # noqa: E402
from secator.definitions import ADDONS_ENABLED  # noqa: E402
from secator.tui.widgets import PromptInput  # noqa: E402
from secator.tui.ai import AITUI          # noqa: E402
from secator.tui.app import PendingAsk  # noqa: E402
from secator.tui.widgets import ActionPanel, RunnerPanel  # noqa: E402
from textual.widgets import OptionList  # noqa: E402


def _run(coro):
	asyncio.run(coro)


def _finding(_type, source, uuid, **fields):
	return {"_type": _type, "_source": source, "_uuid": uuid, "_context": {}, **fields}


def _card(at, name, desc=""):
	return {"_type": "ai", "ai_type": at, "content": name, "extra_data": {"description": desc}}


def _panels(app, kind=None):
	return [p for p in app.query(RunnerPanel) if kind is None or p.kind == kind]


def _by_desc(app, desc):
	return next(p for p in app.query(RunnerPanel) if p.rname == desc)


async def _batch_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)

		# --- BATCH: two tasks stream their items (display hooks) BEFORE any card ---
		await app._set_command("httpx -u http://x", "httpx")
		await app._render_line("probing http://x", "httpx")
		await app._render(_finding("url", "httpx", "u-httpx-1", url="http://x", status_code=200))
		await app._render({"_type": "info", "message": "httpx: 1 url", "_source": "httpx"})

		await app._set_command("nmap x -p-", "nmap")            # interleaved
		await app._render_line("22/tcp open", "nmap")
		await app._render(_finding("port", "nmap", "u-nmap-1", port=22, host="x", ip="1.2.3.4", state="open"))
		await app._render({"_type": "error", "message": "nmap: a warning", "_source": "nmap"})
		await pilot.pause(0.05)

		# nothing leaked to the top level yet — it's all buffered
		assert len(app._convo().children) == base, "batch items leaked to the top level before cards"

		# --- cards render on completion (as in _run_batch), in order ---
		await app._render(_card("task", "httpx", "HTTP probe"))
		app._finish_current()
		await app._render(_card("task", "nmap", "Port scan"))
		app._finish_current()
		await pilot.pause(0.05)

		httpx = _by_desc(app, "HTTP probe")
		nmap = _by_desc(app, "Port scan")

		# each task got ITS OWN command / finding / output+note — no cross-wiring
		assert httpx.command == "httpx -u http://x"
		assert httpx.count == 1                      # the url finding
		assert httpx.lines == 2                      # "probing …" output + "1 url" note
		assert nmap.command == "nmap x -p-"
		assert nmap.count == 1                       # the port finding
		assert nmap.lines == 2                       # "22/tcp open" output + the error note

		# only the two task panels were added at top level (nothing leaked)
		assert len(app._convo().children) == base + 2


def test_batch_items_route_to_their_own_panel():
	_run(_batch_body())


async def _sequential_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)
		# sequential: the card renders FIRST, then items stream live into it
		await app._render(_card("task", "nmap", "Port scan"))
		await app._set_command("nmap x -p22", "nmap")
		await app._render_line("22/tcp open", "nmap")
		await app._render(_finding("port", "nmap", "u1", port=22, host="x", ip="1.2.3.4", state="open"))
		app._finish_current()
		await pilot.pause(0.05)
		p = _by_desc(app, "Port scan")
		assert p.command == "nmap x -p22"
		assert p.count == 1
		assert p.lines == 1
		assert len(app._convo().children) == base + 1   # just the task panel


def test_sequential_items_route_live_to_current_panel():
	_run(_sequential_body())


async def _shell_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)
		await app._render(_card("shell", "cat /etc/hosts"))           # content is the command
		await app._render({"_type": "ai", "ai_type": "shell_output", "content": "127.0.0.1 localhost"})
		# a shell command failure (Error) must fold INTO the shell panel, not top level
		await app._render({"_type": "error", "message": "Command failed with return code 7", "_source": "command"})
		app._finish_current()
		await pilot.pause(0.05)
		shell = _panels(app, "shell")[0]
		assert shell.lines == 2                       # visible output + the error note
		assert len(app._convo().children) == base + 1  # only the shell panel (error didn't leak)


def test_shell_output_visible_and_error_nested():
	_run(_shell_body())


async def _queued_lines_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# a command's reader thread queues its lines without waiting on the display, before and after its card
		await asyncio.to_thread(lambda: [app.tui_render_line(f"line {i}", "command", "r1") for i in range(2)])
		await app._render({**_card("shell", "seq 3"), "extra_data": {"runner_id": "r1"}})
		await asyncio.to_thread(app.tui_render_line, "line 2", "command", "r1")
		await pilot.pause(0.1)
		assert _panels(app, "shell")[0]._raw_text.plain == "line 0\nline 1\nline 2"


def test_queued_command_lines_reach_their_card_in_order():
	_run(_queued_lines_body())


async def _output_flood_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render({**_card("shell", "seq 50000"), "extra_data": {"runner_id": "r1"}})
		queued = []
		call_later = app.call_later
		app.call_later = lambda *a, **k: (queued.append(a[0]), call_later(*a, **k))[1]
		# the command floods while the event loop is busy: its output must queue ONE flush, not a callback per line
		reader = threading.Thread(target=lambda: [app.tui_render_line(str(i), "command", "r1") for i in range(50000)])
		reader.start()
		reader.join()
		assert queued == [app._flush_output]
		await pilot.press("x")
		assert app.query_one("#prompt-input", PromptInput).text == "x"
		raw = _panels(app, "shell")[0]._raw_text.plain.splitlines()
		assert raw == [str(i) for i in range(499)] + ["… (output truncated)"]


def test_output_flood_keeps_key_presses_responsive():
	_run(_output_flood_body())


async def _batch_shell_output_body():
	# PARALLEL batch: a shell command and a task stream together. The shell's stdout
	# (shell_output) must land in the SHELL panel — NOT in whatever panel is "current"
	# (the task started last). Regression: shell_output used to append to self._current,
	# so in a batch a shell's output cross-wired into a sibling task's panel.
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# shell card renders first; its runner id registers the panel
		await app._render({"_type": "ai", "ai_type": "shell", "content": "ss -tlunp",
			"extra_data": {"description": "List listening ports", "runner_id": "shell1"}})
		# a sibling task card renders next -> becomes self._current
		await app._render({"_type": "ai", "ai_type": "task", "content": "nmap",
			"extra_data": {"description": "SYN scan", "runner_id": "nmap1"}})
		# the shell's stdout arrives AFTER the task is current — must still route to the shell
		await app._render({"_type": "ai", "ai_type": "shell_output", "content": "LISTEN 0.0.0.0:22",
			"extra_data": {"runner_id": "shell1"}})
		app._finish_current()
		await pilot.pause(0.05)
		shell = _by_desc(app, "List listening ports")
		nmap = _by_desc(app, "SYN scan")
		assert shell.lines == 1, "shell stdout should land in the shell panel"
		assert nmap.lines == 0, "shell stdout must NOT leak into the sibling task's panel"


def test_batch_shell_output_routes_to_shell_panel():
	_run(_batch_shell_output_body())


async def _workflow_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# workflow card is the container; its children stream by _source
		await app._render(_card("workflow", "host_recon", "Full recon"))
		# workflow-level note (source == workflow) stays on the container
		await app._render({"_type": "info", "message": "Skipped task naabu", "_source": "host_recon"})
		# child-task findings + a child note nest in per-source sub-panels
		await app._render(_finding("port", "nmap", "w1", port=22, host="x", ip="1.2.3.4", state="open"))
		await app._render(_finding("url", "httpx", "w2", url="http://x", status_code=200))
		await app._render({"_type": "info", "message": "XML saved", "_source": "nmap"})
		app._finish_current()
		await pilot.pause(0.05)
		wf = _panels(app, "workflow")[0]
		assert set(wf.subpanels.keys()) == {"nmap", "httpx"}
		assert wf.subpanels["nmap"].count == 1
		assert wf.subpanels["httpx"].count == 1
		assert wf.subpanels["nmap"].lines == 1       # the "XML saved" child note
		assert wf.lines == 1                          # the workflow-level skip note


def test_workflow_children_nest_by_source():
	_run(_workflow_body())


def _wfcard(name, desc, rid):
	return {"_type": "ai", "ai_type": "workflow", "content": name,
	        "extra_data": {"description": desc, "runner_id": rid}}


def _wfnote(message, source, wfid):
	return {"_type": "info", "message": message, "_source": source,
	        "_context": {"workflow_id": wfid}}


def _wffinding(_type, source, uuid, wfid, **fields):
	return {"_type": _type, "_source": source, "_uuid": uuid,
	        "_context": {"workflow_id": wfid}, **fields}


async def _parallel_workflows_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# Two workflows run in parallel (one per target): their item streams INTERLEAVE.
		# Both share the same config name AND a same-named child task ("nmap") — the only
		# thing distinguishing them is the owning workflow id in each item's _context.
		await app._render(_wfcard("host_recon", "Recon target A", "wf-A"))
		# A streams a child finding + its own workflow-level skip note
		await app._render(_wffinding("port", "nmap", "a1", "wf-A", port=22, host="a", ip="1.1.1.1", state="open"))
		await app._render(_wfnote("Skipped task naabu", "host_recon", "wf-A"))
		# NOW B's card arrives (the old single-_container global would repoint here) ...
		await app._render(_wfcard("host_recon", "Recon target B", "wf-B"))
		# ... but A is still streaming: these MUST stay on A, not leak into B
		await app._render(_wfnote("XML saved", "nmap", "wf-A"))
		await app._render(_wffinding("url", "httpx", "a2", "wf-A", url="http://a", status_code=200))
		# B's own children
		await app._render(_wffinding("port", "nmap", "b1", "wf-B", port=80, host="b", ip="2.2.2.2", state="open"))
		await app._render(_wfnote("Skipped task naabu", "host_recon", "wf-B"))
		app._finish_current()
		await pilot.pause(0.05)

		wa = _by_desc(app, "Recon target A")
		wb = _by_desc(app, "Recon target B")
		# A kept BOTH its tasks (incl. the ones that streamed after B's card) and its note
		assert set(wa.subpanels.keys()) == {"nmap", "httpx"}
		assert wa.subpanels["nmap"].count == 1        # a1 port finding
		assert wa.subpanels["nmap"].lines == 1        # "XML saved" child note (did NOT leak to B)
		assert wa.subpanels["httpx"].count == 1       # a2 url finding (streamed after B's card)
		assert wa.lines == 1                          # A's workflow-level skip note
		# B got ONLY its own child + note — nothing from A crossed over
		assert set(wb.subpanels.keys()) == {"nmap"}
		assert wb.subpanels["nmap"].count == 1        # b1 only
		assert wb.subpanels["nmap"].lines == 0        # A's "XML saved" note did not land here
		assert wb.lines == 1                          # B's own skip note


def test_parallel_workflows_do_not_crosswire():
	_run(_parallel_workflows_body())


def _static_texts(app):
	from textual.widgets import Static
	out = []
	for w in app.query(Static):
		try:
			r = w.render()
		except Exception:
			continue
		out.append(r.plain if hasattr(r, "plain") else str(r))
	return out


async def _tool_result_and_mode_body():
	app = AITUI(None, session="ai", mode="chat")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)
		# a REJECTED tool call (extra_data.error) must surface as a visible failure line
		await app._render({"_type": "ai", "ai_type": "tool_result",
		                   "content": "[add_finding] rejected: empty arguments",
		                   "extra_data": {"error": True, "tool_name": "add_finding",
		                                  "reason": "rejected: empty arguments"}})
		# a SUCCESSFUL tool_result is model-facing only — it must render NOTHING
		await app._render({"_type": "ai", "ai_type": "tool_result",
		                   "content": "[run_task] 5 result(s)", "extra_data": {}})
		# a mode switch must show a "Switched to <mode> mode" notice
		await app._render({"_type": "ai", "ai_type": "mode_changed", "content": "scan"})
		await pilot.pause(0.05)

		# exactly two lines added (the rejection + the mode notice; success skipped)
		assert len(app._convo().children) == base + 2
		texts = _static_texts(app)
		assert any("tool call failed" in t and "add_finding" in t for t in texts), texts
		assert any("Switched to" in t and "scan" in t for t in texts), texts
		# the successful tool_result's content never rendered
		assert not any("5 result(s)" in t for t in texts), texts


def test_tool_result_errors_and_mode_change_render():
	_run(_tool_result_and_mode_body())


async def _startup_prefill_body():
	# no -p prompt -> the runner will ask for the first prompt once it finishes building
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		assert app._awaiting_first_prompt is True
		# user types a prompt BEFORE the runner asked for one (the startup race)
		await app.on_prompt_input_submitted(PromptInput.Submitted("run nmap on scanme.nmap.org"))
		# held as the initial prompt, NOT leaked into steers (which would lose it)
		assert app._prefill == "run nmap on scanme.nmap.org"
		assert app.tui_poll_steers() == []
		# the runner now asks for the first prompt — the prefill answers it immediately
		ev, holder = threading.Event(), {}
		app._show_prompt("What do you want to do?", PendingAsk(ev, holder, [], "stopped"))
		assert holder["value"] == "run nmap on scanme.nmap.org"
		assert ev.is_set()
		assert app._prefill == ""
		assert app._awaiting_first_prompt is False


def test_startup_prefill_feeds_first_prompt():
	_run(_startup_prefill_body())


async def _steer_after_first_prompt_body():
	# with -p, the prompt is provided -> early input is a steer, never held as prefill
	app = AITUI(None, session="ai", mode="scan", initial_prompt="run host_recon on x")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		assert app._awaiting_first_prompt is False
		await app.on_prompt_input_submitted(PromptInput.Submitted("focus on port 443"))
		assert app._prefill == ""
		assert app.tui_poll_steers() == ["focus on port 443"]


def test_input_with_initial_prompt_is_steer():
	_run(_steer_after_first_prompt_body())


async def _add_finding_expandable_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)
		fd = {"_type": "vulnerability", "name": "XSS", "matched_at": "http://x",
		      "severity": "high", "_uuid": ""}
		# add_finding emits the action row AND (right after) yields the finding itself
		await app._render({"_type": "ai", "ai_type": "add_finding", "content": "XSS",
		                   "extra_data": {"finding": fd}})
		await app._render(_finding("vulnerability", "", "", name="XSS",
		                           matched_at="http://x", severity="high"))
		await pilot.pause(0.05)
		# only the expandable action row was added — the standalone finding card was suppressed
		assert len(app._convo().children) == base + 1, "add_finding rendered a duplicate card"
		panels = [p for p in app.query(ActionPanel)]
		assert len(panels) == 1
		assert panels[0].mark == "+"
		assert panels[0].query_one(".runner-head").render().plain.startswith("+ 🚨 [XSS]"), \
			"the added row must be the finding's own line"

		# the SAME finding re-read later (e.g. via query_workspace) now has a persisted _uuid:
		# it was already shown as the row, so it must NOT render a card either
		await app._render(_finding("vulnerability", "ws", "persisted-uuid-9", name="XSS",
		                           matched_at="http://x", severity="high"))
		await pilot.pause(0.05)
		assert len(app._convo().children) == base + 1, "re-read of an add_finding finding duplicated"
		assert "persisted-uuid-9" in app._shown_uuids, "re-read uuid must migrate to _uuid dedup"


def test_add_finding_row_is_expandable_and_not_duplicated():
	_run(_add_finding_expandable_body())


async def _subview_hides_input_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		assert app.query_one("#input-box").display is True
		await app._ensure_subview("sub-1")
		# drilling into a subagent's (read-only) view hides the input box
		app._open_subview("sub-1")
		assert app.query_one("#input-box").display is False
		# going back to the conversation restores it
		app._show_main()
		assert app.query_one("#input-box").display is True


def test_subview_hides_input_box():
	_run(_subview_hides_input_body())


def _subspawn(sid, label):
	return {"_type": "ai", "ai_type": "task", "content": "ai", "_uuid": "c-" + sid,
	        "_context": {"session_id": "parent"},
	        "extra_data": {"subagent": label, "subagent_session_id": sid, "runner_id": sid}}


def _subitem(sid, uid, text):
	return {"_type": "ai", "ai_type": "response", "content": text, "_uuid": uid,
	        "_context": {"subagent": True, "session_id": sid}}


def _handback(sid):
	return {"_type": "ai", "ai_type": "response", "content": "handback " + sid, "_uuid": "hb-" + sid,
	        "_context": {"session_id": "parent", "tool_call_id": "tc-" + sid},
	        "extra_data": {"subagent_session_id": sid}}


async def _ai_item_dedup_body():
	# AI responses render as a Static carrying secator's CustomMarkdown (class "ai")
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(list(app.query("Static.ai")))
		# multi-level display hooks can feed the SAME ai item twice (subagent + parent levels).
		# A truthy _uuid must dedup it, exactly as findings are deduped.
		item = _subitem("A", "u-step-1", "a subagent step")
		await app._render(item)
		await app._render(item)
		await pilot.pause(0.05)
		assert len(list(app.query("Static.ai"))) - base == 1, "ai item with same _uuid must render once"


def test_ai_items_deduped_by_uuid():
	_run(_ai_item_dedup_body())


async def _parallel_subagent_rows_body():
	from secator.tui.widgets import SubagentRow
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# two parallel subagents spawn, stream interleaved, then each hands back
		await app._render(_subspawn("A", "probe root"))
		await app._render(_subspawn("B", "probe app"))
		await app._render(_subitem("A", "a1", "step"))
		await app._render(_subitem("B", "b1", "step"))
		await app._render(_handback("A"))
		await app._render(_handback("B"))
		await pilot.pause(0.05)
		rows = {r.sid: r for r in app.query(SubagentRow)}
		# BOTH rows marked "Ran" — not just the last-spawned one
		assert rows["A"].done is True, "first parallel subagent row stuck on 'Running'"
		assert rows["B"].done is True


def test_parallel_subagent_rows_each_marked_done():
	_run(_parallel_subagent_rows_body())


def _idcard(rid, desc):
	return {"_type": "ai", "ai_type": "task", "content": "httpx", "_uuid": "c-" + rid,
	        "_context": {}, "extra_data": {"description": desc, "runner_id": rid}}


def _idfinding(rid, uid, url):
	return {"_type": "url", "_source": "httpx", "_uuid": uid, "_context": {"task_chunk_id": rid},
	        "url": url, "status_code": 200}


async def _same_source_batch_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# two tasks in a parallel batch share the SAME _source ('httpx') and differ only by
		# their owning runner id (task_chunk_id) — route by id, not source
		await app._set_command("httpx -u a.com", "httpx", "A")   # streams before cards
		await app._render(_idfinding("A", "a1", "http://a.com"))
		await app._set_command("httpx -u b.com", "httpx", "B")
		await app._render(_idfinding("B", "b1", "http://b.com"))
		await app._render(_idcard("A", "probe A"))
		app._finish_current()
		await app._render(_idcard("B", "probe B"))
		app._finish_current()
		# a late finding streams LIVE after both cards — must still land on A, not the last card
		await app._render(_idfinding("A", "a2", "http://a.com/late"))
		await pilot.pause(0.05)
		panels = {p.rname: p for p in _panels(app)}
		assert panels["probe A"].command == "httpx -u a.com"
		assert panels["probe A"].count == 2, "task A lost its findings to the same-source sibling"
		assert panels["probe B"].command == "httpx -u b.com"
		assert panels["probe B"].count == 1


def test_same_source_batch_routes_by_runner_id():
	_run(_same_source_batch_body())


async def _unmatched_id_buffers_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# A's card is up; B's output arrives BEFORE B's card renders. It must buffer by B's
		# id and land on B — NOT fall through to source routing and get captured by A's
		# same-tool card.
		await app._render(_idcard("A", "probe A"))
		app._finish_current()
		await app._set_command("httpx -u b.com", "httpx", "B")
		await app._render(_idfinding("B", "b1", "http://b.com"))
		await app._render(_idcard("B", "probe B"))
		app._finish_current()
		await pilot.pause(0.05)
		panels = {p.rname: p for p in _panels(app)}
		assert panels["probe A"].command == "", "A captured B's command (fell through to source)"
		assert panels["probe A"].count == 0, "A captured B's finding (fell through to source)"
		assert panels["probe B"].command == "httpx -u b.com"
		assert panels["probe B"].count == 1


def test_unmatched_runner_id_buffers_not_cross_wired():
	_run(_unmatched_id_buffers_body())


async def _handback_panel_body():
	from secator.tui.widgets import HandbackPanel
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render(_subspawn("A", "probe root"))
		hb = {"_type": "ai", "ai_type": "response", "content": "Verdict: no vulns found.",
		      "_uuid": "hb-A", "_context": {"session_id": "parent", "tool_call_id": "tc"},
		      "extra_data": {"subagent_session_id": "A", "usage": {"tokens": 12345, "cost": 0.0123}}}
		await app._render(hb)
		await pilot.pause(0.05)
		# the verdict renders as a HandbackPanel in the SUBAGENT view, not the main convo
		sv = app._subviews.get("A")
		assert sv is not None and len(list(sv.query(HandbackPanel))) == 1
		assert len(list(app._convo().query(HandbackPanel))) == 0
		# and the usage line is present
		from textual.widgets import Static
		texts = [w.render().plain for w in app.query(Static) if hasattr(w.render(), "plain")]
		assert any("subagent usage" in t and "12,345 tokens" in t for t in texts), texts


def test_handback_renders_in_subview_with_usage():
	_run(_handback_panel_body())


async def _choice_replaces_input_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		ev, holder = threading.Event(), {}
		app._show_prompt("", PendingAsk(ev, holder, ["scan port", "crawl web"], "stopped"), False)
		await pilot.pause(0.1)
		# the choice box REPLACES the input row (same slot)
		assert app.query_one("#choice-host").display is True
		assert app.query_one("#input-box").display is False
		cp = app._active_choice
		cp.query_one(OptionList).highlighted = 0
		await pilot.pause(0.05)
		# Enter on an option sends it directly and restores the input row
		cp.submit("scan port")
		await pilot.pause(0.05)
		assert holder.get("value") == "scan port"
		assert app.query_one("#choice-host").display is False
		assert app.query_one("#input-box").display is True


def test_choice_box_replaces_input_and_enter_sends():
	_run(_choice_replaces_input_body())


async def _choice_tab_esc_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		ev, holder = threading.Event(), {}
		app._show_prompt("", PendingAsk(ev, holder, ["scan port", "crawl web"], "stopped"), False)
		await pilot.pause(0.1)
		cp = app._active_choice
		cp.query_one(OptionList).highlighted = 1
		await pilot.pause(0.05)
		inp = app.query_one("#prompt-input", PromptInput)
		# Tab hands the current selection to the input box to add more details
		cp._to_input(cp.selection_text())
		await pilot.pause(0.05)
		assert inp.text == "crawl web"
		assert app.query_one("#input-box").display is True
		assert app.query_one("#choice-host").display is False
		# Esc returns to the choice box to change the selection
		app._back_to_choices()
		await pilot.pause(0.05)
		assert app.query_one("#choice-host").display is True
		assert app.query_one("#input-box").display is False
		# editing the prefilled text and submitting resolves THAT text and restores the input
		cp._to_input("crawl web")
		await app.on_prompt_input_submitted(PromptInput.Submitted("crawl web --depth 3"))
		await pilot.pause(0.05)
		assert holder.get("value") == "crawl web --depth 3"
		assert app.query_one("#input-box").display is True


def test_choice_tab_to_input_and_esc_back():
	_run(_choice_tab_esc_body())


async def _choice_numeric_literal_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		ev, holder = threading.Event(), {}
		app._show_prompt("", PendingAsk(ev, holder, ["2", "1"], "stopped"), False)
		await pilot.pause(0.1)
		cp = app._active_choice
		cp._to_input("2")   # Tab with "2" highlighted
		# submitting "2" (which an active choice list put there) must resolve "2", NOT index-2 -> "1"
		await app.on_prompt_input_submitted(PromptInput.Submitted("2"))
		await pilot.pause(0.05)
		assert holder.get("value") == "2", "numeric choice reinterpreted as an index"


def test_choice_numeric_literal_via_input():
	_run(_choice_numeric_literal_body())


async def _choice_escape_resumes_body():
	from secator.ai.agent import Run
	from secator.ai.interactivity import Prompt, Tui
	from secator.rich import set_tui
	frontend = Tui()
	out, done = {}, threading.Event()

	def ask(prompt):
		"""Drive the front end's `ask` generator to its answer."""
		gen = frontend.ask(prompt)
		try:
			while True:
				next(gen)
		except StopIteration as stop:
			return stop.value

	def build():
		frontend.on_session(Run(targets=[], model="gpt-4o-mini", backend=frontend, session_id="s1"))
		out["dismissed"] = ask(Prompt("stopped", "What next?", ["scan port", "crawl web"]))
		out["answer"] = ask(Prompt("stopped", "What's next?"))
		done.set()
		yield from ()

	app = AITUI(build, session="ai", mode="scan")
	set_tui(app)
	try:
		async with app.run_test(size=(120, 40)) as pilot:
			await pilot.pause(0.2)
			assert app._active_choice is not None
			await pilot.press("escape")
			await pilot.pause(0.2)
			# escape dismisses the choices, it does not end the run: the next ask is a plain
			# follow-up with the input restored
			assert out["dismissed"].text == DISMISS_ANSWER
			assert app._pending_ask is not None
			assert app.query_one("#input-box").display is True
			await app.on_prompt_input_submitted(PromptInput.Submitted("try the login page"))
			assert await asyncio.to_thread(done.wait, 10), "no answer after the next message"
			assert out["answer"].text == "try the login page"
	finally:
		set_tui(None)


@pytest.mark.skipif(not ADDONS_ENABLED.get("ai"), reason="ai addon required")
def test_choice_escape_then_message_resumes_ai():
	_run(_choice_escape_resumes_body())


async def _show_unfocused_choice(app, pilot):
	ev, holder = threading.Event(), {}
	app._show_prompt("", PendingAsk(ev, holder, ["scan port", "crawl web"], "stopped"), False)
	await pilot.pause(0.1)
	app._convo().focus()   # the user is reading / scrolling the conversation
	await pilot.pause(0.05)
	assert not app._active_choice.has_focus_within
	return holder


async def _choice_click_focuses_first_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		holder = await _show_unfocused_choice(app, pilot)
		cp = app._active_choice
		ol = cp.query_one(OptionList)
		# first click on an option only focuses the prompt and highlights the option
		await pilot.click(ol, offset=(2, 1))
		await pilot.pause(0.05)
		assert ol.has_focus and ol.highlighted == 1
		assert "value" not in holder
		# once focused, a click selects as usual
		await pilot.click(ol, offset=(2, 1))
		await pilot.pause(0.05)
		assert holder.get("value") == "crawl web"


def test_choice_click_on_unfocused_prompt_only_focuses():
	_run(_choice_click_focuses_first_body())


async def _choice_dismiss_button_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		holder = await _show_unfocused_choice(app, pilot)
		cp = app._active_choice
		await pilot.click(".choice-dismiss")
		await pilot.pause(0.05)
		assert cp.has_focus_within
		assert "value" not in holder
		await pilot.click(".choice-dismiss")
		await pilot.pause(0.05)
		assert holder.get("value") == DISMISS_ANSWER
		assert app.query_one("#input-box").display is True


def test_choice_dismiss_button():
	_run(_choice_dismiss_button_body())


async def _parent_error_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		app._parent_source = "ai"   # set by the item feed from the parent runner's unique_name
		base = len(app._convo().children)
		# the parent ai task's OWN error (e.g. a model NotFoundError) carries _source == "ai";
		# it must render in the conversation, not buffer forever under a card that never renders
		await app._render({"_type": "error", "_source": "ai", "_uuid": "e1", "_context": {},
		                   "message": "litellm.NotFoundError: model not found"})
		await pilot.pause(0.05)
		assert len(app._convo().children) - base == 1, "parent task error was not shown"
		from textual.widgets import Static
		texts = [w.render().plain for w in app._convo().query(Static) if hasattr(w.render(), "plain")]
		assert any("NotFoundError" in t for t in texts), texts


def test_parent_task_error_renders_in_conversation():
	_run(_parent_error_body())


async def _query_card_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		ed = {"description": "Find high/critical vulns", "results": 7, "limit": 100, "offset": 200, "group": True}
		q = {"_type": "ai", "ai_type": "query", "content": '{"_type":"vulnerability"}', "_uuid": "q1",
		     "_context": {}, "extra_data": ed}
		await app._render(q)
		# a result finding routes INTO the query panel
		await app._render(_finding("vulnerability", "nuclei", "v1", name="XSS", severity="high",
		                           matched_at="http://x"))
		await pilot.pause(0.05)
		p = [x for x in _panels(app) if x.kind == "query"][0]
		# running: animated orange spinner glyph + description + result count inline
		assert any(c in p._header().plain for c in RunnerPanel._SPIN)   # spinner while running
		assert "Find high/critical vulns" in p._header().plain
		assert "(7 results)" in p._header().plain                       # count inline, not "(query)"
		assert "(query)" not in p._header().plain
		p.done = True
		assert "✓" in p._header().plain                                  # green check on success
		p.failed = True
		assert "✗" in p._header().plain                                  # red cross when failed
		# the meta line keeps only the limit/page/group details (count moved to the header)
		assert "7 results" not in p.meta
		assert p.meta == "limit=100  ·  page=3  ·  Grouped"
		assert p.count == 1   # the result finding rendered inside the query panel
		# a first page without flags: just the limit and the page
		plain = dict(q, _uuid="q2", extra_data={"results": 1, "limit": 50, "offset": 0})
		await app._render(plain)
		await pilot.pause(0.05)
		p = [x for x in _panels(app) if x.kind == "query"][-1]
		assert p.meta == "limit=50  ·  page=1"
		# an unpaged query (limit 0) shows no page
		await app._render(dict(q, _uuid="q3", extra_data={"results": 1, "limit": 0, "offset": 0}))
		await pilot.pause(0.05)
		assert [x for x in _panels(app) if x.kind == "query"][-1].meta == "limit=0"


def test_query_card_shows_description_and_meta():
	_run(_query_card_body())


async def _choice_multi_fallback_body():
	from textual.widgets import SelectionList
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		ev, holder = threading.Event(), {}
		app._show_prompt("", PendingAsk(ev, holder, ["port scan", "dir brute", "vuln scan"], "stopped"), True)
		await pilot.pause(0.1)
		cp = app._active_choice
		cp.query_one(SelectionList).highlighted = 1   # highlight a row, toggle NOTHING
		await pilot.pause(0.05)
		# Enter with nothing toggled sends the highlighted row (not an empty answer)
		cp.submit()
		await pilot.pause(0.05)
		assert holder.get("value") == "dir brute"


def test_choice_multi_enter_without_toggle_sends_highlighted():
	_run(_choice_multi_fallback_body())


async def _permission_in_slot_body():
	from secator.tui.widgets import PermissionPrompt
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		ev, holder = threading.Event(), {}
		# a permission ask arrives carrying the command that needs approval
		app._show_prompt(
			"No rule for command(s): mk",
			PendingAsk(ev, holder, ["allow", "allow_all", "deny"], "permission"),
			False, "mkdir -p /tmp/x && mk run")
		await pilot.pause(0.1)
		# it REPLACES the input box (lives in the choice slot), like the choice box
		assert app.query_one("#choice-host").display is True
		assert app.query_one("#input-box").display is False
		pp = app._active_permission
		assert isinstance(pp, PermissionPrompt)
		# the command is shown so the decision isn't made blind
		assert "mkdir -p /tmp/x" in str(pp.query_one(".perm-cmd").render())
		# selecting Approve all resolves the worker and restores the input box
		pp.on_option_list_option_selected(type("E", (), {"option_index": 1})())
		await pilot.pause(0.05)
		assert holder.get("value") == "allow_all"   # the choice of the second row
		assert app.query_one("#input-box").display is True
		assert app.query_one("#choice-host").display is False


def test_permission_prompt_renders_in_input_slot_with_command():
	_run(_permission_in_slot_body())


async def _meta_bar_body():
	app = AITUI(None, session="ai", mode="auto", initial_dangerous=False)
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# runner reports live state: dangerous ON, scan mode, 42% context
		app._set_meta(True, "scan", False, 42.0, False, None)
		await pilot.pause(0.02)
		assert app._meta["dangerous"] is True
		assert app._meta["mode"] == "scan"
		assert "42% context" in str(app.query_one("#meta-right").render())
		assert "bypass guardrails" in str(app.query_one("#meta-left").render())

		# the main-loop model shows (provider prefix dropped) just BEFORE the context indicator,
		# full id in the tooltip; a later turn on another model updates it
		app._set_meta(None, None, None, None, False, None, model="openai/claude-opus-5-5")
		await pilot.pause(0.02)
		right = str(app.query_one("#meta-right").render())
		assert "openai/" not in right
		assert 0 <= right.index("claude-opus-5-5") < right.index("42% context")
		assert str(app.query_one("#meta-right").tooltip) == "openai/claude-opus-5-5"
		app._set_meta(None, None, None, None, False, None, model="anthropic/" + "x" * 60)
		await pilot.pause(0.02)
		right = str(app.query_one("#meta-right").render())
		assert "x" * 31 + "…" in right and "x" * 32 not in right
		assert right.index("…") < right.index("42% context")

		# Shift+Tab toggles the guardrail setting; a control change is queued for the runner
		app.on_prompt_input_cycle_dangerous(None)
		assert app._meta["dangerous"] is False
		# Ctrl+T cycles the mode (scan -> chat)
		app.on_prompt_input_cycle_mode(None)
		assert app._meta["mode"] == "chat"
		ctrl = app.tui_poll_control()
		assert ctrl == {"dangerous": False, "mode": "chat"}
		assert app.tui_poll_control() == {}   # drained

		# subagent drill-in: read-only bar (no cycle hints), uses the subagent's own context %
		app._set_meta(None, None, None, 7.0, True, "sub1")
		app._viewing_subagent = "sub1"
		app._render_meta()
		left = str(app.query_one("#meta-left").render())
		assert "shift+tab" not in left and "ctrl+t" not in left
		assert "guardrails enforced" in left
		assert "7% context" in str(app.query_one("#meta-right").render())
		assert "xxx" not in str(app.query_one("#meta-right").render())   # main-loop model only
		assert app.query_one("#meta-right").tooltip is None


def test_meta_bar_reports_cycles_and_subagent_readonly():
	_run(_meta_bar_body())


async def _meta_bar_workspace_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(160, 40)) as pilot:
		await pilot.pause(0.05)

		def left():
			return str(app.query_one("#meta-left").render())
		# no workspace reported: the bar has no workspace segment
		assert "workspace:" not in left()
		# the runner reports its workspace: shown right after the mode
		app._set_meta(None, None, None, None, False, None, workspace="acme-demo")
		await pilot.pause(0.02)
		assert "mode: scan (ctrl+t)   ·   workspace: acme-demo" in left()
		# a later report without a workspace keeps it
		app._set_meta(None, "chat", False, None, False, None)
		assert left().endswith("mode: chat (ctrl+t)   ·   workspace: acme-demo")
		# a long name is truncated with an ellipsis
		app._set_meta(None, None, None, None, False, None, workspace="acme-" + "x" * 60)
		assert left().endswith("workspace: acme-" + "x" * 18 + "…")
		# a name is shown literally, never parsed as markup
		app._set_meta(None, None, None, None, False, None, workspace="[bold]acme[/] [1]")
		assert left().endswith("workspace: [bold]acme[/] [1]")
		# the read-only subagent bar shows it too
		app._viewing_subagent = "sub1"
		app._render_meta()
		assert left().endswith("mode: chat   ·   workspace: [bold]acme[/] [1]")


def test_meta_bar_shows_workspace_next_to_mode():
	_run(_meta_bar_workspace_body())


async def _meta_bar_narrow_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(80, 24)) as pilot:
		await pilot.pause(0.05)
		app._set_meta(None, None, None, 12.0, False, None, workspace="acme-demo")
		await pilot.pause(0.02)
		# too narrow for the key hints: they go, the workspace stays, on one line
		left = app.query_one("#meta-left")
		assert str(left.render()) == "▶▶ guardrails enforced   ·   mode: scan   ·   workspace: acme-demo"
		assert left.size.height == 1 and app.query_one("#meta-right").region.right == 79
		# widening the terminal brings the hints back
		await pilot.resize_terminal(160, 24)
		await pilot.pause(0.02)
		assert "(shift+tab)" in str(left.render()) and "(ctrl+t)   ·   workspace: acme-demo" in str(left.render())
		# a side panel narrows the bar the same way
		await pilot.resize_terminal(130, 24)
		app.query_one("#findings-panel").display = True
		await pilot.pause(0.05)
		assert str(left.render()) == "▶▶ guardrails enforced   ·   mode: scan   ·   workspace: acme-demo"


def test_meta_bar_drops_key_hints_when_narrow():
	_run(_meta_bar_narrow_body())


async def _session_name_body():
	app = AITUI(None, session="recon-acme", mode="scan")
	async with app.run_test(size=(90, 25)) as pilot:
		await pilot.pause(0.05)
		# the conversation name shows on the top delimiter (input-box border title)
		assert app.query_one("#input-box").border_title == "recon-acme"
		# /name renames it (shown cropped) and queues the rename for the runner to persist
		await app.on_prompt_input_submitted(PromptInput.Submitted("/name acme external pentest"))
		await pilot.pause(0.02)
		assert app.query_one("#input-box").border_title == "acme external pentest"
		assert app.tui_poll_control() == {"session_name": "acme external pentest"}
		# a runner-reported (resolved) name updates the label too
		app._set_session_name("final-name")
		assert app.query_one("#input-box").border_title == "final-name"


def test_session_name_label_and_rename_command():
	_run(_session_name_body())


async def _blocked_no_failed_line_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)

		def tr(blocked):
			return {"_type": "ai", "ai_type": "tool_result", "content": "x",
			        "extra_data": {"error": True, "blocked": blocked, "reason": "denied", "tool_name": "shell"}}

		# a guardrail denial (blocked) already renders a "Blocked" panel — no "tool call failed" line
		await app._render(tr(True))
		await pilot.pause(0.02)
		assert len(app._convo().children) == base, "blocked denial must not add a 'tool call failed' line"
		# a non-block tool error (e.g. malformed args) still surfaces the line
		await app._render(tr(False))
		await pilot.pause(0.02)
		assert len(app._convo().children) == base + 1


def test_blocked_denial_has_no_tool_call_failed_line():
	_run(_blocked_no_failed_line_body())


async def _runner_status_icon_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# a task card renders running (animated spinner)
		await app._render(_card("task", "nmap", "Port scan"))
		p = _panels(app, "task")[0]
		assert any(c in p._header().plain for c in RunnerPanel._SPIN)
		assert p.done is False and p.failed is False
		# an error routed to it marks it failed -> red cross once finished
		await app._render({"_type": "error", "message": "validator failed", "_source": "nmap"})
		assert p.failed is True
		app._finish_current()
		await pilot.pause(0.05)
		assert "✗" in p._header().plain
		# a clean task finishes with a green check
		await app._render(_card("task", "httpx", "Probe"))
		p2 = _by_desc(app, "Probe")
		app._finish_current()
		await pilot.pause(0.05)
		assert "✓" in p2._header().plain and not p2.failed


def test_runner_status_icons_spinner_check_cross():
	_run(_runner_status_icon_body())


async def _error_routes_by_owning_id_body():
	# two parallel tasks share a _source ("httpx"); an error for ONE must mark only THAT
	# panel failed (red cross), not its same-source sibling — routed by owning runner id.
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)

		def card(desc, rid):
			return {"_type": "ai", "ai_type": "task", "content": "httpx",
			        "extra_data": {"description": desc, "runner_id": rid}}

		await app._render(card("Probe A", "rid-A"))
		await app._render(card("Probe B", "rid-B"))
		await pilot.pause(0.05)
		a = _by_desc(app, "Probe A")
		b = _by_desc(app, "Probe B")
		# an error owned by task B (task_chunk_id=rid-B) with the SHARED source "httpx"
		await app._render({"_type": "error", "message": "boom", "_source": "httpx",
		                   "_context": {"task_chunk_id": "rid-B"}})
		await pilot.pause(0.02)
		assert b.failed is True, "error should mark its OWNING task failed"
		assert a.failed is False, "sibling sharing the source must NOT be marked failed"


def test_error_marks_only_owning_task_failed():
	_run(_error_routes_by_owning_id_body())


async def _running_strip_sources_registry_body():
	"""The running overview is the background jobs panel, fed by the live job/subagent registry — NOT by
	scraping the conversation's runner cards. A plain FOREGROUND task card (not a background job)
	therefore does not put a row in the panel; ctrl+r shows nothing is running."""
	from secator.tui.widgets import RunningStrip
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render(_card("task", "nmap", "Port scan"))   # a foreground card, not a job
		app._finish_current()
		await app._render(_card("task", "httpx", "Probe"))
		await pilot.pause(0.05)
		strip = app.query_one("#running-strip", RunningStrip)
		# foreground cards are shown inline; they are not tracked children, so the registry is
		# empty and the status line shows no running count
		assert app._running_snapshot() == []
		app._tick_running()
		await pilot.pause(0.05)
		assert app._running_count == 0 and "running" not in app._status_line().plain
		# ctrl+r with nothing tracked opens the panel on its empty state, the list unfocused
		app.action_focus_running()
		await pilot.pause(0.05)
		assert app.query_one("#jobs-panel").display
		assert "Nothing running" in str(app.query_one("#jobs-title").render())
		assert strip.has_focus is False


def test_running_strip_sources_registry_not_cards():
	_run(_running_strip_sources_registry_body())


def test_tui_feed_hook_is_picklable():
	"""The TUI's on_item hook MUST be picklable by qualified name.

	Runners pickle their hooks by qualname (secator#1267); a local closure
	(`run_ai_tui.<locals>._feed`) has no importable qualname, so serializing any
	runner that carries it (e.g. a task whose result Celery stores) raises
	`Can't pickle local object` — the TUI crash this guards against. `_tui_feed` is
	module-level, so it must round-trip, and no-op (return the item unchanged) when
	no TUI is active (a worker).
	"""
	import pickle

	from secator.rich import set_tui
	from secator.tui.ai import _tui_feed

	assert "<locals>" not in _tui_feed.__qualname__
	assert pickle.loads(pickle.dumps(_tui_feed)) is _tui_feed

	set_tui(None)  # worker: no active TUI
	item = {"_type": "ai", "ai_type": "response", "content": "x"}
	assert _tui_feed(object(), item) is item  # no-op, no crash


async def _replay_body():
	# Resume replay: a restored LLM history must render the full prior conversation
	# (user bubbles, assistant text, a marker per tool call); system/tool turns are skipped.
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		base = len(app._convo().children)
		msgs = [
			{"role": "system", "content": "sys prompt"},                 # skipped
			{"role": "user", "content": "scan example.com"},             # 1 bubble
			{"role": "assistant", "content": "On it.",
			 "tool_calls": [{"function": {"name": "nmap"}}]},             # text + 1 marker = 2
			{"role": "tool", "content": "open: 80"},                     # skipped
			{"role": "assistant", "content": "Found port 80."},          # 1 text
		]
		await app._replay_history(msgs)
		await pilot.pause(0.05)
		assert len(app._convo().children) - base == 4


def test_replay_history_renders_full_conversation():
	_run(_replay_body())


async def _toggle_cost_body():
	# Guards the cost of expanding/collapsing a runner panel: raw output renders in ONE
	# widget (not one per line), and a spinner tick repaints the header without a relayout.
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render(_card("task", "nmap", "Port scan"))
		await app._set_command("nmap x -p-", "nmap")
		for i in range(50):
			await app._render_line(f"{i}/tcp open", "nmap")
		await pilot.pause(0.05)
		p = _by_desc(app, "Port scan")
		assert p.raw_lines == 50
		raw = p.query_one(".runner-raw")
		assert len(raw.children) == 1
		assert str(raw.children[0].render()).splitlines() == [f"{i}/tcp open" for i in range(50)]

		head = p.query_one(".runner-head")
		layouts = []
		orig = head.refresh
		head.refresh = lambda *a, layout=False, **k: (layouts.append(layout), orig(*a, layout=layout, **k))[1]
		p._tick_spin()
		assert layouts and not any(layouts)
		app._finish_current()


def test_runner_toggle_cost_bounded():
	_run(_toggle_cost_body())


async def _focus_restyle_body():
	# Clicking a runner moves focus to the conversation; that must restyle the container only,
	# not re-match CSS for every widget in the conversation.
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		for k in range(5):
			await app._render(_card("task", "nmap", f"Port scan {k}"))
			for i in range(10):
				await app._render(_finding("port", "nmap", f"f{k}-{i}", port=i, host="x", ip="1.2.3.4", state="open"))
			app._finish_current()
		await pilot.pause(0.05)
		convo = app._convo()
		assert sum(1 for _ in convo.walk_children()) > 25   # headers only: the folded cards' lines are not mounted
		restyled = []
		orig = app.stylesheet.update_nodes

		def update_nodes(nodes, animate=False):
			nodes = list(nodes)
			restyled.extend(nodes)
			return orig(nodes, animate=animate)

		app.stylesheet.update_nodes = update_nodes
		convo.focus()
		await pilot.pause(0.05)
		assert app.focused is convo
		assert convo in restyled and len(restyled) <= 5


def test_conversation_focus_restyles_container_only():
	_run(_focus_restyle_body())


async def _batch_last_task_done_body():
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		# a parallel batch: two task cards render; the second is the last of the batch
		await app._render(_card("task", "httpx", "HTTP probe"))
		await app._render(_card("task", "nmap", "Port scan"))
		await pilot.pause(0.05)
		httpx = _by_desc(app, "HTTP probe")
		nmap = _by_desc(app, "Port scan")
		assert httpx.done and not nmap.done
		# a subagent's own tool result arrives while the batch still runs: no change
		await app._render({"_type": "ai", "ai_type": "tool_result", "content": "[run_task] 0 result(s)",
		                   "extra_data": {}, "_context": {"subagent": True, "session_id": "sub-1"}})
		await pilot.pause(0.05)
		assert not nmap.done
		# the batch ended: its tool results stream in before the next model call
		for _ in range(2):
			await app._render({"_type": "ai", "ai_type": "tool_result", "content": "[run_task] 0 result(s)",
			                   "extra_data": {"runner_id": "", "runner_type": "task"}, "_context": {}})
		await pilot.pause(0.05)
		# the last task is marked done now, not when the next model response arrives
		assert nmap.done


def test_batch_last_task_done_on_tool_results():
	_run(_batch_last_task_done_body())


async def _subagent_prompt_body():
	from secator.tui.widgets import SubagentRow
	from textual.widgets import Static
	app = AITUI(None, session="ai", mode="scan")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		spawn = _subspawn("A", "probe root")
		spawn["extra_data"]["objective"] = "Check the login form for SQL injection"
		await app._render(spawn)
		prompt = {"_type": "ai", "ai_type": "prompt", "_uuid": "p-A",
		          "content": "## Objective\nCheck the login form for SQL injection\n\n## Scope\nx.com",
		          "_context": {"subagent": "probe root", "session_id": "A"}}
		await app._render(prompt)
		await app._render(prompt)   # fed again at the parent level: shown once
		await pilot.pause(0.05)
		# the row in the main conversation shows the objective under its label
		row = app.query_one(SubagentRow)
		assert "Check the login form for SQL injection" in row.render().plain
		# the subagent's view starts with the prompt it was spawned with, as a user message
		users = [w.render().plain for w in app._subviews["A"].query(Static) if w.has_class("user")]
		assert len(users) == 1 and "SQL injection" in users[0], users
		# rendered as Markdown like the replies: the heading shows without its "##" marker
		assert "Objective" in users[0] and "##" not in users[0], users
		# the parent's own prompt is still not echoed a second time
		await app._render({"_type": "ai", "ai_type": "prompt", "_uuid": "p-main", "content": "hi",
		                   "_context": {"session_id": "parent"}})
		await pilot.pause(0.05)
		assert not [w for w in app._convo().query(Static) if w.has_class("user") and "hi" in w.render().plain]
		# a long objective is shortened on the row (the view holds all of it); none adds no line
		long_row = SubagentRow("probe", "B", "\n".join(f"line {i}" for i in range(10)))
		await app._append(long_row)
		text = long_row._text().plain
		assert "line 2" in text and "line 3" not in text and text.endswith("…")
		assert "\n" not in SubagentRow("probe", "C")._text().plain


def test_subagent_prompt_shown_on_row_and_in_its_view():
	_run(_subagent_prompt_body())


@pytest.mark.parametrize("choices, typed, answer", [
	(["Allow this command", "Allow all 'nmap' commands", "Deny"], "y", "Allow this command"),
	(["Allow this command", "Allow all 'nmap' commands", "Deny"], "all", "Allow all 'nmap' commands"),
	(["Allow this command", "Allow all 'nmap' commands", "Deny"], "later", "Deny"),
	(["Stop it", "Deny"], "aa", "Stop it"),   # one approval: the broadest is the only one
	([], "yes", "allow"),
	([], "aa", "allow_all"),
	([], "nope", "deny"),
])
def test_an_approval_typed_in_the_input_answers_with_one_of_its_choices(choices, typed, answer):
	assert AITUI._resolve_answer(typed, PendingAsk(threading.Event(), {}, choices, "permission")) == answer
