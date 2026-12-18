"""The ai TUI: Esc stops a turn, up / down recall sent messages, /find, the bell, and the light palette."""
import asyncio
import threading
import time

import pytest

pytest.importorskip("textual")

from rich.segment import Segment  # noqa: E402
from rich.style import Style  # noqa: E402
from rich.text import Text  # noqa: E402
from textual.color import Color  # noqa: E402
from textual.widgets import Static  # noqa: E402

from secator.ai.commands import Action  # noqa: E402
from secator.ai.interactivity import Answer  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.app import PendingAsk  # noqa: E402
from secator.tui.palette import LIGHT, LightPalette, light_terminal  # noqa: E402
from secator.tui.widgets import PromptInput, RunnerPanel  # noqa: E402


def _run(coro):
	asyncio.run(coro)


def _app():
	return AITUI(None, session="ai", mode="auto")


async def _esc_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		await pilot.press("escape")   # nothing runs: Esc does nothing
		assert app.tui_interrupted() is False
		app._set_status("Thinking")
		await pilot.press("escape")
		assert app._status_text == "Stopping"
		assert app.tui_interrupted() is True and app.tui_interrupted(clear=True) is True
		assert app.tui_interrupted() is False
		app._interrupt.set()   # a prompt shown after a stop clears it: the next turn is not stopped
		app._show_prompt("What's next?", PendingAsk(threading.Event(), {}, [], "stopped"))
		assert app.tui_interrupted() is False


def test_esc_while_the_agent_works_asks_the_runner_to_stop_the_turn():
	_run(_esc_body())


async def _recall_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		inp = app.query_one("#prompt-input", PromptInput)
		inp.focus()
		for text in ("scan example.com", "now the ports"):
			inp.text = text
			await pilot.press("enter")
		await pilot.press("up")
		assert inp.text == "now the ports"
		await pilot.press("up")
		assert inp.text == "scan example.com"
		await pilot.press("up")   # nothing older: it stays
		assert inp.text == "scan example.com"
		await pilot.press("down")
		assert inp.text == "now the ports"
		await pilot.press("down")   # past the newest: the (empty) draft is back
		assert inp.text == ""
		inp.text = "EXAMPLE"   # text typed first searches the messages sent
		await pilot.press("up")
		assert inp.text == "scan example.com"
		await pilot.press("down")   # past the newest match: the search text is back
		assert inp.text == "EXAMPLE"


def test_up_and_down_recall_the_messages_sent():
	_run(_recall_body())


async def _find_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		convo = app._convo()
		panel = RunnerPanel("task", "httpx")
		await convo.mount(Static("the first admin panel\nunrelated\nsecond admin line", classes="ai"))
		await convo.mount(panel)
		await pilot.pause(0.05)
		panel.add_finding(Text("found admin login"))   # folded card: kept aside, not mounted
		panel.add_raw("raw admin banner")
		await convo.mount(Static("unrelated line", classes="ai"))
		await pilot.pause(0.05)
		assert panel._collapsed and len(panel.pending_widgets()) == 1

		async def find(text):
			await app._slash_find(text)
			await pilot.pause(0.05)
			query, (hit, line) = app._find
			return str(hit.render()).splitlines()[line], hit

		line, found = await find("/find ADMIN")   # latest first: the folded card's line, mounted and unfolded
		assert line == "found admin login" and not panel._collapsed and panel._raw_collapsed
		assert found.has_class("find-hit")
		line, _ = await find("/find")   # the raw output above it in the card: revealed
		assert line == "raw admin banner" and not panel._raw_collapsed and not found.has_class("find-hit")
		line, _ = await find("/find")   # several lines of one reply: each is a match
		assert line == "second admin line"
		line, _ = await find("/find")
		assert line == "the first admin panel"
		line, _ = await find("/find")   # wraps around
		assert line == "found admin login"
		await app._slash_find("/find nothing-like-this")
		assert app._find == ("nothing-like-this", None)


def test_find_goes_line_by_line_and_unfolds_what_it_is_in():
	_run(_find_body())


async def _bell_body(ptype, worked, expected):
	app = _app()
	rings = []
	app.bell = lambda: rings.append(1)
	async with app.run_test(size=(100, 30)):
		app._awaiting_first_prompt = False
		app._set_status("Thinking")
		app._turn_started = time.monotonic() - worked
		app._show_prompt("?", PendingAsk(threading.Event(), {}, [], ptype))
		assert bool(rings) is expected


@pytest.mark.parametrize("ptype, worked, expected", [
	("permission", 0, True),     # an approval always rings
	("stopped", 30, True),       # the end of a long turn rings
	("stopped", 1, False),       # a quick answer does not
])
def test_bell_on_approvals_and_long_turns(ptype, worked, expected):
	_run(_bell_body(ptype, worked, expected))


@pytest.mark.parametrize("theme, colorfgbg, light", [
	("light", "", True), ("dark", "0;15", False), ("auto", "0;15", True), ("auto", "15;0", False), ("auto", "", False),
])
def test_light_terminal(monkeypatch, theme, colorfgbg, light):
	monkeypatch.setenv("COLORFGBG", colorfgbg)
	assert light_terminal(theme) is light


def test_light_palette_swaps_the_dark_theme_colors_only():
	out = LightPalette().apply([
		Segment("muted", Style(color="#6b7187", bgcolor="#171a24")),
		Segment("other", Style(color="#123456")),
		Segment("plain"),
	], Color(255, 255, 255))
	assert out[0].style.color.triplet.hex == LIGHT["#6b7187"] and out[0].style.bgcolor.triplet.hex == LIGHT["#171a24"]
	assert out[1].style.color.triplet.hex == "#123456" and out[2].style is None


def test_the_key_hint_colors_have_light_counterparts():
	assert {"#666b80", "#5995a3"} <= set(LIGHT)   # the faint grey and the key accent of the input row
	assert "#262b3a" in LIGHT   # the background of the user's messages


# ---- findings panel, lazy card bodies, the reply as it is written, and the look ----

class _Store:
	"""A findings store: counts the rows each read returns."""

	def __init__(self, docs):
		self.docs, self.read = docs, 0

	def count(self, query):
		return len(self.docs)

	def iterate(self, query, batch_size=200):
		since = (query.get("_timestamp") or {}).get("$gt")
		rows = [d for d in self.docs if since is None or d["_timestamp"] > since]
		self.read += len(rows)
		yield rows


def _finding(i, severity, stamp):
	return {"_type": "vulnerability", "_uuid": f"u{i}", "name": f"vuln {i}", "severity": severity,
	        "matched_at": f"http://h{i}.example.test", "_timestamp": stamp, "_context": {"session_id": "s"}}


async def _findings_body():
	from unittest import mock
	from textual.widgets import OptionList
	from secator.tui.app import FINDINGS_LATE
	app = _app()
	async with app.run_test(size=(140, 40)) as pilot:
		store = _Store([_finding(1, "low", 1000), _finding(2, "critical", 1001), _finding(3, "high", 1002)])
		app._findings_src = ("ws", {}, "s")
		with mock.patch("secator.query.QueryEngine", lambda *a, **k: store):
			await asyncio.to_thread(app._load_findings)
			await pilot.pause(0.5)
			found = app.query_one("#findings-list", OptionList)
			names = [str(found.get_option_at_index(i).prompt) for i in range(found.option_count)]
			assert [n.split("vuln ")[1][0] for n in names] == ["2", "3", "1"]   # worst first
			title = str(app.query_one("#findings-title").render())
			assert "Findings (3)" in title and "1 critical" in title and "1 high" in title
			store.read = 0
			await asyncio.to_thread(app._load_findings)   # nothing new: only the late window is read again
			assert store.read == 3 and app._findings_since == 1002
			store.docs = [_finding(i, "info", 1002 + FINDINGS_LATE + i) for i in range(4, 6)] + store.docs
			store.read = 0
			await asyncio.to_thread(app._load_findings)
			await pilot.pause(0.5)
			assert store.read == 5 and found.option_count == 5   # the two new ones, and the window back
		app._add_finding_rows([(_finding(9, "medium", 5000), Text("vuln 9"))])   # a finding the run shows: at once
		app._add_finding_rows([(_finding(9, "medium", 5000), Text("vuln 9"))])   # shown twice: one row
		await pilot.pause(0.5)
		assert found.option_count == 6 and str(found.get_option_at_index(2).prompt) == "vuln 9"


def test_findings_panel_reads_only_new_rows_and_sorts_by_severity():
	_run(_findings_body())


async def _lazy_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		panel = RunnerPanel("task", "httpx")
		await app._convo().mount(panel)
		await pilot.pause(0.05)
		for i in range(50):
			panel.add_finding(Text(f"line {i}"))
		await pilot.pause(0.05)
		assert len(panel.pending_widgets()) == 50 and not panel.query(".out-line")
		panel.toggle()
		await pilot.pause(0.1)
		assert not panel.pending_widgets() and len(panel.query(".out-line")) == 50


def test_a_folded_card_mounts_its_lines_when_first_unfolded():
	_run(_lazy_body())


async def _partial_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		await app._show_partial("Hel")
		await app._show_partial("Hello wor")
		await pilot.pause(0.05)
		[live] = app.query(".partial")
		assert str(live.render()) == "Hello wor"
		await app._render_ai({"_type": "ai", "ai_type": "response", "content": "Hello **world**", "_uuid": "r1"})
		await pilot.pause(0.05)
		assert not app.query(".partial") and app._partial is None
		await app._show_partial("half a reply")   # a turn that ends without its reply does not keep it
		app._show_prompt("next?", PendingAsk(threading.Event(), {}, [], "stopped"))
		await pilot.pause(0.05)
		assert not app.query(".partial")


def test_the_reply_shows_as_it_is_written_and_gives_way_to_the_full_one():
	_run(_partial_body())


async def _permission_card_body():
	from secator.tui.widgets import PermissionPrompt
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		app._show_prompt("Run this?", PendingAsk(threading.Event(), {}, [], "permission"), command="nmap -sV 10.0.0.1",
		                 ask_type="shell")
		await pilot.pause(0.1)
		card = app.query_one(PermissionPrompt)
		assert card.has_class("perm-card")
		assert str(card.query_one(".perm-tag").render()).strip() == "SHELL COMMAND"
		cmd = card.query_one(".perm-cmd").render()
		assert "nmap -sV" in str(cmd) and len({span.style for span in cmd.spans}) > 1   # highlighted


def test_an_approval_is_a_card_tagged_with_what_it_is_for():
	_run(_permission_card_body())


async def _turn_rule_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		app._set_meta(None, None, None, None, False, None, cost=0.10)
		app._turn_started, app._turn_cost = time.monotonic() - 72, 0.04
		app._show_prompt("?", PendingAsk(threading.Event(), {}, [], "permission"))   # an approval: the turn goes on
		assert not app.query(".turn-rule")
		app._show_prompt("?", PendingAsk(threading.Event(), {}, [], "stopped"))
		await pilot.pause(0.05)
		[rule] = app.query(".turn-rule")
		assert str(rule.render()).endswith("· 1m12s · $0.06")


def test_a_rule_closes_each_turn_with_its_duration_and_cost():
	_run(_turn_rule_body())


async def _tree_body():
	app = _app()
	async with app.run_test(size=(120, 30)) as pilot:
		wf = RunnerPanel("workflow", "url_crawl")
		await app._convo().mount(wf)
		for name in ("httpx", "katana", "nuclei"):
			await wf.subpanel(name)
		await pilot.pause(0.1)
		heads = [str(sp._header()) for sp in wf.subpanels.values()]
		assert [h[:3] for h in heads] == ["├─ ", "├─ ", "└─ "]
		sp = wf.subpanels["nuclei"]
		sp.count = 7
		head = str(sp._header())
		assert head.rstrip().endswith("7 findings · 0s") and len(head) >= sp.size.width - 1   # at the right end


def test_child_cards_hang_on_tree_branches_with_count_and_duration_on_the_right():
	_run(_tree_body())


async def _danger_body():
	app = _app()
	async with app.run_test(size=(140, 30)) as pilot:
		app._set_meta(True, None, None, 62.0, False, None)
		await pilot.pause(0.05)
		assert app.query_one("#input-box").has_class("dangerous")
		# the smooth block-gradient context bar: 62% of a five-cell bar = three full blocks, a partial
		# boundary cell, then dim track, followed by the percentage
		assert "███▏█ 62% context" in str(app.query_one("#meta-right").render())
		app._set_meta(False, None, None, None, False, None)
		await pilot.pause(0.05)
		assert not app.query_one("#input-box").has_class("dangerous")


def test_bypassed_guardrails_frame_the_input_in_red_and_the_context_has_a_gauge():
	_run(_danger_body())


def test_every_new_colour_has_a_light_counterpart():
	from secator.tui.render import SEVERITIES
	assert {color for _, color in SEVERITIES.values() if color.startswith("#")} <= set(LIGHT)


# ---- approvals, keys overlay, key hints, /compact ----

async def _esc_denies_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		holder, ev = {}, threading.Event()
		offers = ["Allow this command", "Allow all 'nmap' commands", "Deny"]
		app._show_prompt("Run this?", PendingAsk(ev, holder, offers, "permission"), command="nmap -sV x", ask_type="shell")
		await pilot.pause(0.2)
		labels = [str(o.prompt) for o in app.query_one(".perm-card .choice-list")._options]
		assert labels == offers
		await pilot.press("escape")
		await pilot.pause(0.05)
		assert ev.is_set() and holder.get("value") == "Deny"   # the choice at the position picked


def test_esc_on_an_approval_denies_it():
	_run(_esc_denies_body())


async def _keys_body():
	from secator.tui.widgets import KeysScreen
	app = _app()
	async with app.run_test(size=(110, 40)) as pilot:
		app._awaiting_first_prompt = False
		inp = app.query_one("#prompt-input", PromptInput)
		inp.focus()
		inp.text = "why"
		await pilot.press("question_mark")   # inside a message: typed
		assert "?" in inp.text and not isinstance(app.screen, KeysScreen)
		inp.text = ""
		await pilot.press("question_mark")
		await pilot.pause(0.05)
		assert isinstance(app.screen, KeysScreen) and inp.text == ""
		assert "/compact" in str(app.screen.query_one(Static).render())
		await pilot.press("down")   # scrolls, stays open
		assert isinstance(app.screen, KeysScreen)
		await pilot.press("x")
		await pilot.pause(0.05)
		assert not isinstance(app.screen, KeysScreen)


def test_question_mark_in_an_empty_input_shows_the_keys():
	_run(_keys_body())


async def _hints_body():
	app = _app()
	async with app.run_test(size=(120, 30)) as pilot:
		hints = app.query_one("#key-hints")
		assert str(hints.render()) == "↑ recall · / commands · ? keys"
		keys = app._key_hints()
		assert [keys.plain[span.start:span.end] for span in keys.spans] == ["↑", "/", "?"]   # the keys stand out
		app._set_status("Thinking")
		await pilot.pause(0.05)
		assert str(hints.render()) == "esc stop · enter steer"
		app._set_status("", False)
		await pilot.pause(0.05)
		assert str(hints.render()) == "↑ recall · / commands · ? keys"


def test_the_key_hints_follow_what_the_agent_does():
	_run(_hints_body())


async def _hints_row_body():
	app = _app()
	async with app.run_test(size=(120, 30)) as pilot:
		inp = app.query_one("#prompt-input", PromptInput)
		placeholder, hints = app.query_one("#input-placeholder"), app.query_one("#key-hints")
		inp.blur()
		await pilot.pause(0.05)
		assert str(placeholder.render()) == "Message…" and placeholder.display
		assert placeholder.region.y == hints.region.y == inp.region.y   # one row
		assert not placeholder.region.overlaps(hints.region)            # the placeholder never hides the keys
		assert hints.region.right == app.query_one("#input-box").region.right and hints.region.height == 1
		right = hints.region
		inp.focus()
		await pilot.pause(0.05)
		assert not placeholder.display and hints.region == right       # the keys stay put on focus
		assert not hints.region.overlaps(inp.region)                    # beside the input: the cursor shows
		await pilot.press("h", "i")
		await pilot.pause(0.05)
		assert inp.text == "hi" and not hints.display                  # typing gives the input the whole row


def test_placeholder_left_and_key_hints_pinned_right():
	_run(_hints_row_body())


async def _hints_narrow_body():
	app = _app()
	async with app.run_test(size=(30, 30)) as pilot:
		await pilot.pause(0.05)
		assert app.query_one("#key-hints").region.height == 1   # a narrow terminal clips, never wraps


def test_key_hints_never_wrap_when_narrow():
	_run(_hints_narrow_body())


async def _compact_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		assert await app._dispatch_slash("/compact")   # while the agent works: at its next step
		assert app.tui_poll_control() == {"compact": True}
		holder, ev = {}, threading.Event()
		app._show_prompt("What next?", PendingAsk(ev, holder, [], "stopped", commands=True))
		await pilot.pause(0.05)
		assert await app._dispatch_slash("/compact")   # at the end of a turn: the answer
		assert ev.is_set() and holder.get("value") == Answer("", action=Action.COMPACT)


def test_compact_runs_now_at_the_end_of_a_turn_else_at_the_next_step():
	_run(_compact_body())


# ---- review follow-ups ----

async def _finding_changes_body():
	from textual.widgets import OptionList
	app = _app()
	async with app.run_test(size=(140, 40)) as pilot:
		app._findings_since = 0.0
		app._add_finding_rows([(_finding(1, "low", 1), Text("vuln 1 low")), (_finding(2, "high", 2), Text("vuln 2"))])
		await pilot.pause(0.5)
		app._add_finding_rows([(_finding(1, "critical", 1), Text("vuln 1 critical"))])   # the finding was updated
		await pilot.pause(0.5)
		found = app.query_one("#findings-list", OptionList)
		assert [str(found.get_option_at_index(i).prompt) for i in range(2)] == ["vuln 1 critical", "vuln 2"]
		title = str(app.query_one("#findings-title").render())
		assert "1 critical" in title and "low" not in title


def test_a_finding_that_changes_updates_its_row_and_the_counts():
	_run(_finding_changes_body())


async def _literal_labels_body():
	app = _app()
	async with app.run_test(size=(120, 30)) as pilot:
		app._awaiting_first_prompt = False
		offers = ["Allow read(/srv/[/].txt)", "Allow read(/srv/[red]x/*, sub-folders included)", "Deny"]
		app._show_prompt("Read?", PendingAsk(threading.Event(), {}, offers, "permission"), command="/srv/[/].txt",
		                 ask_type="read")
		await pilot.pause(0.2)
		labels = [str(o.prompt) for o in app.query_one(".perm-card .choice-list")._options]
		assert labels == offers


def test_approval_labels_are_shown_as_typed():
	_run(_literal_labels_body())


async def _keys_paging_body():
	from textual.containers import VerticalScroll
	from secator.tui.widgets import KeysScreen
	app = _app()
	async with app.run_test(size=(100, 16)) as pilot:
		app.push_screen(KeysScreen(Text("\n".join(f"line {i}" for i in range(80)))))
		await pilot.pause(0.05)
		await pilot.press("end")
		await pilot.pause(0.05)
		assert isinstance(app.screen, KeysScreen) and app.screen.query_one(VerticalScroll).scroll_y > 0


def test_page_keys_scroll_the_keys_overlay():
	_run(_keys_paging_body())


async def _esc_during_approved_command_body():
	app = _app()
	async with app.run_test(size=(100, 30)) as pilot:
		app._awaiting_first_prompt = False
		app._turn_started = time.monotonic()   # a turn runs; an approval was answered, the status is blank
		app._set_status("", False)
		await pilot.press("escape")
		assert app.tui_interrupted() is True


def test_esc_stops_a_turn_whose_status_is_blank():
	_run(_esc_during_approved_command_body())
