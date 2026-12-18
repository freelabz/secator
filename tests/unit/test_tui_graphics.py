"""TUI graphics: robot-head subagent rows (animated while running, fixed check once done), the dim
subagent-handback line, the shield on a Blocked card, and the meta bar's iterations + smooth context bar."""
import asyncio
import re

import pytest

pytest.importorskip("textual")

from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.app import TUIApp  # noqa: E402
from secator.tui.widgets import BlockPanel, RunnerPanel, SubagentRow  # noqa: E402
from textual.widgets import Static  # noqa: E402


def _strip(markup: str) -> str:
	return re.sub(r"\[/?[^\]]*\]", "", markup)


# ---- SubagentRow: robot head + status slot ----
async def _subagent_glyph_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:   # a SubagentRow needs an active app to render
		await pilot.pause(0.05)
		row = SubagentRow("Verify DVWA login", "sub-1")
		line = row._text().plain.splitlines()[0]
		# the robot head is always the prefix; the status slot spins (a card spinner frame) while running
		assert line.startswith("🤖 ") and "(subagent)" in line and line.rstrip().endswith("· open")
		glyph, _ = row._status()
		assert glyph in RunnerPanel._SPIN and not row.done
		row.mark_done()
		glyph, style = row._status()
		# once the subagent hands back the slot is a fixed green check (same as the runner cards)
		assert glyph == "✓" and "#3fb950" in style and row.done
		assert "🤖 ✓ " in row._text().plain
		# elapsed is formatted like the cards ('6m43s')
		row._started -= 403
		assert row.elapsed_text() == "6m43s"


def test_subagent_row_robot_head_and_status_glyph():
	asyncio.run(_subagent_glyph_body())


# ---- the dim handback line in the main conversation ----
def _ai(at, content="", ctx=None, **ed):
	return {"_type": "ai", "ai_type": at, "content": content, "extra_data": ed,
	        "_context": {"session_id": "root", **(ctx or {})}}


async def _handback_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render(_ai("task", "subagent", description="Enumerate services",
		                      subagent="Enumerate services", subagent_session_id="sub-1", objective="scan"))
		await app._render(_ai("response", "done", subagent_session_id="sub-1", usage={}))
		await pilot.pause(0.05)
		rows = list(app.query(SubagentRow))
		assert rows and rows[0].done, "the subagent row is marked done on handback"
		notes = [n.render().plain for n in app._convo().query(Static)
		         if n.has_class("note") and "subagent completed" in n.render().plain]
		assert len(notes) == 1, notes
		assert notes[0].startswith("Background subagent completed · Enumerate services · took "), notes


def test_handback_line_is_shown_once_in_the_main_conversation():
	asyncio.run(_handback_body())


# ---- Blocked card shield ----
async def _blocked_body():
	app = AITUI(None, session="ai", mode="auto")
	async with app.run_test(size=(120, 40)) as pilot:
		await pilot.pause(0.05)
		await app._render_block("rm -rf / on the host", reason="target out of scope", command="rm -rf /")
		await pilot.pause(0.05)
		head = app.query_one(BlockPanel).query_one(".runner-head").render().plain
		assert head.startswith("🛡 Blocked ") and "rm -rf / on the host" in head, head


def test_blocked_card_has_a_shield():
	asyncio.run(_blocked_body())


# ---- meta bar: iterations segment + smooth context bar (pure helpers) ----
def test_iterations_segment_formats_and_hides():
	assert _strip(TUIApp._iters_text(7, 25)).startswith("iterations: 7/25")
	assert TUIApp._iters_text(None, 25) == ""      # unknown current iteration -> hidden
	assert TUIApp._iters_text(3, None) == ""       # no budget yet -> hidden
	# a colour distinct from the context %'s grey/amber/red
	assert "#7aa2d6" in TUIApp._iters_text(1, 10) and "#7aa2d6" not in TUIApp._pct_text(42)


def test_context_bar_is_a_smooth_five_cell_gradient():
	# empty / full are five solid cells (dim track vs coloured fill); a mid value fills with a partial cell
	assert _strip(TUIApp._pct_text(0)).startswith("█████ 0%")
	assert _strip(TUIApp._pct_text(100)).startswith("█████ 100%")
	bar = _strip(TUIApp._pct_text(62)).split()[0]
	assert len(bar) == 5 and bar == "███▏█"      # 3 full, an eighth-block boundary, 1 track cell
