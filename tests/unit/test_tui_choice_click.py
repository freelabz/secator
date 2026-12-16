"""A click reaching a choice prompt's list after the prompt was removed must not crash."""
import pytest

pytest.importorskip("textual")

from secator.tui.widgets import _ChoiceOptions, _ChoiceSelections  # noqa: E402


@pytest.mark.parametrize("cls,items", [(_ChoiceOptions, ["yes", "no"]), (_ChoiceSelections, [("a", 1)])])
def test_focus_on_click_without_parent(cls, items):
	options = cls(*items)
	assert options.parent is None
	assert options.focus_on_click() is True
	assert options._focusing_click is False


def test_multi_select_marks_chosen_entries_with_a_check():
	from textual.app import App

	class _Host(App):
		def compose(self):
			yield _ChoiceSelections(("Acme web", 0), ("Acme api", 1))

	async def run():
		app = _Host()
		async with app.run_test(size=(40, 6)) as pilot:
			sel = app.query_one(_ChoiceSelections)
			await pilot.pause(0.05)
			assert [sel.render_line(y).text.lstrip()[0] for y in range(2)] == ["○", "○"]
			sel.select(1)
			await pilot.pause(0.05)
			assert [sel.render_line(y).text.lstrip()[0] for y in range(2)] == ["○", "✓"]

	import asyncio
	asyncio.run(run())
