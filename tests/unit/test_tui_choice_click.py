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
