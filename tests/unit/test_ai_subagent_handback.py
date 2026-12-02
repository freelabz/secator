"""Every way a subagent run ends hands a summary back to the parent.

A real parent ``ai`` task spawns a real subagent (json driver, in-process). ``call_llm`` is a scripted model:
no network. The parent spawns the subagent, then reads the tool result it got.
"""
import itertools
from unittest.mock import patch

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

if ADDONS_ENABLED['ai']:
	from secator.ai.llm import Reply
	from tests.unit.test_ai_subagent_placeholders import _call


def handback(tmp_path, child, max_iterations=3):
	"""The tool result the parent reads; ``child(turn)`` plays the subagent's replies."""
	from secator.config import CONFIG
	from secator.tasks.ai import ai as AiTask
	ids, results = itertools.count(), []

	def model(messages, *args, **kwargs):
		turn = sum(1 for m in messages if m.get("role") == "assistant")
		if "<subagent>" in messages[0]["content"]:
			step = child(turn)
			return step if isinstance(step, Reply) else _call(next(ids), *step)
		if turn == 0:
			return _call(next(ids), "run_subagent", {
				"objective": "Check the login page", "targets": ["app.example.com"], "description": "Check login",
				"mode": "exploit", "background": False})
		results.append([m for m in messages if m.get("role") == "tool"][-1]["content"])
		return _call(next(ids), "stop", {"reason": "parent done"})

	task = AiTask(["app.example.com"], prompt="test app.example.com", mode="scan", model="gpt-4o", api_key="test",
	              interactive=False, dangerous=True, driver="json", sensitive=False, max_iterations=max_iterations,
	              sync=True, print_item=False, print_line=False, quiet=True)
	with patch.object(CONFIG.dirs, "reports", tmp_path), patch("secator.ai.agent.call_llm", model):
		with patch("secator.ai.tools.subagent._evidence", return_value=""):
			list(task)
	assert results, "the parent never got the subagent's tool result"
	return results[0]


def test_stop_reason_is_the_summary(tmp_path):
	result = handback(tmp_path, lambda turn: ("stop", {"reason": "Login is vulnerable to SQLi, exploited"}))
	assert result.startswith("<workspace_data>")  # written from what the subagent read: data
	assert "Login is vulnerable to SQLi, exploited" in result and "no summary" not in result


def test_turn_cap_hands_back_its_findings(tmp_path):
	def child(turn):
		if turn == 0:
			return ("add_finding", {"_type": "vulnerability", "name": "Weak login", "severity": "high",
			                        "matched_at": "http://app.example.com/login"})
		return ("query_workspace", {"query": {"_type": "vulnerability"}})
	result = handback(tmp_path, child, max_iterations=2)
	assert "(subagent produced no summary)" in result
	assert "Produced 1 finding(s): vulnerability http://app.example.com/login -> Weak login" in result


def test_model_error_is_handed_back(tmp_path):
	result = handback(tmp_path, lambda turn: Reply(stop="error", error="provider exploded", model="gpt-4o"))
	assert "(subagent produced no summary)" in result
	assert "Last errors: " in result and "provider exploded" in result
