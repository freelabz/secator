"""A history sent to the model never starts on a tool result whose call was dropped."""
from unittest.mock import patch

from secator.ai.history import ChatHistory, _repair_orphan_tool_uses


def test_leading_tool_results_are_dropped_and_the_system_message_kept():
	msgs = [
		{"role": "system", "content": "s"},
		{"role": "tool", "tool_call_id": "t1", "content": "{}"},
		{"role": "tool", "tool_call_id": "t2", "content": "{}"},
		{"role": "user", "content": "u"},
	]
	assert _repair_orphan_tool_uses(msgs, complete=False) == 2
	assert [m["role"] for m in msgs] == ["system", "user"]


def test_repair_drops_a_leading_tool_result():
	msgs = [{"role": "tool", "tool_call_id": "t1", "content": "{}"}, {"role": "user", "content": "u"}]
	assert _repair_orphan_tool_uses(msgs) == 1
	assert msgs[0]["role"] == "user"


def test_trim_drops_the_result_of_a_call_the_trimmer_dropped():
	history = ChatHistory(model="test-model")
	history.set_system("sys")
	history.messages.append({
		"role": "assistant", "tool_calls": [{"id": "t1", "function": {"name": "noop", "arguments": "{}"}}]})
	history.add_tool_result("noop", "t1", "{}")
	history.add_user("u1")
	history.add_assistant("a1")
	kept_by_the_trimmer = [history.messages[0], history.messages[2], history.messages[3], history.messages[4]]
	with patch('litellm.utils.trim_messages', return_value=kept_by_the_trimmer):
		out = history.trim(100)
	assert [m["role"] for m in out if m["role"] != "system"][0] == "user"
	assert not any(m["role"] == "tool" for m in out)
