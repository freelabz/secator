"""Integration tests for tool calling flow."""
import json
import types
from unittest.mock import patch

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED.get('ai', False), reason='ai addon not installed')


def _tool_call(call_id, name, args):
	return types.SimpleNamespace(id=call_id, function=types.SimpleNamespace(name=name, arguments=json.dumps(args)))


def _execute(tool_calls):
	"""Run a batch as a dry run, every tool offered, permission checks off: (the items it yielded, its outcome)."""
	from secator.ai.tools.base import TOOLS_BY_NAME, ActionContext
	from secator.ai.tools.pipeline import execute
	ctx = ActionContext(targets=[], model="test-model", dry_run=True, dangerous=True, subagent=True,
	                    tools=set(TOOLS_BY_NAME))
	batch, items = execute(tool_calls, ctx), []
	while True:
		try:
			items.append(next(batch))
		except StopIteration as done:
			return items, done.value


class TestToolCallFlow:
	"""Test tool_calls are admitted as calls and dispatched."""

	def test_single_tool_call_dispatched(self):
		_, outcome = _execute([_tool_call("c1", "run_shell", {"command": "curl http://example.com"})])
		call, = outcome.ran
		assert (call.name, call.id) == ("run_shell", "c1")
		assert dict(call) == {"command": "curl http://example.com"}
		assert [(r.call.id, r.kind) for r in outcome.results] == [("c1", "ok")]

	def test_multiple_tool_calls_create_batch(self):
		_, outcome = _execute([
			_tool_call("c1", "run_task", {"name": "nmap", "targets": ["10.0.0.1"]}),
			_tool_call("c2", "run_task", {"name": "nmap", "targets": ["10.0.0.2"]}),
		])
		assert [call.name for call in outcome.ran] == ["run_task", "run_task"]
		assert sorted(r.call.id for r in outcome.results) == ["c1", "c2"]

	def test_unknown_tool_call_skipped(self):
		items, outcome = _execute([_tool_call("c1", "nonexistent_tool", {"arg": "val"})])
		assert outcome.ran == []
		assert [(r.call.id, r.kind) for r in outcome.results] == [("c1", "unknown")]
		assert "unknown tool 'nonexistent_tool'" in outcome.results[0].content
		assert [i.extra_data["error"] for i in items] == [True]

	def test_tool_call_preserves_all_fields(self):
		from secator.ai.tools import TOOLS_BY_NAME
		args = {"_type": "vulnerability", "name": "SQLi", "severity": "critical", "matched_at": "http://example.com/login"}
		seen = []

		def run(call, ctx):
			seen.append(dict(call))
			yield from ()

		with patch.object(TOOLS_BY_NAME["add_finding"], "run", run):
			_execute([_tool_call("c1", "add_finding", args)])
		assert seen == [args]


class TestToolCallHistoryFormat:
	"""Test tool results are added to history in correct format."""

	def test_assistant_tool_calls_format(self):
		from secator.ai.history import ChatHistory
		history = ChatHistory()
		tool_calls = [{
			"id": "call_abc", "type": "function",
			"function": {"name": "run_shell", "arguments": '{"command": "ls"}'}
		}]
		history.messages.append({"role": "assistant", "content": "thinking...", "tool_calls": tool_calls})
		msg = history.messages[-1]
		assert msg["role"] == "assistant"
		assert msg["content"] == "thinking..."
		assert msg["tool_calls"] == tool_calls

	def test_tool_result_format(self):
		from secator.ai.history import ChatHistory
		history = ChatHistory()
		history.add_tool_result("run_task", "call_abc", '{"task":"nmap","status":"success","count":5}')
		msg = history.messages[-1]
		assert msg["role"] == "tool"
		assert msg["tool_call_id"] == "call_abc"
