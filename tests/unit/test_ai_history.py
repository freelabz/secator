# tests/unit/test_ai_history.py
import copy
import json
import unittest
from unittest.mock import patch

import pytest

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.history import ChatHistory


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestChatHistory(unittest.TestCase):

	def test_set_system_replaces_existing(self):
		history = ChatHistory()
		history.set_system("old prompt")
		history.add_user("user msg")
		history.set_system("new prompt")

		messages = history.to_messages()
		self.assertEqual(len(messages), 2)
		self.assertEqual(messages[0]["role"], "system")
		self.assertEqual(messages[0]["content"], "new prompt")

	def test_set_system_inserts_when_missing(self):
		history = ChatHistory()
		history.add_user("user msg")
		history.set_system("inserted prompt")

		messages = history.to_messages()
		self.assertEqual(len(messages), 2)
		self.assertEqual(messages[0]["role"], "system")
		self.assertEqual(messages[0]["content"], "inserted prompt")
		self.assertEqual(messages[1]["role"], "user")

	def test_add_user_json(self):
		history = ChatHistory()
		history.add_user('{"targets":["example.com"]}')

		messages = history.to_messages()
		self.assertEqual(messages[0]["role"], "user")
		self.assertIn("targets", messages[0]["content"])

	def test_add_assistant(self):
		history = ChatHistory()
		history.add_assistant("Analysis here.\n\n```json\n[{\"action\":\"done\"}]\n```")

		messages = history.to_messages()
		self.assertEqual(messages[0]["role"], "assistant")
		self.assertIn("Analysis", messages[0]["content"])

	def test_to_messages_returns_list(self):
		history = ChatHistory()
		history.set_system("sys")
		history.add_user("user")
		history.add_assistant("assistant")

		messages = history.to_messages()
		self.assertIsInstance(messages, list)
		self.assertEqual(len(messages), 3)

	def test_to_messages_returns_copy(self):
		"""Ensure to_messages returns a copy, not the original list."""
		history = ChatHistory()
		history.add_user("test")

		messages = history.to_messages()
		messages.append({"role": "user", "content": "extra"})

		# Original should be unchanged
		self.assertEqual(len(history.to_messages()), 1)

	def test_trim_drops_oldest_messages(self):
		"""Trim drops messages to fit under token limit."""
		history = ChatHistory()
		history.set_system("s" * 40)
		history.add_user("u" * 40)
		for i in range(10):
			history.add_user(f"msg{i} " + "x" * 200)

		original_count = len(history.messages)
		trimmed = history.trim(max_tokens=100)

		# Some messages should have been dropped
		self.assertLess(len(trimmed), original_count)
		self.assertEqual(len(history.messages), len(trimmed))
		# System prompt preserved (litellm preserves system messages)
		self.assertEqual(history.messages[0]["role"], "system")
		self.assertEqual(history.messages[0]["content"], "s" * 40)

	def test_trim_sanitizes_none_content_before_trimmer(self):
		"""Messages with content=None (assistant tool-call turns) must never reach
		trim_messages as None — litellm's shorten path does len(content) and crashes
		with 'object of type NoneType has no len()'. trim() coerces them to "".
		"""
		history = ChatHistory()
		history.set_system("s")
		history.add_user("u")
		# assistant turn carrying only tool_calls -> content is None
		history.messages.append({"role": "assistant", "tool_calls": [
			{"id": "1", "type": "function", "function": {"name": "q", "arguments": "{}"}}
		]})
		history.add_tool_result("q", "1", "result")

		captured = {}

		def fake_trim(messages, max_tokens):
			captured["messages"] = [dict(m) for m in messages]  # as the trimmer saw them
			# replicate litellm's crashing operation to prove it no longer crashes
			for m in messages:
				if m.get("role") != "system":
					_ = len(m["content"])  # would raise TypeError on None
			return messages

		with patch("litellm.utils.trim_messages", side_effect=fake_trim):
			history.trim(max_tokens=1000)  # must not raise

		self.assertTrue(all(m.get("content") is not None for m in captured["messages"]))

	def test_trim_does_not_leave_empty_content_on_tool_call_turns(self):
		"""The "" coercion is for the trimmer only: the kept tool-call turn goes back to
		having no content (some Chat-to-Responses converters read "" as a text message
		and drop the calls, orphaning the tool results that follow)."""
		history = ChatHistory()
		history.add_user("u")
		history.messages.append({"role": "assistant", "tool_calls": [
			{"id": "1", "type": "function", "function": {"name": "stop", "arguments": "{}"}}
		]})
		history.add_tool_result("stop", "1", "ok")
		trimmed = history.trim(max_tokens=100000)
		self.assertNotIn("content", trimmed[1])
		self.assertNotIn("content", history.messages[1])
		self.assertEqual(trimmed[1]["tool_calls"][0]["id"], "1")

	def test_trim_survives_trimmer_exception(self):
		"""A crash inside trim_messages must not propagate and kill the AI loop —
		trim() degrades to the (sanitized) untrimmed history instead.
		"""
		history = ChatHistory()
		history.set_system("s")
		history.add_user("u")

		with patch("litellm.utils.trim_messages", side_effect=RuntimeError("boom")):
			out = history.trim(max_tokens=1000)  # must not raise

		self.assertEqual(len(out), 2)

	def test_to_messages_with_max_tokens_total(self):
		"""to_messages with max_tokens_total trims messages."""
		history = ChatHistory()
		history.set_system("s" * 40)
		history.add_user("u" * 40)
		for i in range(20):
			history.add_user("x" * 400)

		original_count = len(history.messages)
		self.assertEqual(original_count, 22)

		messages = history.to_messages(max_tokens_total=500)

		# Some messages should have been dropped
		self.assertLess(len(messages), original_count)
		# System prompt preserved (litellm preserves system messages)
		self.assertEqual(messages[0]["role"], "system")
		self.assertEqual(messages[0]["content"], "s" * 40)

	def test_to_messages_no_truncation_when_under_limit(self):
		"""to_messages with max_tokens_total does nothing when under limit."""
		history = ChatHistory()
		history.set_system("short")
		history.add_user("msg")

		messages = history.to_messages(max_tokens_total=500)
		self.assertEqual(len(messages), 2)

	@patch('secator.ai.history.get_context_window')
	def test_to_messages_caps_budget_to_small_window(self, mock_get_ctx):
		"""M3: a flat max_tokens_total is capped to a small model's window."""
		mock_get_ctx.return_value = 8000  # small-window model

		history = ChatHistory()
		history.model = "small-model"
		history.set_system("s" * 40)
		for i in range(40):
			history.add_user("x" * 4000)  # long history, well over 8k tokens

		original_count = len(history.messages)
		# Flat 100k cap would NOT trim on a real 8k model without this fix.
		messages = history.to_messages(max_tokens_total=100000)

		self.assertLess(len(messages), original_count)  # trimmed to fit the window
		self.assertEqual(messages[0]["role"], "system")

	@patch('secator.ai.history.get_context_window')
	def test_to_messages_no_explicit_cap_uses_window(self, mock_get_ctx):
		"""M3: with max_tokens_total=0 and a model, trim to the window-derived budget."""
		mock_get_ctx.return_value = 8000

		history = ChatHistory()
		history.model = "small-model"
		history.set_system("s" * 40)
		for i in range(40):
			history.add_user("x" * 4000)

		original_count = len(history.messages)
		messages = history.to_messages()  # no explicit cap

		self.assertLess(len(messages), original_count)

	@patch('secator.ai.history.get_context_window')
	def test_to_messages_large_window_matches_flat_budget(self, mock_get_ctx):
		"""M3: on a large-window model the flat cap is honored (no over-trim)."""
		mock_get_ctx.return_value = 200000  # window - reserve (191808) > 100k cap

		history = ChatHistory()
		history.model = "big-model"
		history.set_system("short")
		history.add_user("small message")

		with patch.object(history, 'trim', wraps=history.trim) as spy:
			history.to_messages(max_tokens_total=100000)
			# Budget = min(100000, 200000 - 8192) = 100000, unchanged by the window.
			spy.assert_called_once_with(100000)

	@patch('secator.ai.history.get_context_window')
	def test_to_messages_window_cap_preserves_tool_pairs(self, mock_get_ctx):
		"""M3 + H2: window-capped trim never leaves a leading orphan tool_result."""
		mock_get_ctx.return_value = 8000

		history = ChatHistory()
		history.model = "small-model"
		history.set_system("s" * 40)
		for i in range(30):
			tool_calls = [{"id": f"call_{i}", "type": "function",
						   "function": {"name": "nmap", "arguments": "{}"}}]
			history.messages.append({"role": "assistant", "content": "x" * 2000, "tool_calls": tool_calls})
			history.add_tool_result("nmap", f"call_{i}", "y" * 2000)

		messages = history.to_messages(max_tokens_total=100000)

		# First non-system message must not be an orphan tool result.
		non_system = [m for m in messages if m["role"] != "system"]
		if non_system:
			self.assertNotEqual(non_system[0]["role"], "tool")

	def test_to_messages_repairs_forward_orphan_tool_call(self):
		"""A tool_call with no matching tool_result (e.g. stop/add_vuln_poc,
		whose handlers append no tool_result) gets a synthetic tool_result inserted
		before it reaches the LLM — else the model degrades. The live history is
		left untouched (repair happens on the returned copy)."""
		history = ChatHistory()
		history.add_user("find vulns")
		history.messages.append({
			"role": "assistant", "tool_calls": [{"id": "call_fu", "type": "function",
					"function": {"name": "stop", "arguments": "{}"}}]})
		history.add_user("Exploit the first one")  # answer arrives as a user turn

		msgs = history.to_messages()

		# A tool result for call_fu is synthesized, sitting between the assistant
		# tool_call and the following user turn (valid transcript).
		roles = [m["role"] for m in msgs]
		self.assertIn("tool", roles)
		tool_msgs = [m for m in msgs if m["role"] == "tool"]
		self.assertEqual(tool_msgs[0].get("tool_call_id"), "call_fu")
		assistant_idx = next(i for i, m in enumerate(msgs) if m["role"] == "assistant")
		tool_idx = next(i for i, m in enumerate(msgs) if m["role"] == "tool")
		self.assertEqual(tool_idx, assistant_idx + 1)

		# Live history must NOT have gained the synthetic tool message.
		self.assertNotIn("tool", [m["role"] for m in history.messages])

	def test_to_messages_no_truncation_when_zero(self):
		"""to_messages without max_tokens_total does not truncate."""
		history = ChatHistory()
		history.set_system("s" * 40)
		history.add_user("u" * 40)
		for i in range(20):
			history.add_user("x" * 400)

		messages = history.to_messages()
		# All messages returned (no truncation)
		self.assertEqual(len(messages), 22)

	@patch('litellm.token_counter')
	def test_count_tokens_uses_litellm(self, mock_token_counter):
		"""count_tokens uses litellm.token_counter for accurate counting."""
		mock_token_counter.return_value = 42

		history = ChatHistory()
		history.add_user("test message")

		tokens = history.count_tokens("gpt-4")

		mock_token_counter.assert_called_once()
		self.assertEqual(tokens, 42)

	@patch('litellm.token_counter')
	def test_count_tokens_caches_result(self, mock_token_counter):
		"""count_tokens caches result and reuses on second call."""
		mock_token_counter.return_value = 100

		history = ChatHistory()
		history.add_user("test message")

		# First call - should hit litellm
		tokens1 = history.count_tokens("gpt-4")
		# Second call - should use cache
		tokens2 = history.count_tokens("gpt-4")

		# litellm called only once due to caching
		self.assertEqual(mock_token_counter.call_count, 1)
		self.assertEqual(tokens1, 100)
		self.assertEqual(tokens2, 100)

	@patch('litellm.token_counter')
	def test_count_tokens_invalidates_cache_on_model_change(self, mock_token_counter):
		"""count_tokens recounts when model changes."""
		mock_token_counter.side_effect = [100, 120]

		history = ChatHistory()
		history.add_user("test message")

		tokens1 = history.count_tokens("gpt-4")
		tokens2 = history.count_tokens("claude-3")  # Different model

		self.assertEqual(mock_token_counter.call_count, 2)
		self.assertEqual(tokens1, 100)
		self.assertEqual(tokens2, 120)

	def test_count_tokens_requires_model(self):
		"""count_tokens raises ValueError when no model provided."""
		history = ChatHistory()
		history.add_user("test")

		with self.assertRaises(ValueError) as ctx:
			history.count_tokens()
		self.assertIn("Model required", str(ctx.exception))

	@patch('litellm.token_counter')
	def test_count_tokens_uses_instance_model(self, mock_token_counter):
		"""count_tokens uses self.model when no model argument provided."""
		mock_token_counter.return_value = 50

		history = ChatHistory()
		history.model = "gpt-4"
		history.add_user("test")

		tokens = history.count_tokens()  # No model argument

		mock_token_counter.assert_called_once()
		self.assertEqual(tokens, 50)

	@patch('litellm.token_counter')
	def test_set_system_invalidates_token_cache(self, mock_token_counter):
		"""set_system invalidates cached token count for system message."""
		mock_token_counter.return_value = 50

		history = ChatHistory()
		history.set_system("old prompt")

		# Count tokens - this caches the count
		history.count_tokens("gpt-4")
		self.assertEqual(mock_token_counter.call_count, 1)

		# Change system prompt
		history.set_system("new longer prompt")

		# Count again - should recount since cache invalidated
		history.count_tokens("gpt-4")
		self.assertEqual(mock_token_counter.call_count, 2)

	@patch('litellm.get_model_info')
	def test_get_context_window_returns_model_limit(self, mock_get_model_info):
		"""get_context_window returns model's max input tokens."""
		from secator.ai.history import get_context_window

		mock_get_model_info.return_value = {"max_input_tokens": 128000}

		result = get_context_window("gpt-4")

		mock_get_model_info.assert_called_once_with("gpt-4")
		self.assertEqual(result, 128000)

	@patch('litellm.get_model_info')
	def test_get_context_window_fallback_on_error(self, mock_get_model_info):
		"""get_context_window returns default on error."""
		from secator.ai.history import get_context_window

		mock_get_model_info.side_effect = Exception("API error")

		result = get_context_window("unknown-model")

		from secator.config import CONFIG
		self.assertEqual(result, CONFIG.addons.ai.context_window)  # Config-driven default fallback

	def test_constants_defined(self):
		"""Verify constants are defined."""
		from secator.ai.history import output_token_reservation, COMPACTION_THRESHOLD_PCT

		self.assertEqual(output_token_reservation(), 16384)
		self.assertEqual(COMPACTION_THRESHOLD_PCT, 85)

	@patch('secator.ai.history.get_context_window')
	@patch('litellm.token_counter')
	def test_should_compact_below_threshold(self, mock_token_counter, mock_get_ctx):
		"""should_compact returns False when under threshold."""
		mock_get_ctx.return_value = 100000
		mock_token_counter.return_value = 1000  # 1% used

		history = ChatHistory()
		history.add_user("test")

		self.assertFalse(history.should_compact("gpt-4"))

	@patch('secator.ai.history.get_context_window')
	@patch('litellm.token_counter')
	def test_should_compact_above_threshold(self, mock_token_counter, mock_get_ctx):
		"""should_compact returns True when over threshold."""
		mock_get_ctx.return_value = 100000
		# Usable = 100000 - 8192 = 91808
		# 85% of 91808 = 78037
		mock_token_counter.return_value = 80000  # Over 85%

		history = ChatHistory()
		history.add_user("test")

		self.assertTrue(history.should_compact("gpt-4"))

	@patch('secator.ai.history.get_context_window')
	@patch('litellm.token_counter')
	def test_get_action_budget_caps_at_max(self, mock_token_counter, mock_get_ctx):
		"""get_action_budget caps at MAX_ACTION_TOKENS when plenty available."""
		mock_get_ctx.return_value = 200000
		mock_token_counter.return_value = 1000  # Very little used

		history = ChatHistory()
		history.add_user("test")

		budget = history.get_action_budget("gpt-4")

		# Should cap at 10000 even though much more is available
		self.assertEqual(budget, 10000)

	@patch('secator.ai.history.get_context_window')
	@patch('litellm.token_counter')
	def test_get_action_budget_uses_half_available(self, mock_token_counter, mock_get_ctx):
		"""get_action_budget uses 50% of available when constrained."""
		mock_get_ctx.return_value = 58192
		# Usable = 58192 - 16384 = 41808
		# Used = 35000
		# Available = 41808 - 35000 = 6808
		# Half = 3404
		mock_token_counter.return_value = 35000

		history = ChatHistory()
		history.add_user("test")

		budget = history.get_action_budget("gpt-4")

		# Should be 50% of available (3404), less than max (10000)
		self.assertEqual(budget, 3404)

	@patch('litellm.token_counter')
	def test_truncate_to_tokens_no_truncation_needed(self, mock_token_counter):
		"""truncate_to_tokens returns content unchanged when under budget."""
		from secator.ai.history import truncate_to_tokens

		mock_token_counter.return_value = 100

		result = truncate_to_tokens("short content", 500, "gpt-4")

		self.assertEqual(result, "short content")

	@patch('litellm.token_counter')
	def test_truncate_to_tokens_truncates_with_marker(self, mock_token_counter):
		"""truncate_to_tokens truncates and adds [TRUNCATED] marker."""
		from secator.ai.history import truncate_to_tokens

		mock_token_counter.return_value = 1000
		content = "x" * 4000  # Long content

		result = truncate_to_tokens(content, 100, "gpt-4")

		self.assertIn("[TRUNCATED]", result)
		self.assertLess(len(result), len(content))

	@patch('litellm.token_counter')
	def test_truncate_to_tokens_appends_hint(self, mock_token_counter):
		"""truncate_to_tokens appends the caller-supplied hint right after [TRUNCATED]."""
		from secator.ai.history import truncate_to_tokens

		mock_token_counter.return_value = 1000

		hint = '\nRead them with query_workspace(query={"_context.task_chunk_id": "abc123"}).'
		result = truncate_to_tokens("x" * 4000, 100, "gpt-4", hint=hint)

		self.assertIn("[TRUNCATED]", result)
		self.assertIn("_context.task_chunk_id", result)
		self.assertTrue(result.endswith(hint))

	@patch('litellm.token_counter')
	def test_truncate_to_tokens_no_hint_is_bare_marker(self, mock_token_counter):
		"""With no hint, the marker is bare (other output types just re-run shorter)."""
		from secator.ai.history import truncate_to_tokens

		mock_token_counter.return_value = 1000
		result = truncate_to_tokens("x" * 4000, 100, "gpt-4")

		self.assertTrue(result.endswith("[TRUNCATED]"))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestChatHistoryToolCalling(unittest.TestCase):

	def test_add_tool_result(self):
		"""add_tool_result stores role, tool_call_id, and content."""
		history = ChatHistory()
		history.add_tool_result("nmap", "call_1", "scan complete: 3 ports open")

		messages = history.messages  # raw storage (to_messages() strips leading orphan tool results)
		self.assertEqual(len(messages), 1)
		self.assertEqual(messages[0]["role"], "tool")
		self.assertEqual(messages[0]["tool_call_id"], "call_1")
		self.assertEqual(messages[0]["content"], "scan complete: 3 ports open")

	def test_add_tool_result_preserves_order(self):
		"""Multiple tool results preserve insertion order."""
		history = ChatHistory()
		history.add_tool_result("nmap", "call_1", "result 1")
		history.add_tool_result("httpx", "call_2", "result 2")

		messages = history.messages  # raw storage (to_messages() strips leading orphan tool results)
		self.assertEqual(len(messages), 2)
		self.assertEqual(messages[0]["tool_call_id"], "call_1")
		self.assertEqual(messages[0]["content"], "result 1")
		self.assertEqual(messages[1]["tool_call_id"], "call_2")
		self.assertEqual(messages[1]["content"], "result 2")

	@patch('litellm.token_counter')
	def test_count_tokens_by_role(self, mock_token_counter):
		"""count_tokens_by_role returns per-role breakdown plus total."""
		mock_token_counter.return_value = 100

		history = ChatHistory()
		history.set_system("system prompt")
		history.add_user("user message")
		history.add_assistant("assistant reply")
		history.add_tool_result("tool_func", "call_1", "tool result")

		result = history.count_tokens_by_role("test-model")

		self.assertEqual(result["system"], 100)
		self.assertEqual(result["user"], 100)
		self.assertEqual(result["assistant"], 100)
		self.assertEqual(result["tool"], 100)
		self.assertEqual(result["total"], 400)

	@patch('litellm.token_counter')
	def test_count_tokens_by_role_aggregates(self, mock_token_counter):
		"""count_tokens_by_role sums multiple messages of same role."""
		mock_token_counter.return_value = 50

		history = ChatHistory()
		history.add_user("msg 1")
		history.add_user("msg 2")
		history.add_user("msg 3")

		result = history.count_tokens_by_role("test-model")

		self.assertEqual(result["user"], 150)
		self.assertEqual(result["total"], 150)
		self.assertNotIn("system", result)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestCapMessage(unittest.TestCase):

	def test_cap_message_truncates_content_and_arguments(self):
		from secator.ai.history import cap_message, MAX_PERSISTED_MESSAGE_CHARS
		big = "x" * (MAX_PERSISTED_MESSAGE_CHARS + 500)
		msg = {"role": "assistant", "content": big,
			   "tool_calls": [{"id": "1", "type": "function",
							   "function": {"name": "q", "arguments": big}}]}
		out = cap_message(msg)
		assert len(out["content"]) <= MAX_PERSISTED_MESSAGE_CHARS + 20  # marker slack
		assert "[capped]" in out["content"]
		# original not mutated
		assert len(msg["content"]) == MAX_PERSISTED_MESSAGE_CHARS + 500

	def test_capped_arguments_are_still_json(self):
		from secator.ai.history import cap_message, MAX_PERSISTED_MESSAGE_CHARS as limit
		for arguments in (
			json.dumps({"command": "echo " + "A" * (limit + 500), "description": "d"}),
			json.dumps({"a": "x" * limit, "b": ["y" * limit, {"c": "z\n" * limit}], "n": 3}),
			"not json " * limit,
			json.dumps("A" * (limit * 2)),
		):
			msg = {"role": "assistant", "tool_calls": [{"id": "1", "type": "function", "function": {
				"name": "q", "arguments": arguments}}]}
			stored = cap_message(msg)["tool_calls"][0]["function"]["arguments"]
			assert len(stored) <= limit + 100
			parsed = json.loads(stored)
			if arguments.startswith("{"):
				assert set(parsed) == set(json.loads(arguments)) and parsed.get("n") == json.loads(arguments).get("n")
		short = {"role": "assistant", "tool_calls": [{"id": "1", "function": {"name": "q", "arguments": '{"a": 1}'}}]}
		assert cap_message(short) == short

	def test_cap_message_leaves_small_messages_untouched(self):
		from secator.ai.history import cap_message
		msg = {"role": "tool", "tool_call_id": "1", "content": "small"}
		assert cap_message(msg) == msg


# --- compaction -----------------------------------------------------------------------------------------

MODEL = "gpt-4o"
WINDOW = 100000  # usable: 100000 - 8192 = 91808; compaction above 85% of it (78036 tokens)


class _Summarizer:
	"""A scripted summary call: it records the prompts it is given."""

	def __init__(self, reply=None):
		from secator.ai.llm import Reply
		self.reply = Reply(content="Summary.") if reply is None else reply
		self.prompts = []

	def __call__(self, prompt):
		self.prompts.append(prompt)
		return self.reply


def _conversation(turns):
	"""A system prompt, then ``turns`` user / assistant exchanges."""
	history = ChatHistory(model=MODEL)
	history.set_system("You are an AI pentester.")
	for i in range(turns):
		history.add_user(f"question {i}")
		history.add_assistant(f"answer {i}")
	return history


def _call(call_id, name="run_task"):
	return {"id": call_id, "type": "function", "function": {"name": name, "arguments": "{}"}}


@pytest.fixture
def window():
	"""A window of ``WINDOW`` tokens; the counter it yields sets what each message counts."""
	with patch("secator.ai.history.get_context_window", return_value=WINDOW):
		with patch("litellm.token_counter") as counter:
			yield counter


@pytest.mark.parametrize("tokens, turns, force, kept", [
	(2000, 20, False, 2),   # 41 messages of 2000 tokens: over the threshold
	(80000, 1, False, 0),   # a share of the window, not a number of messages
	(10, 5, True, 2),       # far below, but asked for
])
def test_compact_puts_a_summary_after_the_first_user_turn(window, tokens, turns, force, kept):
	from secator.ai.history import SUMMARY_PREFIX
	window.return_value = tokens
	history, summarize = _conversation(turns), _Summarizer()
	before = list(history.messages)
	summary, kept_count, error = history.compact(MODEL, summarize, force=force)
	assert summary == {"role": "user", "content": f"{SUMMARY_PREFIX}\n\nSummary."}
	assert (kept_count, error, len(summarize.prompts)) == (kept, "", 1)
	tail = before[2:][-4:] if len(before) > 6 else []
	assert history.messages == [before[0], before[1], summary, *tail]


@pytest.mark.parametrize("tokens, turns, force", [
	(1000, 1, False),    # under the threshold
	(10, 0, False),      # a system prompt alone
	(90000, 0, True),    # nothing after the first user turn to summarize, even when asked
])
def test_compact_leaves_the_history_when_there_is_nothing_to_do(window, tokens, turns, force):
	window.return_value = tokens
	history, summarize = _conversation(turns), _Summarizer()
	if not turns and force:
		history.add_user("the task")
	before = copy.deepcopy(history.messages)
	assert history.compact(MODEL, summarize, force=force) == (None, 0, "")
	assert summarize.prompts == []
	assert [{k: v for k, v in m.items() if not k.startswith("_")} for m in history.messages] == before


def test_compact_keeps_the_request_a_short_history_ends_on(window):
	window.return_value = 10
	history = _conversation(1)
	history.add_user("explain these findings only")
	before = list(history.messages)
	summarize = _Summarizer()
	summary, kept, error = history.compact(MODEL, summarize, force=True)
	assert history.messages == [*before[:2], summary, before[-1]] and (kept, error) == (0, "")
	assert "answer 0" in summarize.prompts[0] and "explain these findings only" not in summarize.prompts[0]


def test_compact_never_separates_a_call_from_its_results(window):
	from secator.ai.history import _repair_orphan_tool_uses
	window.return_value = 10
	history = ChatHistory(model=MODEL)
	history.set_system("system")
	history.add_user("scan it")
	for i in range(5):  # the last four messages start in the middle of a batch of results
		history.messages.append({"role": "assistant", "tool_calls": [_call(f"c{i}a"), _call(f"c{i}b")]})
		history.add_tool_result("run_task", f"c{i}a", "first")
		history.add_tool_result("run_task", f"c{i}b", "second")
	summary, kept, error = history.compact(MODEL, _Summarizer(), force=True)
	after = history.messages[3:]
	assert history.messages[2] is summary and error == ""
	assert [m["role"] for m in after] == ["assistant", "tool", "tool"] * 2
	assert kept == 6
	assert _repair_orphan_tool_uses([dict(m) for m in history.messages]) == 0


def test_compact_summary_prompt_fits_the_window():
	import litellm
	history = _conversation(3)
	history.messages[2]["content"] = "port 443 is open. " * 20000
	summarize = _Summarizer()
	with patch("secator.ai.history.get_context_window", return_value=16384 + 2000):  # 2000 usable tokens
		summary, _, error = history.compact(MODEL, summarize, force=True)
	prompt, = summarize.prompts
	assert summary is not None and error == ""
	assert "[TRUNCATED]" in prompt
	assert "under 300 words" in prompt  # 30% of the window, at about two tokens per word
	assert litellm.token_counter(model=MODEL, text=prompt) <= 2000


def test_compact_summary_prompt_fits_a_smaller_window_than_the_model():
	import litellm
	history = _conversation(3)
	history.messages[2]["content"] = "port 443 is open. " * 20000
	summarize = _Summarizer()
	with patch("secator.ai.history.get_context_window", return_value=WINDOW):
		summary, _, error = history.compact(MODEL, summarize, force=True, window=2000)
	prompt, = summarize.prompts
	assert summary is not None and error == ""
	assert "under 300 words" in prompt
	assert litellm.token_counter(model=MODEL, text=prompt) <= 2000


@pytest.mark.parametrize("reply_fields, error", [
	({"stop": "rate_limit", "error": "RateLimitError: slow down"}, "RateLimitError: slow down"),
	({"stop": "refusal", "error": "declined", "usage": {"tokens": 5}}, "declined"),
	({}, "empty summary"),
])
def test_compact_failed_summary_leaves_the_history(window, reply_fields, error):
	from secator.ai.llm import Reply
	window.return_value = 2000
	history, summarize = _conversation(20), _Summarizer(Reply(**reply_fields))
	before = copy.deepcopy(history.messages)
	assert history.compact(MODEL, summarize) == (None, 0, error)
	assert len(summarize.prompts) == 1
	assert [{k: v for k, v in m.items() if not k.startswith("_")} for m in history.messages] == before


def _runner_history():
	"""A conversation whose only large message is the result of a child runner, before the last four."""
	history = ChatHistory(model=MODEL)
	history.set_system("SYS")
	history.add_user("scan it")
	history.messages.append({"role": "assistant", "tool_calls": [_call("tc1")]})
	history.add_tool_result(
		"run_task", "tc1", json.dumps({"results": [{"x": i} for i in range(200)]}), runner_id="task-9",
		runner_type="task")
	for i in range(4):
		history.add_user(f"m{i}")
	return history


def _tool_content(history):
	return next(m for m in history.messages if m["role"] == "tool")["content"]


def test_compact_stubbing_is_enough_below_the_threshold():
	history, summarize = _runner_history(), _Summarizer()
	count = len(history.messages)
	assert history.compact(MODEL, summarize) == (None, 0, "")
	assert summarize.prompts == [] and len(history.messages) == count
	body = json.loads(_tool_content(history))
	assert (body["aged_out"], body["runner_id"], body["runner_type"]) == (True, "task-9", "task")
	assert "_context.task_id" in body["note"] and "task-9" in body["note"]  # how to read it again
	first = _tool_content(history)
	history.compact(MODEL, summarize)  # a stub is not stubbed again
	assert _tool_content(history) == first


def test_compact_summarizes_when_stubbing_is_not_enough():
	from secator.ai.history import SUMMARY_PREFIX
	history, summarize = _runner_history(), _Summarizer()
	with patch("secator.ai.history.get_context_window", return_value=8192 + 40):  # still over after the stub
		summary, kept, error = history.compact(MODEL, summarize)
	assert len(summarize.prompts) == 1
	assert summary["content"].startswith(SUMMARY_PREFIX) and (kept, error) == (0, "")
	assert [m["role"] for m in history.messages] == ["system", "user", "user"] + ["user"] * 4


def test_compact_stubs_only_results_of_child_runners():
	history = ChatHistory(model=MODEL)
	history.set_system("SYS")
	history.add_user("go")
	history.messages.append({"role": "assistant", "tool_calls": [_call("s1", "run_shell")]})
	history.add_tool_result("run_shell", "s1", json.dumps({"results": "x" * 500}))  # no runner to read it from
	assert history._stub_recoverable_tool_results([m for m in history.messages if m["role"] == "tool"]) == 0


def _blocked_history():
	"""A user turn, a call and its result, then the instruction to go on: what a blocked call sent last."""
	history = ChatHistory(model=MODEL)
	history.set_system("SYS")
	history.add_user("scan example.com")
	history.messages.append({"role": "assistant", "tool_calls": [_call("c1", "run_shell")]})
	history.add_tool_result("run_shell", "c1", "flagged output")
	history.add_user("continue")
	return history


def test_block_withholds_the_messages_after_the_last_reply_and_keeps_the_pairing():
	from secator.ai.history import BLOCKED_STUB
	history = _blocked_history()
	assert history.block() == 2
	sent = history.to_messages()
	assert [(m["role"], m.get("tool_call_id"), m.get("content")) for m in sent] == [
		("system", None, "SYS"), ("user", None, "scan example.com"), ("assistant", None, None),
		("tool", "c1", BLOCKED_STUB), ("user", None, BLOCKED_STUB)]
	assert history.messages[3]["content"] == "flagged output"  # the history keeps what the user can read


def test_blocked_messages_are_sent_while_the_fallback_answers_them_only():
	history = _blocked_history()
	history.block()
	assert [m.get("content") for m in history.to_messages(answering=True)][-2:] == ["flagged output", "continue"]
	history.add_assistant("done")
	history.add_user("next")
	history.block()  # a new block: the earlier one is withheld even from the fallback
	assert [m["_blocked"] for m in history.messages if m.get("_blocked")] == [1, 1, 2]
	assert [m.get("content") for m in history.to_messages(answering=True)][-4:] == [
		"[message withheld: the provider blocked it]", "[message withheld: the provider blocked it]", "done", "next"]
	assert [m.get("content") for m in history.to_messages()][-2:] == [
		"done", "[message withheld: the provider blocked it]"]


def test_a_new_block_flags_only_new_messages_and_never_a_summary():
	from secator.ai.history import SUMMARY_PREFIX
	history = ChatHistory(model=MODEL)
	history.add_user("first")
	history.block()
	history.add_user(f"{SUMMARY_PREFIX} so far")
	history.add_user("second")
	assert history.block() == 1  # no reply in between: the first stays withheld, even from the fallback
	assert [m["content"] for m in history.to_messages(answering=True)] == [
		"[message withheld: the provider blocked it]", f"{SUMMARY_PREFIX} so far", "second"]


def test_a_block_restored_from_an_older_session_is_never_answered():
	"""Flags saved by an earlier version (``True``, ``"last"``) stay withheld; a new block counts after them."""
	history = ChatHistory(model=MODEL)
	history.messages = [{"role": "user", "content": "old", "_blocked": True},
	                    {"role": "user", "content": "older", "_blocked": "last"},
	                    {"role": "assistant", "content": "ok"}, {"role": "user", "content": "new"}]
	assert history.block() == 1 and history.messages[-1]["_blocked"] == 2
	assert [m["content"] for m in history.to_messages(answering=True)] == [
		"[message withheld: the provider blocked it]", "[message withheld: the provider blocked it]", "ok", "new"]


def test_compaction_does_not_send_blocked_messages_to_the_summary():
	history, summarize = _blocked_history(), _Summarizer()
	history.block()
	for n in range(3):
		history.add_assistant(f"answer {n}")
		history.add_user(f"question {n}")
	history.compact(MODEL, summarize, force=True)
	assert "flagged output" not in summarize.prompts[0]


if __name__ == '__main__':
	unittest.main()
