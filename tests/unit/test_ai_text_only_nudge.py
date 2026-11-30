"""A reply with text but no tool call is sent back once to the model before it ends
the turn: some models announce work ("I'll now scan the ports") and stop there."""
import unittest
from unittest.mock import patch

from secator.definitions import ADDONS_ENABLED

HAS_AI = ADDONS_ENABLED.get('ai', False)

if HAS_AI:
	from secator.config import CONFIG
	from secator.tasks.ai import ai
	from tests.unit.test_ai_resilience import _driven, _make_loop_task, _resp, _tc

NUDGE = "Continue: make the tool calls you announced now"


def _user_msgs(task):
	return [m["content"] for m in task.history.messages if m["role"] == "user"]


@unittest.skipUnless(HAS_AI, "ai addon not installed")
class TestTextOnlyNudge(unittest.TestCase):

	def _run(self, responses, mode="scan", limit=1, subagent=False, replies=0):
		task = _make_loop_task()
		task.mode = mode
		task.is_subagent = subagent
		user_replies = {"n": 0}

		def _prompt(*a, **k):
			# Answer `replies` times as the user ("go on"), then end the run.
			if user_replies["n"] >= replies:
				return None
			user_replies["n"] += 1
			task.history.add_user("go on")
			return []
		dispatched = []

		def _process(self, tool_calls, ctx):
			return [{"action": "query"}]
			yield  # generator

		def _dispatch(self, actions, ctx):
			dispatched.append(actions)
			return {}
			yield  # generator

		with (
			patch.dict(CONFIG.addons.ai, {"text_only_nudges": limit}),
			patch.object(ai, "_process_tool_calls", _process),
			patch.object(ai, "_dispatch_and_collect", _dispatch),
			_driven(task, responses) as state,
			patch.object(ai, "_prompt_and_redetect", side_effect=_prompt) as prompt,
		):
			list(task._run_loop())
		return task, state["calls"], dispatched, prompt.call_count

	def test_announce_then_tool_call_runs_without_user_input(self):
		task, calls, dispatched, prompts = self._run([
			_resp(content="I'll now scan the ports."),
			_resp(tool_calls=[_tc("query", {"query": {}})]),
			_resp(content="Done."),
			_resp(content="Done, nothing else to do."),
		])
		self.assertEqual(len(dispatched), 1)
		# nudged after the announcement, and again after the tool (counter resets on a tool call)
		self.assertEqual(sum(NUDGE in m for m in _user_msgs(task)), 2)
		self.assertEqual(calls, 4)
		self.assertEqual(prompts, 1)

	def test_text_only_twice_ends_turn_after_one_nudge(self):
		task, calls, dispatched, prompts = self._run([
			_resp(content="I'll now scan the ports."),
			_resp(content="Scanning the ports next."),
		])
		self.assertEqual(dispatched, [])
		self.assertEqual(sum(NUDGE in m for m in _user_msgs(task)), 1)
		self.assertEqual(calls, 2)
		self.assertEqual(prompts, 1)

	def test_chat_mode_not_nudged(self):
		task, calls, _, prompts = self._run([_resp(content="Here is the answer.")], mode="chat")
		self.assertFalse(any(NUDGE in m for m in _user_msgs(task)))
		self.assertEqual(calls, 1)
		self.assertEqual(prompts, 1)

	def test_limit_zero_disables_nudge(self):
		task, calls, _, prompts = self._run([_resp(content="I'll now scan the ports.")], limit=0)
		self.assertFalse(any(NUDGE in m for m in _user_msgs(task)))
		self.assertEqual(calls, 1)
		self.assertEqual(prompts, 1)

	def test_subagent_not_nudged(self):
		# A subagent's text-only reply is its handback to the parent.
		task, calls, _, prompts = self._run([_resp(content="Verdict: not exploitable.")], subagent=True)
		self.assertFalse(any(NUDGE in m for m in _user_msgs(task)))
		self.assertEqual(calls, 1)
		self.assertEqual(prompts, 1)

	def test_user_reply_resets_the_nudge(self):
		task, calls, _, prompts = self._run([
			_resp(content="I'll now scan the ports."),
			_resp(content="Scanning the ports next."),  # turn ends, the user replies
			_resp(content="Starting the scan."),        # new turn: nudged again
			_resp(content="Here is the result."),
		], replies=1)
		self.assertEqual(sum(NUDGE in m for m in _user_msgs(task)), 2)
		self.assertEqual(calls, 4)
		self.assertEqual(prompts, 2)
