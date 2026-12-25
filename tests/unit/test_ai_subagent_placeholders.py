"""A subagent resolves the placeholders its parent's model wrote, and never sees their values.

A real parent ``ai`` task (sensitive-data masking on) spawns a real subagent (json driver,
in-process). ``call_llm`` is a scripted model: no network. Values are synthetic.
"""
import json
import re
import shutil
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.llm import Reply

_USAGE = {"tokens": 10, "prompt_tokens": 5, "completion_tokens": 5, "cost": 0.0}
_PH = r"\[{}:[0-9a-f]{{12}}\]"
_PASSWORD = "Tr0ub4dor-synthetic"


def _call(n, name, args):
	tc = SimpleNamespace(id=f"call_{n}", type="function",
	                     function=SimpleNamespace(name=name, arguments=json.dumps(args)))
	return Reply(tool_calls=[tc], usage=dict(_USAGE), model="gpt-4o", stop="tools")


class ScriptedModel:
	"""The parent spawns a subagent with an objective written with its placeholders; the
	subagent runs a shell command with the parent's placeholders, then stops."""

	def __init__(self):
		self.calls = 0
		self.parent_ph = {}
		self.child_messages = []
		self.child_shell_result = None

	def __call__(self, messages, model, temperature, api_base, api_key, tools=None, purpose='main', **kwargs):
		self.calls += 1
		turn = sum(1 for m in messages if m.get("role") == "assistant")
		if "<subagent>" in messages[0]["content"]:
			self.child_messages.append(json.dumps(messages))
			if turn == 0:
				cmd = f"echo {self.parent_ph['HOST']} {self.parent_ph['IPV4']} {self.parent_ph['PASSWORD']}"
				return _call(self.calls, "run_shell", {"command": cmd, "description": "echo"})
			self.child_shell_result = [m for m in messages if m.get("role") == "tool"][-1]["content"]
			return _call(self.calls, "stop", {"reason": "done"})
		if turn == 0:
			prompt = messages[1]["content"]
			for kind in ("HOST", "IPV4", "PASSWORD"):
				self.parent_ph[kind] = re.search(_PH.format(kind), prompt).group()
			ph = self.parent_ph
			return _call(self.calls, "run_subagent", {
				"objective": f"Log in to http://{ph['HOST']}:8080/admin as admin with {ph['PASSWORD']}",
				"targets": [ph["HOST"]], "description": "Check admin login", "mode": "exploit"})
		if turn == 1:  # the subagent is a background job: end the turn, the run waits for it
			return Reply(content="Waiting for the subagent.", usage=dict(_USAGE), model="gpt-4o")
		return _call(self.calls, "stop", {"reason": "parent done"})


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSubagentPlaceholders(unittest.TestCase):

	def setUp(self):
		from secator.config import CONFIG
		self.reports = tempfile.mkdtemp()
		self._reports_before = CONFIG.dirs.reports
		CONFIG.dirs.reports = Path(self.reports)

	def tearDown(self):
		from secator.config import CONFIG
		CONFIG.dirs.reports = self._reports_before
		shutil.rmtree(self.reports, ignore_errors=True)

	def _run(self):
		from secator.tasks.ai import ai as AiTask
		model = ScriptedModel()
		with ExitStack() as stack:
			stack.enter_context(patch("secator.ai.agent.call_llm", model))
			stack.enter_context(patch("secator.ai.tools.subagent._evidence", return_value=""))
			task = AiTask(["app.example.com"],
			              prompt=f"Test app.example.com, db at 203.0.113.7, password={_PASSWORD}",
			              mode="scan", model="gpt-4o", api_key="test", interactive=False, dangerous=True,
			              driver="json", sensitive=True, max_iterations=3, sync=True,
			              print_item=False, print_line=False, quiet=True)
			items = list(task)
		return model, items

	def test_subagent_resolves_parent_placeholders(self):
		model, _ = self._run()
		self.assertIsNotNone(model.child_shell_result, "the subagent never got its shell result")
		self.assertNotIn("unresolved", model.child_shell_result)
		self.assertIn('"status":"success"', model.child_shell_result)

	def test_subagent_model_never_sees_parent_masked_values(self):
		model, _ = self._run()
		self.assertTrue(model.child_messages)
		first = model.child_messages[0]
		self.assertIn(model.parent_ph["PASSWORD"], first)  # the objective keeps the parent's placeholder
		for value in (_PASSWORD, "app.example.com"):
			self.assertNotIn(value, first)

	def test_map_is_not_stored(self):
		_, items = self._run()
		from secator.output_types import Ai
		cards = [i for i in items if isinstance(i, Ai) and i.ai_type == "task"]
		self.assertTrue(cards)
		for card in cards:
			self.assertNotIn("pii_map", card.extra_data.get("opts", {}))
		# the subagent's runner doc stores its options with the map redacted
		run_opts = [json.loads(p.read_text())["info"]["run_opts"] for p in Path(self.reports).rglob("report.json")]
		self.assertTrue(any("pii_map" in opts for opts in run_opts))
		for opts in run_opts:
			self.assertEqual(opts.get("pii_map", "[REDACTED]"), "[REDACTED]")


if __name__ == "__main__":
	unittest.main()
