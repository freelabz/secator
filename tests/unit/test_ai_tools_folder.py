"""A tools folder: tools with the built-in contract, private helper modules, and a store for a core tool.

The folder written by ``setUp`` is the example of the extension point: ``_common.py`` (a helper the
tool files import relatively), ``pin_note.py`` (a tool with ``plugin_api = 2``: preflight, its own ask,
``modes``) and ``memo_store.py`` (a store for the ``memo`` tool, which keeps its data in a store).
"""
import json
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path

from secator.config import CONFIG
from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.interactivity import Answer, Frontend
	from secator.ai.tools import BaseTool, ToolStore
else:  # the classes below are still defined when the ai addon is absent (its tests are skipped)
	Frontend = BaseTool = ToolStore = object

_COMMON = '''
def workspace(ctx):
	"""The workspace of the run: from its context, never from the model's arguments."""
	return ctx.context.get("workspace_id", "")
'''

_PIN_NOTE = '''
from secator.ai.tools import BaseTool, ToolError
from secator.ai.tools.permissions import ask
from secator.output_types import Ai

from ._common import workspace


class PinNote(BaseTool):
	name = "pin_note"
	plugin_api = 2
	modes = ("chat",)
	schema = {"type": "function", "function": {"name": "pin_note", "description": "Pin a note.", "parameters": {
		"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}}

	def preflight(self, call, ctx):
		denial = yield from ask(ctx, f"Pin {call['text']!r}?", "pin_note", call["text"], "Not pinned.")
		if denial:
			raise ToolError(denial, "warning")

	def run(self, call, ctx):
		yield Ai(content=call["text"], ai_type="pin_note", extra_data={"workspace_id": workspace(ctx)})
'''

_MEMO_STORE = '''
from secator.ai.tools import ToolStore
from memo_core import MemoStore

from ._common import workspace


class BrokenStore(MemoStore):   # an invalid store is reported, and the next ones still register
	tool = []
	backend = "sqlite"


class FolderMemoStore(MemoStore):
	backend = "mongodb"

	def read(self):
		return f"folder memo of {workspace(self.ctx)}"


class FolderApiMemoStore(MemoStore):
	backend = "api"

	def read(self):
		return "folder api memo"
'''


class MemoStore(ToolStore):
	"""The store interface of the `memo` tool."""
	tool = "memo"

	def read(self):
		raise NotImplementedError


class ApiMemoStore(MemoStore):
	backend = "api"

	def read(self):
		return "core api memo"


class Memo(BaseTool):
	"""A core tool that keeps its data in a store."""
	name = "memo"
	auto_allow = needs_store = True
	schema = {"type": "function", "function": {"name": "memo", "description": "Read the memo.", "parameters": {
		"type": "object", "properties": {}}}}

	def run(self, call, ctx):
		yield {"_type": "memo", "text": self.store(ctx).read()}


class _Answers(Frontend):
	interactive = True

	def __init__(self, answer):
		self.answer, self.asked = answer, []

	def ask(self, prompt):
		yield from ()
		self.asked.append(prompt)
		return Answer(self.answer)


def _execute(name, args, ctx):
	from secator.ai.tools.pipeline import execute
	call = types.SimpleNamespace(id="tc1", function=types.SimpleNamespace(name=name, arguments=json.dumps(args)))
	items, steps = [], execute([call], ctx)
	while True:
		try:
			items.append(next(steps))
		except StopIteration:
			return items


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestToolsFolder(unittest.TestCase):

	def setUp(self):
		from secator import loader
		from secator.ai.tools import base
		tmp = tempfile.TemporaryDirectory()
		saved = CONFIG.dirs.templates
		CONFIG.dirs.templates = Path(tmp.name)   # a temp templates dir, never the user's
		self.addCleanup(tmp.cleanup)
		self.addCleanup(setattr, CONFIG.dirs, "templates", saved)
		folder = CONFIG.dirs.templates / "ai" / "tools"   # where a tools folder is usually mounted
		folder.mkdir(parents=True)
		for name, text in (("_common.py", _COMMON), ("pin_note.py", _PIN_NOTE), ("memo_store.py", _MEMO_STORE)):
			(folder / name).write_text(textwrap.dedent(text))
		sys.modules["memo_core"] = types.SimpleNamespace(MemoStore=MemoStore)
		base._add(Memo())
		base.register_tool_store(ApiMemoStore)
		self.addCleanup(self._clean)
		loader.discover_ai_tools.cache_clear()
		self.registered = loader.discover_ai_tools()

	def _clean(self):
		from secator import loader
		from secator.ai import mode
		from secator.ai.tools import base
		for tool in [t for t in base.TOOLS if t.external or t.name == "memo"]:
			base.TOOLS.remove(tool)
			del base.TOOLS_BY_NAME[tool.name], base.TOOLS_BY_ACTION[tool.action], base.TOOL_SCHEMAS[tool.name]
		for key in [k for k in sys.modules if k.startswith("secator.ai.tools_ext") or k == "memo_core"]:
			del sys.modules[key]
		loader.discover_ai_tools.cache_clear()
		mode._warned.clear()

	def _ctx(self, answer="allow", drivers=("mongodb",), **kwargs):
		from secator.ai.actions import ActionContext
		return ActionContext(targets=[], model="m", backend=_Answers(answer),
		                     context={"workspace_id": "ws1", "drivers": list(drivers)}, **kwargs)

	def test_helper_module_is_neither_a_tool_nor_a_task(self):
		from secator.loader import discover_external_tasks
		self.assertEqual(self.registered, ["pin_note"])   # and the memo stores, which are not tools
		self.assertIn("secator.ai.tools_ext._common", sys.modules)   # imported by the tool files only
		discover_external_tasks.cache_clear()
		self.addCleanup(discover_external_tasks.cache_clear)
		self.assertEqual(discover_external_tasks(), [])

	def test_tool_keeps_the_builtin_contract(self):
		from secator.ai.tools.base import ExternalTool, lookup
		tool = lookup("pin_note")
		self.assertNotIsInstance(tool, ExternalTool)
		self.assertTrue(tool.external)

	def test_tool_is_offered_by_name_in_its_modes_only(self):
		from secator.ai.tools import build_tool_schemas

		def names(mode, extra):
			return [s["function"]["name"] for s in build_tool_schemas(mode, extra_tools=extra, backend=Frontend())]
		self.assertNotIn("pin_note", names("chat", None))
		self.assertIn("pin_note", names("chat", "pin_note"))
		self.assertNotIn("pin_note", names("scan", "pin_note"))

	def test_preflight_asks_and_run_reads_the_run_context(self):
		ctx = self._ctx(tools={"pin_note"})
		items = _execute("pin_note", {"text": "hello", "workspace_id": "other"}, ctx)
		self.assertEqual([p.ptype for p in ctx.backend.asked], ["pin_note"])
		pinned = [i for i in items if getattr(i, "ai_type", "") == "pin_note"]
		self.assertEqual(pinned[0].extra_data, {"workspace_id": "ws1"})

	def test_denied_ask_runs_nothing(self):
		ctx = self._ctx("deny", tools={"pin_note"})
		items = _execute("pin_note", {"text": "hello"}, ctx)
		self.assertFalse([i for i in items if getattr(i, "ai_type", "") == "pin_note"])
		self.assertTrue(any("Not pinned." in str(getattr(i, "message", "")) for i in items))

	def test_store_tool_is_offered_only_with_a_store_for_the_backend(self):
		from secator.ai.tools import build_tool_schemas

		def offered(drivers):
			schemas = build_tool_schemas("scan", backend=Frontend(), context={"drivers": drivers})
			return "memo" in [s["function"]["name"] for s in schemas]
		self.assertTrue(offered(["mongodb"]))
		self.assertTrue(offered(["api"]))
		self.assertFalse(offered([]))
		self.assertFalse(offered(["sqlite"]))

	def test_folder_store_serves_the_core_tool_and_replaces_the_core_store(self):
		ctx = self._ctx(tools={"memo"})
		items = _execute("memo", {}, ctx)
		self.assertEqual([i["text"] for i in items if isinstance(i, dict) and i.get("_type") == "memo"],
		                 ["folder memo of ws1"])
		from secator.ai.tools import TOOLS_BY_NAME
		self.assertEqual(TOOLS_BY_NAME["memo"].store(self._ctx(drivers=["api"])).read(), "folder api memo")

	def test_store_for_a_tool_without_stores_is_refused(self):
		from secator.ai.tools import register_tool_store

		class Stray(ToolStore):
			tool, backend = "run_task", "mongodb"
		self.assertIsNone(register_tool_store(Stray))
