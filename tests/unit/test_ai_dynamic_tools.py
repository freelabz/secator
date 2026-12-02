"""Tests for class-based external AI tools (discover_ai_tools / register_ai_tool).

An external AI tool is a ``*.py`` file dropped into the templates dir that defines a
``secator.ai.tools.BaseTool`` subclass with its handler in the same file — the same
drop-in model as a custom secator task. These tests prove the end-to-end wiring: a
dropped-in tool registers (schema per mode, action dispatch, guardrail auto-allow), a
broken sibling is skipped while a good one still loads, and a name clash is refused.
"""
import json
import sys
import textwrap
import types
import unittest
from unittest import mock

from secator.config import CONFIG
from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.interactivity import Answer, Frontend
else:  # the class below is still defined when the ai addon is absent (its tests are skipped)
	Frontend = object


def _unregister(tool):
	"""Take a tool out of the registry and of each of its views."""
	from secator.ai.tools import base
	base.TOOLS.remove(tool)
	del base.TOOLS_BY_NAME[tool.name], base.TOOLS_BY_ACTION[tool.action], base.TOOL_SCHEMAS[tool.name]


def _reset():
	from secator import loader
	from secator.ai import mode
	from secator.ai.tools import base
	loader.discover_ai_tools.cache_clear()
	# Drop any external tool registered by a previous test.
	for tool in [t for t in base.TOOLS if t.external]:
		_unregister(tool)
	mode._warned.clear()
	for key in [k for k in sys.modules if k.startswith('secator.ai.tools_ext.')]:
		del sys.modules[key]


def _tool_call(name, arguments, call_id="call_1"):
	"""A tool call as a provider returns it."""
	return types.SimpleNamespace(id=call_id, function=types.SimpleNamespace(name=name, arguments=json.dumps(arguments)))


def _execute(tool_calls, ctx):
	"""Drain ``pipeline.execute``: the items it yields and its ``Outcome``."""
	from secator.ai.tools.pipeline import execute
	items, steps = [], execute(tool_calls, ctx)
	while True:
		try:
			items.append(next(steps))
		except StopIteration as stop:
			return items, stop.value


def _context(item):
	return item["_context"] if isinstance(item, dict) else item._context


_GOOD_TOOL = textwrap.dedent('''
	from secator.ai.tools.base import BaseTool
	from secator.output_types import Info


	class PingPong(BaseTool):
		name = "ping_pong"
		schema = {
			"type": "function",
			"function": {
				"name": "ping_pong",
				"description": "Echo a message back.",
				"parameters": {
					"type": "object",
					"properties": {"msg": {"type": "string"}},
					"required": ["msg"],
				},
			},
		}

		def run(self, action, ctx):
			yield Info(message=f"pong: {action.get('msg', '')}")
''')

_BROKEN_TOOL = "from secator.ai.tools.base import BaseTool\nthis is not valid python (\n"

_CLASH_TOOL = textwrap.dedent('''
	from secator.ai.tools.base import BaseTool


	class RunTask(BaseTool):
		name = "run_task"
		schema = {"type": "function", "function": {"name": "run_task"}}

		def run(self, action, ctx):
			yield None
''')


def _tool_cls(cls_name, tool_name, bases="BaseTool"):
	return textwrap.dedent(f'''
		class {cls_name}({bases}):
			name = "{tool_name}"
			schema = {{"type": "function", "function": {{"name": "{tool_name}", "description": "x",
				"parameters": {{"type": "object", "properties": {{}}}}}}}}

			def run(self, action, ctx):
				yield Info(message=_helper("{tool_name}"))
	''')


_HEADER = textwrap.dedent('''
	from secator.ai.tools.base import BaseTool
	from secator.output_types import Info


	def _helper(name):
		return f"hello from {name}"
''')

# Several tools in one file, sharing a module-level helper (no shared base).
_MULTI_TOOL = _HEADER + _tool_cls("MultiA", "multi_a") + _tool_cls("MultiB", "multi_b")

# A nameless BaseTool subclass used as a shared base for the file's tools.
_SHARED_BASE_TOOL = _HEADER + textwrap.dedent('''
	class SharedTool(BaseTool):
		def api_url(self):
			return "https://reporting.example"
''') + _tool_cls("SharedFoo", "shared_foo", "SharedTool") + _tool_cls("SharedBar", "shared_bar", "SharedTool")

# Tools that never write `(BaseTool)`: one with a mixin first and a dotted BaseTool, one
# deriving from a nameless same-file base.
_MIXIN_FIRST_TOOL = textwrap.dedent('''
	import secator.ai.tools.base as tb
	from secator.output_types import Info


	def _helper(name):
		return f"hello from {name}"


	class _ApiMixin:
		pass


	class ApiBase(_ApiMixin, tb.BaseTool):
		pass
''') + _tool_cls("MixinFirst", "mixin_first", "_ApiMixin, tb.BaseTool") + _tool_cls(
	"ChildOfBase", "child_of_base", "ApiBase")


# Two tools sharing a name prefix, for extra_tools glob expansion.
_PREFIXED_TOOLS = _HEADER + _tool_cls("ReportPush", "report_push") + _tool_cls("ReportPull", "report_pull")


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestDynamicAITools(unittest.TestCase):
	def setUp(self):
		self.dir = CONFIG.dirs.templates
		self.dir.mkdir(parents=True, exist_ok=True)
		self.written = []
		_reset()

	def tearDown(self):
		for p in self.written:
			if p.exists():
				p.unlink()
		_reset()

	def _write(self, name, content):
		p = self.dir / name
		p.write_text(content)
		self.written.append(p)
		return p

	def test_valid_tool_registers_into_the_registry(self):
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import TOOLS, TOOLS_BY_NAME, TOOLS_BY_ACTION, TOOL_SCHEMAS
		registered = discover_ai_tools()
		self.assertIn("ping_pong", registered)
		# In the registry, with action defaulting to the name, and marked external.
		tool = TOOLS_BY_NAME["ping_pong"]
		self.assertTrue(tool.external)
		self.assertTrue(tool.auto_allow)
		self.assertEqual(tool.action, "ping_pong")
		self.assertIs(TOOLS_BY_ACTION["ping_pong"], tool)
		self.assertIs(TOOLS[-1], tool)  # after the built-in tools
		self.assertIs(TOOL_SCHEMAS["ping_pong"], tool.schema)

	def test_external_tool_not_in_baseline_added_only_via_extra_tools(self):
		"""A mode's globs match CORE tools only — a broad `*` never exposes an external
		tool. The external tool is added only when passed as `extra_tools` for the run."""
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import build_tool_schemas
		discover_ai_tools()
		# scan is `tools: ["*"]` — the glob must not expose the external tool.
		scan_names = [s["function"]["name"] for s in build_tool_schemas("scan", backend=Frontend())]
		self.assertNotIn("ping_pong", scan_names)
		# Added on top only when requested for the run.
		chat_schemas = build_tool_schemas("chat", extra_tools=["ping_pong"], backend=Frontend())
		chat_names = [s["function"]["name"] for s in chat_schemas]
		self.assertIn("ping_pong", chat_names)
		# Not sticky: a later run without extra_tools does not expose it.
		self.assertNotIn("ping_pong", [s["function"]["name"] for s in build_tool_schemas("chat", backend=Frontend())])

	def test_extra_tools_from_config_default(self):
		"""`CONFIG.addons.ai.extra_tools` adds a tool to every run, merged with the option."""
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.config import CONFIG
		from secator.loader import discover_ai_tools
		from secator.ai.tools import build_tool_schemas, resolve_extra_tools
		discover_ai_tools()
		with mock.patch.dict(CONFIG.addons.ai, {"extra_tools": ["ping_pong"]}):
			self.assertEqual(resolve_extra_tools(), ["ping_pong"])
			# config ∪ run option, deduplicated
			self.assertEqual(resolve_extra_tools(["ping_pong"]), ["ping_pong"])
			names = [s["function"]["name"] for s in build_tool_schemas("chat", backend=Frontend())]
			self.assertIn("ping_pong", names)

	def test_extra_tools_unknown_name_errors(self):
		"""A configured/requested tool that isn't loaded fails loudly."""
		from secator.ai.tools import resolve_extra_tools, build_tool_schemas
		with self.assertRaises(ValueError):
			resolve_extra_tools(["does_not_exist"])
		with self.assertRaises(ValueError):
			build_tool_schemas("chat", extra_tools=["does_not_exist"], backend=Frontend())

	def test_mode_exclude_overrides_extra_tools(self):
		"""A mode's `!name` exclude removes a tool even if passed via extra_tools."""
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import build_tool_schemas
		from secator.ai.prompts import MODES
		discover_ai_tools()
		orig = list(MODES["chat"]["tools"])
		MODES["chat"]["tools"] = orig + ["!ping_pong"]
		try:
			names = [s["function"]["name"] for s in build_tool_schemas("chat", extra_tools=["ping_pong"], backend=Frontend())]
			self.assertNotIn("ping_pong", names)
		finally:
			MODES["chat"]["tools"] = orig

	def test_handler_dispatches_through_run(self):
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import TOOLS_BY_ACTION
		discover_ai_tools()
		from secator.ai.actions import ActionContext
		tool = TOOLS_BY_ACTION["ping_pong"]
		out = list(tool.handle({"action": "ping_pong", "msg": "hi"}, ctx=ActionContext(targets=[], model="m")))
		self.assertTrue(any("pong: hi" in str(getattr(o, "message", "")) for o in out))

	def test_guardrail_auto_allows_dynamic_action(self):
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.loader import discover_ai_tools
		discover_ai_tools()
		from secator.ai.guardrails import PermissionEngine
		# No rules configured: a built-in auto-allow tool (query/add_finding) resolves to
		# allow purely from `tool.auto_allow`; a dynamic tool must do the same.
		engine = PermissionEngine(config={}, targets=["example.com"])
		result = engine.check_action({"action": "ping_pong", "msg": "hi"})
		self.assertEqual(result.decision, "allow")

	def test_broken_sibling_skipped_good_still_loads(self):
		self._write("ping_pong.py", _GOOD_TOOL)
		self._write("broken_tool.py", _BROKEN_TOOL)
		from secator.loader import discover_ai_tools
		registered = discover_ai_tools()
		self.assertIn("ping_pong", registered)
		self.assertNotIn("broken_tool", registered)

	def test_name_clash_with_builtin_is_refused(self):
		self._write("run_task_ext.py", _CLASH_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import TOOLS_BY_NAME
		registered = discover_ai_tools()
		self.assertNotIn("run_task", registered)
		# The built-in run_task is still the real one (not shadowed).
		self.assertFalse(TOOLS_BY_NAME["run_task"].external)

	def test_external_tools_skipped_by_task_discovery(self):
		"""An AI-tool file must not be mistaken for a custom task."""
		self._write("ping_pong.py", _GOOD_TOOL)
		from secator.loader import _file_has_ai_tool
		self.assertTrue(_file_has_ai_tool(self.dir / "ping_pong.py"))

	def test_several_tools_in_one_file_all_register(self):
		self._write("multi_tools.py", _MULTI_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import TOOLS_BY_NAME
		registered = discover_ai_tools()
		self.assertEqual(sorted(r for r in registered if r.startswith("multi_")), ["multi_a", "multi_b"])
		out = list(TOOLS_BY_NAME["multi_b"].run({}, None))
		self.assertEqual(out[0].message, "hello from multi_b")

	def test_nameless_shared_base_is_skipped_silently(self):
		"""A nameless BaseTool subclass is a shared base, not a tool: no warning, and the
		named tools deriving from it register."""
		self._write("shared_base.py", _SHARED_BASE_TOOL)
		from secator.loader import discover_ai_tools
		from secator.ai.tools import TOOLS_BY_NAME
		from secator.rich import console
		with mock.patch.object(console, "print") as printed:
			registered = discover_ai_tools()
		self.assertIn("shared_foo", registered)
		self.assertIn("shared_bar", registered)
		self.assertNotIn("", TOOLS_BY_NAME)
		self.assertNotIn("SharedTool", [type(t).__name__ for t in TOOLS_BY_NAME.values()])
		messages = " ".join(str(c) for c in printed.call_args_list)
		self.assertNotIn("missing a non-empty string", messages)
		self.assertNotIn("shared_base.py", messages)
		self.assertEqual(list(TOOLS_BY_NAME["shared_foo"].run({}, None))[0].message, "hello from shared_foo")

	def test_prefilter_finds_tools_without_literal_basetool_base(self):
		"""Mixin-first bases, a dotted BaseTool and a nameless same-file base are all
		detected; a file with no tool class is still skipped."""
		path = self._write("mixin_first.py", _MIXIN_FIRST_TOOL)
		from secator.loader import _file_has_ai_tool, discover_ai_tools
		self.assertTrue(_file_has_ai_tool(path))
		registered = discover_ai_tools()
		self.assertIn("mixin_first", registered)
		self.assertIn("child_of_base", registered)
		# A file that only mentions BaseTool (no subclass) and a plain module are not tool files.
		mention = self._write("mention_only.py", "# BaseTool is documented elsewhere\nX = 1\n")
		plain = self._write("plain_mod.py", "class Foo(object):\n\tpass\n")
		self.assertFalse(_file_has_ai_tool(mention))
		self.assertFalse(_file_has_ai_tool(plain))


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestRegisterAiTool(unittest.TestCase):
	"""register_ai_tool adds a valid tool to every view of the registry and skips an invalid one with a warning."""

	SCHEMA = {"type": "function", "function": {"name": "x", "description": "x", "parameters": {
		"type": "object", "properties": {}}}}

	def setUp(self):
		_reset()
		self.addCleanup(_reset)

	def _cls(self, **attrs):
		from secator.ai.tools.base import BaseTool

		def run(self, action, ctx):
			yield from ()

		return type("Candidate", (BaseTool,), {"name": "candidate", "schema": self.SCHEMA, "run": run, **attrs})

	def _refused(self, tool):
		"""Register an invalid tool: the warning printed; the registry is left as it was."""
		from secator.ai.tools import base, register_ai_tool
		from secator.rich import console
		before = list(base.TOOLS), dict(base.TOOLS_BY_NAME), dict(base.TOOLS_BY_ACTION), dict(base.TOOL_SCHEMAS)
		with mock.patch.object(console, "print") as printed:
			self.assertIsNone(register_ai_tool(tool))
		self.assertEqual((list(base.TOOLS), dict(base.TOOLS_BY_NAME), dict(base.TOOLS_BY_ACTION), dict(base.TOOL_SCHEMAS)),
		                 before)
		self.assertEqual(printed.call_count, 1)
		return printed.call_args.args[0].message

	def test_class_or_instance_registers_into_every_view(self):
		from secator.ai.tools import base, register_ai_tool
		tool = register_ai_tool(self._cls())
		self.assertIsInstance(tool, base.BaseTool)
		other = self._cls(name="candidate_two", action="second")()
		self.assertIs(register_ai_tool(other), other)
		self.assertEqual(base.TOOLS[-2:], [tool, other])
		self.assertIs(base.TOOLS_BY_NAME["candidate"], tool)
		self.assertIs(base.TOOLS_BY_ACTION["candidate"], tool)  # the action defaults to the name
		self.assertIs(base.TOOLS_BY_ACTION["second"], other)
		self.assertNotIn("candidate_two", base.TOOLS_BY_ACTION)
		self.assertIs(base.TOOL_SCHEMAS["candidate_two"], other.schema)
		self.assertEqual([(t.external, t.auto_allow) for t in (tool, other)], [(True, True)] * 2)
		_unregister(other)
		self.assertNotIn(other, base.TOOLS)
		self.assertFalse({"candidate_two", "second"} & (set(base.TOOLS_BY_NAME) | set(base.TOOLS_BY_ACTION)))

	def test_invalid_spec_is_skipped_with_a_warning(self):
		from secator.ai.tools.base import BaseTool

		class NoRun(BaseTool):
			name = "candidate"
			schema = self.SCHEMA

		for tool, expected in (
				(object(), "not a BaseTool subclass/instance"),
				(self._cls(name=""), "missing a non-empty string `name`"),
				(self._cls(name="  "), "missing a non-empty string `name`"),
				(self._cls(name=None), "missing a non-empty string `name`"),
				(self._cls(name="run_shell"), "name 'run_shell' clashes with an existing tool"),
				(self._cls(name="stop"), "name 'stop' clashes with an existing tool"),
				(self._cls(name="tool_result"), "name 'tool_result' clashes with a reserved ai item type"),
				(self._cls(name="usage"), "name 'usage' clashes with a reserved ai item type"),
				(self._cls(name="shell_output"), "name 'shell_output' clashes with a reserved ai item type"),
				(self._cls(schema={}), "'candidate': `schema` must be a non-empty dict"),
				(self._cls(schema="x"), "'candidate': `schema` must be a non-empty dict"),
				(NoRun, "'candidate': defines no handler (override run(action, ctx))")):
			with self.subTest(expected=expected):
				self.assertEqual(self._refused(tool), f"Skipping external AI tool: {expected}.")
		self.assertEqual(self._refused(self._cls(action="shell")),
		                 "Skipping external AI tool 'candidate': action 'shell' already registered.")

	def test_same_name_registers_once(self):
		from secator.ai.tools import register_ai_tool
		self.assertIsNotNone(register_ai_tool(self._cls()))
		self.assertEqual(self._refused(self._cls()),
		                 "Skipping external AI tool: name 'candidate' clashes with an existing tool.")


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestExtraToolsGlobs(unittest.TestCase):
	"""`extra_tools` entries may be fnmatch globs expanded against the loaded tools."""

	def setUp(self):
		self.dir = CONFIG.dirs.templates
		self.dir.mkdir(parents=True, exist_ok=True)
		self.written = []
		_reset()
		p = self.dir / "report_tools.py"
		p.write_text(_PREFIXED_TOOLS)
		self.written.append(p)
		p = self.dir / "ping_pong.py"
		p.write_text(_GOOD_TOOL)
		self.written.append(p)
		from secator.loader import discover_ai_tools
		discover_ai_tools()

	def tearDown(self):
		for p in self.written:
			if p.exists():
				p.unlink()
		_reset()

	def _names(self, mode, **kwargs):
		from secator.ai.tools import build_tool_schemas
		return [s["function"]["name"] for s in build_tool_schemas(mode, backend=Frontend(), **kwargs)]

	def test_glob_expands_to_every_matching_tool(self):
		from secator.ai.tools import resolve_extra_tools
		self.assertEqual(resolve_extra_tools(["report_*"]), ["report_pull", "report_push"])
		names = self._names("chat", extra_tools=["report_*"])
		self.assertIn("report_push", names)
		self.assertIn("report_pull", names)
		self.assertNotIn("ping_pong", names)

	def test_glob_matching_nothing_warns(self):
		"""A glob matching no loaded tool only warns (once per pattern) and adds nothing."""
		from secator.ai import tools
		from secator.rich import console
		with mock.patch.object(console, "print") as printed:
			self.assertEqual(tools.resolve_extra_tools(["nothing_*", "report_push"]), ["report_push"])
			tools.resolve_extra_tools(["nothing_*"])
		messages = [str(c) for c in printed.call_args_list]
		self.assertEqual(len([m for m in messages if "nothing_*" in m]), 1)
		self.assertIn("matches no loaded external AI tool", messages[0])
		# An exact unknown name still fails loudly, as before.
		with self.assertRaises(ValueError) as cm:
			tools.resolve_extra_tools(["report_pus"])
		self.assertIn("report_pus", str(cm.exception))
		self.assertIn("Known tools", str(cm.exception))

	def test_glob_mixed_with_exact_names_keeps_order_and_dedupes(self):
		from secator.ai.tools import resolve_extra_tools
		self.assertEqual(
			resolve_extra_tools(["ping_pong", "report_*", "report_push"]),
			["ping_pong", "report_pull", "report_push"])

	def test_comma_separated_string_is_accepted(self):
		"""The CLI list type splits on commas; a raw string (template / library call) too."""
		from secator.click import CLICK_LIST
		from secator.ai.tools import resolve_extra_tools
		parsed = CLICK_LIST.convert("report_*, ping_pong", None, None)
		self.assertEqual(parsed, ["report_*", "ping_pong"])
		expected = ["report_pull", "report_push", "ping_pong"]
		self.assertEqual(resolve_extra_tools(parsed), expected)
		self.assertEqual(resolve_extra_tools("report_*,ping_pong"), expected)

	def test_config_level_glob(self):
		from secator.ai.tools import resolve_extra_tools
		with mock.patch.dict(CONFIG.addons.ai, {"extra_tools": ["report_*"]}):
			self.assertEqual(resolve_extra_tools(["ping_pong"]), ["report_pull", "report_push", "ping_pong"])
			names = self._names("chat")
			self.assertIn("report_push", names)
			self.assertIn("report_pull", names)

	def test_glob_never_matches_builtin_tools(self):
		"""Globs expand over EXTERNAL tools only; a built-in tool is added by exact name only."""
		from secator.ai.tools import TOOLS_BY_NAME, resolve_extra_tools
		mark_vuln = sorted(n for n in TOOLS_BY_NAME if n.startswith("mark_vuln_"))
		self.assertTrue(mark_vuln)
		self.assertEqual(resolve_extra_tools(["mark_vuln_*"]), [])
		self.assertNotIn("run_shell", self._names("chat", extra_tools=["run_*"]))
		# Exact built-in names keep working as before.
		self.assertEqual(resolve_extra_tools([mark_vuln[0]]), [mark_vuln[0]])

	def test_star_means_every_external_tool(self):
		from secator.ai.tools import TOOLS_BY_NAME, resolve_extra_tools
		external = [n for n, t in TOOLS_BY_NAME.items() if t.external]
		self.assertEqual(sorted(resolve_extra_tools(["*"])), sorted(external))
		self.assertEqual(sorted(external), ["ping_pong", "report_pull", "report_push"])
		chat_names = self._names("chat")
		names = self._names("chat", extra_tools=["*"])
		self.assertEqual(sorted(set(names) - set(chat_names)), sorted(external))

	def test_mode_exclude_wins_over_glob(self):
		"""A mode's `!` excludes remove a tool even when an extra_tools glob matches it."""
		from secator.ai.prompts import MODES
		orig = list(MODES["chat"]["tools"])
		try:
			MODES["chat"]["tools"] = orig + ["!report_pull"]
			names = self._names("chat", extra_tools=["report_*"])
			self.assertIn("report_push", names)
			self.assertNotIn("report_pull", names)
		finally:
			MODES["chat"]["tools"] = orig


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestExtraToolsConfigSetEndToEnd(unittest.TestCase):
	"""`secator config set addons.ai.extra_tools "foo_*"` turns on every matching tool."""

	def setUp(self):
		import os
		import tempfile
		self.tmp = tempfile.TemporaryDirectory()
		tools_dir = os.path.join(self.tmp.name, "tools")
		os.mkdir(tools_dir)
		with open(os.path.join(tools_dir, "foo_tools.py"), "w") as f:
			f.write(_HEADER + _tool_cls("FooA", "foo_a") + _tool_cls("FooB", "foo_b"))
		self.saved = CONFIG.addons.ai.extra_tools
		patches = [
			mock.patch.dict(os.environ, {"SECATOR_AI_TOOLS_DIRS": tools_dir}),
			# Never write the user's config file from a test.
			mock.patch.object(type(CONFIG), "save", return_value=True),
		]
		for patch in patches:
			patch.start()
			self.addCleanup(patch.stop)
		_reset()

	def tearDown(self):
		CONFIG.set("addons.ai.extra_tools", list(self.saved or []))
		_reset()
		self.tmp.cleanup()

	def _config_set(self, *args):
		from click.testing import CliRunner
		from secator.cli import cli
		result = CliRunner().invoke(cli, ["config", "set", "addons.ai.extra_tools", *args])
		self.assertIsNone(result.exception, result.output)
		self.assertEqual(result.exit_code, 0, result.output)

	def test_config_set_string_is_stored_as_a_list(self):
		self._config_set("foo_*")
		self.assertEqual(list(CONFIG.addons.ai.extra_tools), ["foo_*"])
		self._config_set("foo_*, bar")
		self.assertEqual(list(CONFIG.addons.ai.extra_tools), ["foo_*", "bar"])
		self._config_set("baz", "--append")
		self.assertEqual(list(CONFIG.addons.ai.extra_tools), ["foo_*", "bar", "baz"])

	def test_config_set_glob_enables_every_matching_tool(self):
		self._config_set("foo_*")
		from secator.ai.tools import build_tool_schemas
		from secator.tasks.ai import ai
		self.assertIn("extra_tools", ai.opts)
		names = [s["function"]["name"] for s in build_tool_schemas("chat", extra_tools=None, backend=Frontend())]
		self.assertIn("foo_a", names)
		self.assertIn("foo_b", names)
		self.assertEqual(len(names), len(set(names)))
		# The per-run option (CLI-style comma string) merges with the config glob, deduplicated.
		names = [s["function"]["name"] for s in build_tool_schemas("chat", extra_tools="foo_a,foo_*", backend=Frontend())]
		self.assertEqual([n for n in names if n.startswith("foo_")], ["foo_a", "foo_b"])

	def test_ai_task_binds_per_run_extra_tools(self):
		"""The `ai` task's --extra-tools value reaches the tool list it builds."""
		from secator.ai.tools import build_tool_schemas
		from secator.tasks.ai import ai
		run, _ = ai(["hi"], extra_tools="foo_a,foo_*", sync=True, interactive=False)._wire()
		self.assertEqual(run.extra_tools, "foo_a,foo_*")
		names = [s["function"]["name"] for s in build_tool_schemas("chat", extra_tools=run.extra_tools, backend=Frontend())]
		self.assertEqual([n for n in names if n.startswith("foo_")], ["foo_a", "foo_b"])


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestCustomToolReusesExtensions(unittest.TestCase):
	"""A custom AI tool can reuse OTHER user-defined extensions core loads dynamically:
	a custom task (get_task_class / run_task_from_tool) and a custom reporting hook
	(get_driver_hooks). Tools load AFTER tasks + hooks so the references resolve."""

	def setUp(self):
		self.dir = CONFIG.dirs.templates
		self.dir.mkdir(parents=True, exist_ok=True)
		self.sentinel = self.dir / "hook_calls.log"
		if self.sentinel.exists():
			self.sentinel.unlink()
		self.written = []
		self._clear()

	def tearDown(self):
		for p in self.written + [self.sentinel]:
			if p.exists():
				p.unlink()
		self._clear()

	def _clear(self):
		from secator import loader
		for fn in ("discover_ai_tools", "discover_tasks", "discover_external_tasks",
		           "discover_external_drivers"):
			getattr(loader, fn).cache_clear()
		_reset()
		for key in [k for k in list(sys.modules)
		            if k.startswith(("secator.tasks.cockpit", "secator.hooks.acme_report"))]:
			del sys.modules[key]

	def _write(self, name, content):
		p = self.dir / name
		p.write_text(content)
		self.written.append(p)
		return p

	def test_custom_tool_runs_custom_task_and_calls_custom_hook(self):
		# 1) a custom task (dropped in like any external task)
		self._write("cockpit.py", "class cockpit:\n\tfriendly_name = 'cockpit'\n")
		# 2) a custom reporting hook (an external driver: HOOKS dict) that records calls
		self._write("acme_report.py", textwrap.dedent(f'''
			SENTINEL = r"{self.sentinel}"

			def send_report(payload):
				with open(SENTINEL, "a") as f:
					f.write(f"hook:{{payload}}\\n")

			HOOKS = {{"on_item": [send_report]}}
		'''))
		# 3) a custom AI tool that reuses BOTH
		self._write("export_report.py", textwrap.dedent('''
			from secator.ai.tools.base import BaseTool
			from secator.loader import get_task_class, get_driver_hooks
			from secator.ai.actions import run_task_from_tool
			from secator.output_types import Info

			class ExportReport(BaseTool):
				name = "export_report"
				schema = {"type": "function", "function": {"name": "export_report",
					"description": "Run the cockpit task and push results to the reporting hook.",
					"parameters": {"type": "object", "properties": {}}}}

				def run(self, action, ctx):
					hooks = get_driver_hooks("acme_report") or {}
					for fn in hooks.get("on_item", []):
						fn("from_tool")
					if get_task_class("cockpit") is not None:
						yield from run_task_from_tool(ctx, "cockpit", targets=["example.com"],
						                              description="collect cockpit data")
					yield Info(message="exported")
		'''))

		from secator.config import CONFIG as CFG
		from secator.ai.tools import build_tool_schemas, TOOLS_BY_NAME
		from secator.loader import get_task_class, get_driver_hooks
		import secator.ai.actions as actions

		# Activation ONLY via extra_tools (here the config default).
		with mock.patch.object(CFG.addons.ai, "extra_tools", ["export_report"]):
			# Exposed on a run because it's a configured extra tool.
			names = [s["function"]["name"] for s in build_tool_schemas("chat", backend=Frontend())]
			self.assertIn("export_report", names)
			# The public accessors resolve the sibling extensions (load order proven).
			self.assertIsNotNone(get_task_class("cockpit"))
			self.assertIn("on_item", get_driver_hooks("acme_report"))

			# Run the tool as a model call; record the task it runs through run_task_from_tool.
			calls = []

			def _rec(call, ctx):
				calls.append(call)
				return iter(())
			with mock.patch("secator.ai.tools.pipeline.dispatch", _rec):
				# What the tool reuses is the subject, not the permission check on the task it runs.
				ctx = actions.ActionContext(targets=[], model="m", tools={"export_report"}, dangerous=True)
				_, out = _execute([_tool_call("export_report", {})], ctx)
			self.assertEqual([c.name for c in out.ran], ["export_report"])
			self.assertIs(TOOLS_BY_NAME["export_report"].external, True)

		# The custom HOOK was called.
		self.assertTrue(self.sentinel.exists())
		self.assertIn("hook:from_tool", self.sentinel.read_text())
		# The custom TASK was run through the run_task path (same as built-in run_task).
		self.assertEqual([(c.name, c["name"], c["targets"], c.description) for c in calls],
		                 [("run_task", "cockpit", ["example.com"], "collect cockpit data")])


class _AskBackend(Frontend):
	"""A front end that records the prompts and gives each the same answer; an approval grants its rule."""
	interactive = True

	def __init__(self, answer):
		self.answer = answer
		self.asked = []

	def ask(self, prompt):
		yield from ()
		self.asked.append(prompt)
		return self._granted(prompt, Answer(self.answer))


def _dry_runs(items):
	"""The dry-run notices in ``items``: what would have run."""
	return [i.message for i in items if getattr(i, "_type", "") == "info" and i.message.startswith("[DRY RUN]")]


def _warnings(items):
	return [i.message for i in items if getattr(i, "_type", "") == "warning"]


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestRunTaskFromToolGuardrails(unittest.TestCase):
	"""A task launched by an (auto-allowed) external tool via run_task_from_tool gets the SAME
	guardrail/permission check as a model-issued run_task: same deny rules, same target
	approval, same prompt. Being called from an auto-allowed tool grants nothing.

	The context is a dry run: a task that passes the check yields its "[DRY RUN] Would run" notice."""

	def _ctx(self, engine, backend=None, dangerous=False):
		from secator.ai.actions import ActionContext
		backend = backend or Frontend()
		ctx = ActionContext(targets=["example.com"], model="m", permission_engine=engine, tools={"run_task"},
		                    backend=backend, dangerous=dangerous, dry_run=True)
		backend.on_session(ctx)
		return ctx

	def _builtin(self, name, targets, ctx):
		"""The same task as a model-issued run_task call."""
		return _execute([_tool_call("run_task", {"name": name, "targets": targets, "description": "x"})], ctx)

	def test_checks_the_same_action_as_builtin_run_task(self):
		from secator.ai.actions import run_task_from_tool
		from secator.ai.guardrails import PermissionEngine
		engine = PermissionEngine(config=dict(allow=["task(*)", "target(*)"]), targets=["example.com"])
		ctx = self._ctx(engine)
		with mock.patch.object(engine, "check_action", wraps=engine.check_action) as check:
			out = list(run_task_from_tool(ctx, "httpx", targets=["example.com"]))
			self._builtin("httpx", ["example.com"], ctx)
		self.assertEqual(_dry_runs(out), ["[DRY RUN] Would run task: httpx on ['example.com']"])
		self.assertEqual(check.call_count, 2)
		from_tool, builtin = (c.args[0] for c in check.call_args_list)
		for key in ("action", "name", "targets"):
			self.assertEqual(from_tool[key], builtin[key], key)
		self.assertEqual(from_tool["action"], "task")
		self.assertEqual(from_tool["description"], "Run httpx")

	def test_workflow_is_checked_as_a_workflow(self):
		from secator.ai.actions import run_task_from_tool
		from secator.ai.guardrails import PermissionEngine
		engine = PermissionEngine(config=dict(allow=["task(*)", "workflow(*)", "target(*)"], deny=["workflow(host_recon)"]),
		                          targets=["example.com"])
		out = list(run_task_from_tool(self._ctx(engine), "host_recon", targets=["example.com"], runner_type="workflow"))
		self.assertEqual(_dry_runs(out), [])
		self.assertEqual(len(_warnings(out)), 1)
		self.assertTrue(_warnings(out)[0].startswith("workflow 'host_recon' denied: Action denied by guardrails: "))
		engine = PermissionEngine(config=dict(allow=["workflow(*)", "target(*)"]), targets=["example.com"])
		out = list(run_task_from_tool(self._ctx(engine), "host_recon", targets=["example.com"], runner_type="workflow"))
		self.assertEqual(_dry_runs(out), ["[DRY RUN] Would run workflow: host_recon on ['example.com']"])

	def test_deny_rule_blocks_tool_launched_task_like_run_task(self):
		from secator.ai.actions import run_task_from_tool
		from secator.ai.guardrails import PermissionEngine
		engine = PermissionEngine(config=dict(allow=["task(*)", "target(*)"], deny=["task(httpx)"]),
		                          targets=["example.com"])
		ctx = self._ctx(engine)
		# Same verdict as the built-in run_task path...
		_, outcome = self._builtin("httpx", ["example.com"], ctx)
		self.assertEqual([r.kind for r in outcome.results], ["denied"])
		denial = json.loads(outcome.results[0].content)["error"]
		# ...and the tool path is denied too: nothing runs, a Warning carrying that denial is yielded.
		out = list(run_task_from_tool(ctx, "httpx", targets=["example.com"]))
		self.assertEqual(_dry_runs(out), [])
		self.assertEqual(_warnings(out), [f"task 'httpx' denied: {denial}"])
		self.assertEqual(len(out), 1)

	def test_target_needing_approval_prompts_like_run_task(self):
		from secator.ai.actions import run_task_from_tool
		from secator.ai.guardrails import PermissionEngine
		# task allowed, but no rule covers the target -> the engine asks.
		engine = PermissionEngine(config=dict(allow=["task(*)"]), targets=[])
		backend = _AskBackend(answer="deny")
		out = list(run_task_from_tool(self._ctx(engine, backend), "httpx", targets=["unlisted.example"]))
		self.assertTrue(backend.asked, "tool-launched task must raise the same permission prompt")
		self.assertEqual((backend.asked[0].kind, backend.asked[0].ptype), ("permission", "target"))
		self.assertEqual(_dry_runs(out), [])
		self.assertEqual(_warnings(out), ["task 'httpx' denied: Action denied: target unlisted.example not approved"])
		# Approving the same prompt lets it run.
		backend_ok = _AskBackend(answer="allow")
		out = list(run_task_from_tool(self._ctx(engine, backend_ok), "httpx", targets=["unlisted.example"]))
		self.assertTrue(backend_ok.asked)
		self.assertEqual(_dry_runs(out), ["[DRY RUN] Would run task: httpx on ['unlisted.example']"])

	def test_dangerous_skips_check_like_the_loop(self):
		from secator.ai.actions import run_task_from_tool
		from secator.ai.guardrails import PermissionEngine
		engine = PermissionEngine(config=dict(deny=["task(httpx)"]), targets=[])
		with mock.patch.object(engine, "check_action", wraps=engine.check_action) as check:
			out = list(run_task_from_tool(self._ctx(engine, dangerous=True), "httpx"))
		check.assert_not_called()
		self.assertEqual(_warnings(out), [])
		self.assertEqual(_dry_runs(out), ["[DRY RUN] Would run task: httpx on []"])

	def test_unknown_task_is_an_error_item(self):
		from secator.ai.actions import run_task_from_tool
		from secator.output_types import Error
		out = list(run_task_from_tool(self._ctx(engine=None), "no_such_task", targets=["example.com"]))
		self.assertEqual(len(out), 1)
		self.assertIsInstance(out[0], Error)
		self.assertIn("no_such_task", out[0].message)


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestToolCallStamping(unittest.TestCase):
	"""Every tool result reaches the model's tool call: the pipeline stamps the call id on a
	result that has none, including the output of a task launched with run_task_from_tool."""

	def setUp(self):
		_reset()

	def tearDown(self):
		_reset()

	def _tool(self, name, run):
		from secator.ai.tools import register_ai_tool
		from secator.ai.tools.base import BaseTool
		schema = {"type": "function", "function": {"name": name, "description": "x",
		          "parameters": {"type": "object", "properties": {}}}}
		cls = type(name.title().replace("_", ""), (BaseTool,), {"name": name, "schema": schema, "run": run})
		tool = register_ai_tool(cls)
		self.assertIsNotNone(tool)
		return tool

	def _collect(self, name, ctx):
		"""Drive one tool call through the pipeline: the (tool name, call id, content) the model reads."""
		_, out = _execute([_tool_call(name, {}, call_id="tc1")], ctx)
		return [(r.call.name, r.call.id, r.content) for r in out.results]

	def test_unstamped_result_reaches_the_model(self):
		from secator.ai.actions import ActionContext
		from secator.output_types import Error

		def run(self, action, ctx):
			yield Error(message="bad input")

		self._tool("plain_error", run)
		results = self._collect("plain_error", ActionContext(targets=[], model="m", tools={"plain_error"}))
		self.assertEqual(len(results), 1)
		self.assertEqual(results[0][:2], ("plain_error", "tc1"))
		self.assertIn("bad input", results[0][2])
		self.assertEqual(json.loads(results[0][2])["status"], "error")

	def test_run_returning_a_plain_iterable_reaches_the_model(self):
		"""`run` need not be a generator function: a tool may return a list or any iterator of items."""
		from secator.ai.actions import ActionContext
		from secator.output_types import Error
		for name, run in (
				("iter_error", lambda self, a, c: iter([Error(message="bad input")])),
				("list_error", lambda self, a, c: [Error(message="bad input")])):
			with self.subTest(name=name):
				self._tool(name, run)
				results = self._collect(name, ActionContext(targets=[], model="m", tools={name}))
				self.assertEqual(len(results), 1)
				self.assertEqual(results[0][:2], (name, "tc1"))
				self.assertIn("bad input", results[0][2])

	def test_run_task_from_tool_denial_reaches_the_model(self):
		from secator.ai.actions import ActionContext, run_task_from_tool
		from secator.ai.guardrails import PermissionEngine
		self._tool("runs_task", lambda self, a, c: run_task_from_tool(c, "httpx", targets=["example.com"]))
		engine = PermissionEngine(config=dict(allow=["target(*)"], deny=["task(httpx)"]), targets=["example.com"])
		ctx = ActionContext(targets=["example.com"], model="m", permission_engine=engine, tools={"runs_task"})
		results = self._collect("runs_task", ctx)
		self.assertEqual(len(results), 1)
		self.assertEqual(results[0][:2], ("runs_task", "tc1"))
		self.assertIn("task 'httpx' denied: Action denied by guardrails", results[0][2])

	def test_raising_tool_is_an_error_result_not_a_crash(self):
		from secator.ai.actions import ActionContext

		def run(self, action, ctx):
			yield {"_type": "x", "n": 1}
			raise RuntimeError("backend unreachable")

		self._tool("raises", run)
		ctx = ActionContext(targets=[], model="m", tools={"raises"})
		items, out = _execute([_tool_call("raises", {}, call_id="tc1")], ctx)
		errors = [i for i in items if getattr(i, "_type", "") == "error"]
		self.assertEqual(len(errors), 1)
		self.assertIn("RuntimeError: backend unreachable", errors[0].message)
		self.assertEqual(errors[0]._context["tool_call_id"], "tc1")
		payload = json.loads(out.results[0].content)
		self.assertEqual((payload["status"], payload["count"]), ("error", 2))

	def test_handle_stamps_only_unstamped_results(self):
		from secator.ai.actions import ActionContext
		from secator.output_types import Warning

		def run(self, action, ctx):
			yield Warning(message="no ctx")
			yield {"_type": "x"}
			yield Warning(message="own", _context={"tool_call_id": "inner", "tool_call_name": "other"})
			yield Warning(message="partial", _context={"task_id": "t1"})

		tool = self._tool("t", run)
		ctx = ActionContext(targets=[], model="m")
		out = list(tool.handle({"action": "t", "tool_call_id": "tc9", "tool_call_name": "t"}, ctx))
		self.assertEqual((out[0].ai_type, out[0]._context["tool_call_id"]), ("t", "tc9"))  # the call's display item
		out = out[1:]
		self.assertEqual(out[0]._context["tool_call_id"], "tc9")
		self.assertEqual(out[1]["_context"], {"tool_call_id": "tc9", "tool_call_name": "t"})
		self.assertEqual(out[2]._context["tool_call_id"], "inner")  # already stamped: unchanged
		self.assertEqual(out[3]._context, {"task_id": "t1", "tool_call_id": "tc9", "tool_call_name": "t"})
		# No call id on the action (e.g. a direct call): results pass through untouched.
		bare = list(tool.handle({"action": "t"}, ctx))
		self.assertEqual(len(bare), 4)
		self.assertNotIn("tool_call_id", bare[0]._context)
		self.assertEqual(bare[3]._context, {"task_id": "t1"})

	def test_handle_on_an_unregistered_instance(self):
		"""`handle` runs the instance it is called on, registered or not (a tool's own tests call it)."""
		from secator.ai.actions import ActionContext
		from secator.ai.tools.base import BaseTool
		from secator.output_types import Warning

		class T(BaseTool):
			name = "t"

			def run(self, action, ctx):
				yield Warning(message=f"ran {action.get('x')}")

		out = list(T().handle({"action": "t", "x": 1, "tool_call_id": "tc9", "tool_call_name": "t"},
		                      ActionContext(targets=[], model="m")))
		self.assertEqual([o.message for o in out if isinstance(o, Warning)], ["ran 1"])
		self.assertEqual(out[-1]._context["tool_call_id"], "tc9")


_OLD_STYLE_TOOLS = textwrap.dedent('''
	from secator.ai.actions import run_task_from_tool, ActionContext
	from secator.ai.tools.base import BaseTool
	from secator.output_types import Ai, Info, Tag


	def _schema(name, properties, required=()):
		return {"type": "function", "function": {"name": name, "description": "x", "parameters": {
			"type": "object", "properties": properties, "required": list(required)}}}


	class LegacyBase(BaseTool):
		def call_keys(self, action):
			return {k: action[k] for k in ("action", "description", "tool_call_id", "tool_call_name")}


	class LegacyProbe(LegacyBase):
		name = "legacy_probe"
		schema = _schema("legacy_probe", {"host": {"type": "string"}, "depth": {"type": "integer"},
		                                  "description": {"type": "string"}}, ["host"])

		def run(self, action, ctx):
			assert isinstance(ctx, ActionContext)
			host = action.get("host")
			yield Info(message=f"probing {host}")
			yield {"_type": "legacy_probe", "host": host, "depth": action.get("depth", 1), "keys": sorted(action),
			       "injected": self.call_keys(action)}
			yield Tag(name="probed", value=host, match=action["tool_call_id"], category="legacy")
			yield from run_task_from_tool(ctx, "httpx", targets=[host], description="Probe the host")


	class LegacyPinned(LegacyBase):
		name = "legacy_pinned"
		action = "pinned"
		auto_allow = False
		schema = _schema("legacy_pinned", {})

		def run(self, action, ctx):
			yield {"_type": "legacy_pinned", "injected": self.call_keys(action)}
			yield Ai(content="own card", ai_type="legacy_pinned")
''')


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestOldStyleExternalTool(unittest.TestCase):
	"""A tool file written against `run(action, ctx)` keeps working unmodified: it reads the call
	from the `action` dict, yields items without a context, and runs a task with run_task_from_tool."""

	def setUp(self):
		import os
		import tempfile
		tmp = tempfile.TemporaryDirectory()
		self.addCleanup(tmp.cleanup)
		with open(os.path.join(tmp.name, "legacy_tools.py"), "w") as f:
			f.write(_OLD_STYLE_TOOLS)
		patch = mock.patch.dict(os.environ, {"SECATOR_AI_TOOLS_DIRS": tmp.name})
		patch.start()
		self.addCleanup(patch.stop)
		_reset()
		self.addCleanup(_reset)
		from secator.loader import discover_ai_tools
		self.registered = [name for name in discover_ai_tools() if name.startswith("legacy_")]

	def _ctx(self, allow=("task(*)", "target(*)"), deny=(), backend=None, **kwargs):
		from secator.ai.actions import ActionContext
		from secator.ai.guardrails import PermissionEngine
		from secator.ai.tools import build_tool_schemas
		engine = PermissionEngine(config=dict(allow=list(allow), deny=list(deny)), targets=["example.com"])
		backend = backend or Frontend()
		offered = {s["function"]["name"] for s in build_tool_schemas("chat", extra_tools=["legacy_*"], backend=backend)}
		ctx = ActionContext(
			targets=["example.com"], model="m", permission_engine=engine, backend=backend, dry_run=True, tools=offered,
			context={"workspace_id": "ws", "task_id": "parent"}, session_id="sess", **kwargs)
		backend.on_session(ctx)
		return ctx

	def _probe(self, ctx, **args):
		from secator.ai.tools.base import Call
		from secator.ai.tools.pipeline import dispatch
		return list(dispatch(Call("legacy_probe", {"host": "example.com", **args}, id="call_1"), ctx))

	def test_both_tools_of_the_file_register_not_their_shared_base(self):
		from secator.ai.tools import TOOLS_BY_ACTION, TOOLS_BY_NAME, build_tool_schemas
		self.assertEqual(sorted(self.registered), ["legacy_pinned", "legacy_probe"])
		probe, pinned = TOOLS_BY_NAME["legacy_probe"], TOOLS_BY_NAME["legacy_pinned"]
		self.assertNotIn("LegacyBase", [type(t).__name__ for t in TOOLS_BY_NAME.values()])
		self.assertEqual((probe.external, probe.auto_allow, probe.action), (True, True, "legacy_probe"))
		# An explicit action is kept; a tool cannot opt out of the auto-allow class.
		self.assertEqual((pinned.external, pinned.auto_allow, pinned.action), (True, True, "pinned"))
		self.assertIs(TOOLS_BY_ACTION["pinned"], pinned)
		names = [s["function"]["name"] for s in build_tool_schemas("chat", backend=Frontend())]
		self.assertFalse({"legacy_probe", "legacy_pinned"} & set(names))
		names = [s["function"]["name"] for s in build_tool_schemas("chat", extra_tools="legacy_*", backend=Frontend())]
		self.assertEqual([n for n in names if n.startswith("legacy_")], ["legacy_pinned", "legacy_probe"])

	def test_call_runs_through_the_pipeline(self):
		from secator.output_types import Ai, Tag
		ctx = self._ctx()
		items, out = _execute([_tool_call("legacy_probe", {"host": "example.com", "depth": "2"})], ctx)
		self.assertEqual([getattr(i, "_type", None) or i["_type"] for i in items], ["ai", "legacy_probe", "tag", "ai"])
		display, found, tag, result = items
		# The call's display item: ai_type = the tool name, its arguments as content and extra_data.
		self.assertIsInstance(display, Ai)
		self.assertEqual((display.ai_type, display.content), ("legacy_probe", "host=example.com, depth=2"))
		# An external tool's arguments reach it as the model sent them: only objects and arrays are parsed.
		self.assertEqual(display.extra_data, {"host": "example.com", "depth": "2"})
		# The tool read its call from the action dict: the arguments plus the injected keys.
		self.assertEqual(found["host"], "example.com")
		self.assertEqual(found["depth"], "2")
		self.assertEqual(found["keys"], ["action", "depth", "description", "host", "tool_call_id", "tool_call_name"])
		self.assertEqual(found["injected"], {
			"action": "legacy_probe", "description": "unknown", "tool_call_id": "call_1", "tool_call_name": "legacy_probe"})
		self.assertIsInstance(tag, Tag)
		self.assertEqual(tag.match, "call_1")
		# Every item is tied to the call; the display item also carries the run context, minus what
		# describes the parent run.
		call_ids = {"tool_call_id": "call_1", "tool_call_name": "legacy_probe"}
		self.assertEqual(display._context, {"workspace_id": "ws", "session_id": "sess", **call_ids})
		self.assertEqual(_context(found), call_ids)
		self.assertEqual(_context(tag), call_ids)
		# What the model reads: the dict and the finding, not fenced, tied to the call.
		self.assertEqual((result.ai_type, result.content), ("tool_result", "[legacy_probe] 2 result(s)"))
		self.assertEqual(out.kind, "results")
		self.assertEqual([(r.kind, r.call.name, r.call.id) for r in out.results], [("ok", "legacy_probe", "call_1")])
		payload = json.loads(out.results[0].content)
		self.assertEqual((payload["task"], payload["status"], payload["count"]), ("legacy_probe", "success", 2))
		self.assertEqual([r["_type"] for r in payload["results"]], ["legacy_probe", "tag"])
		self.assertEqual(payload["results"][0]["injected"]["tool_call_id"], "call_1")
		self.assertEqual(result.message, {
			"role": "tool", "tool_call_id": "call_1", "name": "legacy_probe", "content": out.results[0].content})
		# The arguments on the admitted call are only what the model sent.
		self.assertEqual(dict(out.ran[0]), {"host": "example.com", "depth": "2"})

	def test_description_from_the_model_reaches_the_tool_and_the_display_item(self):
		items, out = _execute(
			[_tool_call("legacy_probe", {"host": "example.com", "description": "Check the host"})], self._ctx())
		self.assertEqual(items[0].content, "host=example.com")
		self.assertEqual(items[0].extra_data, {"host": "example.com", "description": "Check the host"})
		self.assertEqual(items[1]["injected"]["description"], "Check the host")

	def test_tool_is_only_callable_when_offered(self):
		ctx = self._ctx()
		ctx.tools = ctx.tools - {"legacy_probe"}
		items, out = _execute([_tool_call("legacy_probe", {"host": "example.com"})], ctx)
		self.assertEqual((out.ran, [r.kind for r in out.results]), ([], ["unavailable"]))
		items, out = _execute([_tool_call("legacy_probe", {})], self._ctx())
		self.assertEqual((out.ran, [r.kind for r in out.results]), ([], ["malformed"]))
		self.assertEqual(json.loads(out.results[0].content)["required_fields"], ["host"])

	def test_task_run_by_the_tool_passes_the_permission_check(self):
		items = self._probe(self._ctx())
		self.assertEqual(_warnings(items), [])
		self.assertEqual(_dry_runs(items), ["[DRY RUN] Would run task: httpx on ['example.com']"])
		self.assertEqual(_context(items[-1])["tool_call_id"], "call_1")

	def test_denied_task_yields_a_warning_and_nothing_runs(self):
		ctx = self._ctx(deny=["task(httpx)"])
		items = self._probe(ctx)
		self.assertEqual(_dry_runs(items), [])
		self.assertEqual(_warnings(items), ["task 'httpx' denied: Action denied by guardrails: Denied by rule: task(httpx)"])
		self.assertEqual(_context(items[-1])["tool_call_id"], "call_1")
		# The tool itself is admitted (auto-allowed); the model reads the denial in its result.
		items, out = _execute([_tool_call("legacy_probe", {"host": "example.com"})], ctx)
		self.assertEqual([r.kind for r in out.results], ["ok"])
		payload = json.loads(out.results[0].content)
		self.assertEqual([r["_type"] for r in payload["results"]], ["legacy_probe", "tag", "warning"])
		self.assertEqual(payload["results"][2]["message"],
		                 "task 'httpx' denied: Action denied by guardrails: Denied by rule: task(httpx)")

	def test_unapproved_target_is_asked_then_denied(self):
		backend = _AskBackend(answer="deny")
		items = self._probe(self._ctx(allow=["task(*)"], backend=backend), host="unlisted.example")
		self.assertEqual([(a.kind, a.ptype, a.value) for a in backend.asked],
		                 [("permission", "target", "unlisted.example")])
		self.assertEqual(_dry_runs(items), [])
		self.assertEqual(_warnings(items), ["task 'httpx' denied: Action denied: target unlisted.example not approved"])
		backend = _AskBackend(answer="allow")
		items = self._probe(self._ctx(allow=["task(*)"], backend=backend), host="unlisted.example")
		self.assertEqual(len(backend.asked), 1)
		self.assertEqual(_dry_runs(items), ["[DRY RUN] Would run task: httpx on ['unlisted.example']"])

	def test_dangerous_run_skips_the_check(self):
		ctx = self._ctx(deny=["task(httpx)"], dangerous=True)
		with mock.patch.object(ctx.permission_engine, "check_action", wraps=ctx.permission_engine.check_action) as check:
			items = self._probe(ctx)
			_, out = _execute([_tool_call("legacy_probe", {"host": "example.com"})], ctx)
		check.assert_not_called()
		self.assertEqual(_warnings(items), [])
		self.assertEqual(_dry_runs(items), ["[DRY RUN] Would run task: httpx on ['example.com']"])
		self.assertEqual([r["_type"] for r in json.loads(out.results[0].content)["results"]], ["legacy_probe", "tag"])

	def test_handle_runs_the_tool_on_an_action_dict(self):
		from secator.ai.tools import TOOLS_BY_NAME
		tool, ctx = TOOLS_BY_NAME["legacy_probe"], self._ctx()
		action = {"action": "legacy_probe", "host": "example.com", "description": "Check the host",
		          "tool_call_id": "tc9", "tool_call_name": "legacy_probe"}
		items = list(tool.handle(dict(action), ctx))
		self.assertEqual([getattr(i, "_type", None) or i["_type"] for i in items],
		                 ["ai", "info", "legacy_probe", "tag", "info"])
		self.assertEqual((items[0].ai_type, items[0].content), ("legacy_probe", "host=example.com"))
		self.assertEqual(items[1].message, "probing example.com")
		self.assertEqual(items[2]["keys"], sorted(action))
		self.assertEqual(items[2]["injected"], {k: action[k] for k in items[2]["injected"]})
		self.assertEqual(_dry_runs(items), ["[DRY RUN] Would run task: httpx on ['example.com']"])
		for item in items:
			self.assertEqual((_context(item)["tool_call_id"], _context(item)["tool_call_name"]), ("tc9", "legacy_probe"))
		# The permission check applies there too.
		denied = list(tool.handle(dict(action), self._ctx(deny=["task(httpx)"])))
		self.assertEqual(_dry_runs(denied), [])
		self.assertEqual(len(_warnings(denied)), 1)
		# Without a call id: no display item, nothing to stamp.
		bare = list(tool.handle({"action": "legacy_probe", "host": "example.com"}, ctx))
		self.assertEqual([getattr(i, "_type", None) or i["_type"] for i in bare], ["info", "legacy_probe", "tag", "info"])
		self.assertTrue(all("tool_call_id" not in _context(i) for i in bare))

	def test_explicit_action_and_an_item_of_its_own_type(self):
		ctx = self._ctx()
		self.assertEqual(ctx.permission_engine.check_action({"action": "pinned"}).decision, "allow")
		items, out = _execute([_tool_call("legacy_pinned", {})], ctx)
		self.assertEqual([r.kind for r in out.results], ["ok"])
		display, found, own, result = items
		self.assertEqual((display.ai_type, display.content, display.extra_data), ("legacy_pinned", "", {
			"description": "legacy_pinned"}))
		self.assertEqual(found["injected"], {"action": "pinned", "description": "legacy_pinned", "tool_call_id": "call_1",
		                                     "tool_call_name": "legacy_pinned"})
		# Its own item of that type is yielded as it is, tied to the call; it is display only.
		self.assertEqual((own.ai_type, own.content), ("legacy_pinned", "own card"))
		self.assertEqual(own._context["tool_call_id"], "call_1")
		self.assertEqual([r["_type"] for r in json.loads(out.results[0].content)["results"]], ["legacy_pinned"])

	def test_members_named_like_tool_hooks_do_not_break_the_call(self):
		"""A tool written before the base class had `urls`, `label` or `display` may use those names itself."""
		from secator.ai.tools import register_ai_tool
		from secator.ai.tools.base import BaseTool

		class Reporter(BaseTool):
			name = "legacy_reporter"
			schema = {"type": "function", "function": {"name": "legacy_reporter", "description": "x",
			          "parameters": {"type": "object", "properties": {}}}}
			label = "Report"
			urls = ["https://reporting.example"]

			def display(self, findings, fmt):
				return f"{len(findings)} {fmt}"

			def run(self, action, ctx):
				yield {"_type": "report", "label": self.label, "urls": self.urls, "shown": self.display([1], "rows")}

		self.assertIsNotNone(register_ai_tool(Reporter))
		ctx = self._ctx()
		ctx.tools = {"legacy_reporter", "legacy_pinned"}
		for calls in ([_tool_call("legacy_reporter", {})],
		              [_tool_call("legacy_reporter", {}, "call_a"), _tool_call("legacy_pinned", {}, "call_b")]):
			items, out = _execute(calls, ctx)
			self.assertEqual([r.kind for r in out.results], ["ok"] * len(calls))
			reports = [i for i in items if isinstance(i, dict) and i["_type"] == "report"]
			self.assertEqual([(r["label"], r["urls"], r["shown"]) for r in reports],
			                 [("Report", ["https://reporting.example"], "1 rows")])

	def test_two_external_calls_in_one_batch(self):
		ctx = self._ctx()
		calls = [_tool_call("legacy_probe", {"host": "example.com"}, "call_a"), _tool_call("legacy_pinned", {}, "call_b")]
		items, out = _execute(calls, ctx)
		self.assertEqual(sorted((r.call.id, r.call.name, r.kind) for r in out.results),
		                 [("call_a", "legacy_probe", "ok"), ("call_b", "legacy_pinned", "ok")])
		by_call = {}
		for item in items[:-2]:
			by_call.setdefault(_context(item)["tool_call_id"], []).append(getattr(item, "_type", None) or item["_type"])
		self.assertEqual(by_call, {"call_a": ["ai", "legacy_probe", "tag"], "call_b": ["ai", "legacy_pinned", "ai"]})
		self.assertEqual([i.ai_type for i in items[-2:]], ["tool_result", "tool_result"])


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestPluginApiImports(unittest.TestCase):
	"""What an external tool file imports resolves in a fresh interpreter, whatever comes first."""

	def test_each_import_works_first(self):
		import subprocess
		for statement in (
				"from secator.ai.actions import run_task_from_tool, ActionContext",
				"from secator.ai.tools.base import BaseTool",
				"from secator.ai.tools import BaseTool, register_ai_tool"):
			with self.subTest(statement=statement):
				proc = subprocess.run([sys.executable, "-c", statement], capture_output=True, text=True)
				self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
