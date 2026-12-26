"""Tests for secator.ai.tools module."""
import pytest
import json
import types
import unittest
from unittest import mock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.interactivity import Frontend


def _tool_call(name, arguments, call_id="call_1"):
	"""A tool call as a provider returns it: the arguments are a JSON string (or None)."""
	if arguments is not None and not isinstance(arguments, str):
		arguments = json.dumps(arguments)
	return types.SimpleNamespace(id=call_id, function=types.SimpleNamespace(name=name, arguments=arguments))


def _execute(tool_calls, ctx):
	"""Drain ``pipeline.execute``: the items it yields and its ``Outcome``."""
	from secator.ai.tools.pipeline import execute
	items, steps = [], execute(tool_calls, ctx)
	while True:
		try:
			items.append(next(steps))
		except StopIteration as stop:
			return items, stop.value


def _no_run(self, call, ctx):
	yield from ()


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestToolSchemas(unittest.TestCase):
	"""Verify TOOL_SCHEMAS structure and content."""

	def test_tool_schemas_is_dict(self):
		from secator.ai.tools import TOOL_SCHEMAS
		self.assertIsInstance(TOOL_SCHEMAS, dict)

	def test_tool_schemas_expected_set(self):
		from secator.ai.tools import TOOL_SCHEMAS
		# `stop` is NOT in TOOL_SCHEMAS — it is injected per-backend via get_extra_tools.
		expected = {"run_task", "run_workflow", "run_shell", "query_workspace",
		            "fetch_url", "update_plan", "web_search", "list_runners",
		            "run_subagent", "message_subagent", "add_finding", "mark_vuln_exploited", "mark_vuln_false_positive",
		            "mark_vuln_fixed", "mark_vuln_exploit_failed", "update_finding", "add_note", "change_mode",
		            "get_runner", "stop_runner", "check_background_jobs", "cancel_background_job",
		            "mark_vuln_exploit_in_progress"}
		self.assertEqual(set(TOOL_SCHEMAS.keys()), expected)

	def test_tool_schemas_openai_format(self):
		from secator.ai.tools import TOOL_SCHEMAS
		for name, schema in TOOL_SCHEMAS.items():
			self.assertEqual(schema["type"], "function", f"{name} missing type=function")
			func = schema["function"]
			self.assertIn("name", func, f"{name} missing function.name")
			self.assertIn("description", func, f"{name} missing function.description")
			self.assertIn("parameters", func, f"{name} missing function.parameters")
			params = func["parameters"]
			self.assertEqual(params["type"], "object", f"{name} params type != object")
			self.assertIn("properties", params, f"{name} missing properties")
			self.assertIn("required", params, f"{name} missing required")

	def test_run_task_params(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS["run_task"]["function"]["parameters"]["properties"]
		required = TOOL_SCHEMAS["run_task"]["function"]["parameters"]["required"]
		self.assertIn("name", props)
		self.assertIn("targets", props)
		self.assertIn("opts", props)
		self.assertEqual(props["name"]["type"], "string")
		self.assertEqual(props["targets"]["type"], "array")
		self.assertEqual(props["opts"]["type"], "object")
		self.assertIn("name", required)
		self.assertIn("targets", required)
		self.assertNotIn("opts", required)

	def test_run_workflow_params(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS["run_workflow"]["function"]["parameters"]["properties"]
		required = TOOL_SCHEMAS["run_workflow"]["function"]["parameters"]["required"]
		self.assertIn("name", props)
		self.assertIn("targets", props)
		self.assertIn("opts", props)
		self.assertIn("name", required)
		self.assertIn("targets", required)
		self.assertNotIn("opts", required)

	def test_run_shell_params(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS["run_shell"]["function"]["parameters"]["properties"]
		required = TOOL_SCHEMAS["run_shell"]["function"]["parameters"]["required"]
		self.assertIn("command", props)
		self.assertEqual(props["command"]["type"], "string")
		self.assertIn("command", required)

	def test_query_workspace_params(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS["query_workspace"]["function"]["parameters"]["properties"]
		required = TOOL_SCHEMAS["query_workspace"]["function"]["parameters"]["required"]
		self.assertIn("query", props)
		self.assertIn("limit", props)
		self.assertEqual(props["query"]["type"], "object")
		self.assertEqual(props["limit"]["type"], "integer")
		self.assertEqual(props["limit"].get("default"), 100)
		self.assertIn("query", required)
		self.assertNotIn("limit", required)

	def test_interactive_stop_params(self):
		# The interactive `stop` carries reason + optional choices/multiple.
		from secator.ai.tools import STOP_TOOL_SCHEMA
		props = STOP_TOOL_SCHEMA["function"]["parameters"]["properties"]
		required = STOP_TOOL_SCHEMA["function"]["parameters"]["required"]
		self.assertIn("reason", props)
		self.assertIn("choices", props)
		self.assertIn("multiple", props)
		self.assertEqual(props["reason"]["type"], "string")
		self.assertEqual(props["choices"]["type"], "array")
		self.assertIn("reason", required)
		self.assertNotIn("choices", required)

	def test_stop_choices_need_at_least_two(self):
		# A one-item list is not a menu: the schema asks for 2+ choices and the description
		# says a lone next step goes in `reason` instead.
		from secator.ai.tools import STOP_TOOL_SCHEMA
		choices = STOP_TOOL_SCHEMA["function"]["parameters"]["properties"]["choices"]
		self.assertEqual(choices["minItems"], 2)
		self.assertIn("only one next step", choices["description"])

	def test_simple_stop_has_no_choices(self):
		# The `stop` of a run nobody answers is definitive: reason only, no choices.
		from secator.ai.tools import STOP_TOOL_SCHEMA_SIMPLE
		props = STOP_TOOL_SCHEMA_SIMPLE["function"]["parameters"]["properties"]
		self.assertIn("reason", props)
		self.assertNotIn("choices", props)
		self.assertNotIn("multiple", props)

	def test_add_finding_params(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS["add_finding"]["function"]["parameters"]["properties"]
		required = TOOL_SCHEMAS["add_finding"]["function"]["parameters"]["required"]
		params = TOOL_SCHEMAS["add_finding"]["function"]["parameters"]
		self.assertIn("_type", props)
		self.assertEqual(props["_type"]["type"], "string")
		self.assertIn("_type", required)
		self.assertTrue(params.get("additionalProperties", False))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestBuildToolSchemas(unittest.TestCase):
	"""Verify build_tool_schemas filters by mode."""

	def test_scan_mode_returns_all_tools(self):
		from secator.ai.tools import build_tool_schemas, TOOL_SCHEMAS
		schemas = build_tool_schemas("scan", backend=Frontend())
		self.assertEqual(len(schemas), len(TOOL_SCHEMAS) + 1)
		names = {s["function"]["name"] for s in schemas}
		self.assertEqual(names, set(TOOL_SCHEMAS.keys()) | {"stop"})  # `stop` comes from the front end

	def test_chat_mode_excludes_task_and_workflow(self):
		from secator.ai.tools import build_tool_schemas
		schemas = build_tool_schemas("chat", backend=Frontend())
		names = {s["function"]["name"] for s in schemas}
		# chat is strictly read-only (#1469): no escalation (run_task/run_workflow),
		# no shell, no finding writes — it keeps query + the same-mode run_subagent helper.
		self.assertNotIn("run_task", names)
		self.assertNotIn("run_workflow", names)
		self.assertNotIn("run_shell", names)
		self.assertNotIn("add_finding", names)
		self.assertIn("query_workspace", names)
		self.assertIn("run_subagent", names)

	def test_exploit_mode_includes_query(self):
		from secator.ai.tools import build_tool_schemas
		schemas = build_tool_schemas("exploit", backend=Frontend())
		names = {s["function"]["name"] for s in schemas}
		self.assertIn("query_workspace", names)
		self.assertIn("run_task", names)
		self.assertIn("run_workflow", names)
		self.assertIn("run_shell", names)
		self.assertIn("add_finding", names)
		# exploit can delegate a subagent just like scan (the tool docstring even says
		# "hand a confirmed vuln to an exploit subagent"); without this, the model tried
		# the run_task(name="ai") workaround, hit the guard that points at run_subagent,
		# and dead-ended because the tool wasn't exposed in this mode.
		self.assertIn("run_subagent", names)

	def test_contribute_mode_authors_code_not_findings(self):
		"""contribute is a directly-selected code-authoring mode: it RUNS runners
		(task/workflow/shell) to exercise what it builds, searches, and delegates to
		subagents — but it writes NO findings (add_finding/mark_vuln_*) and cannot
		change_mode (terminal, host-side mode)."""
		from secator.ai.tools import build_tool_schemas
		names = {s["function"]["name"] for s in build_tool_schemas("contribute", backend=Frontend())}
		for t in ("run_task", "run_workflow", "run_shell", "run_subagent",
		          "web_search", "fetch_url", "update_plan"):
			self.assertIn(t, names, t)
		for t in ("add_finding", "mark_vuln_exploited", "mark_vuln_false_positive",
		          "mark_vuln_exploit_failed", "update_finding", "change_mode"):
			self.assertNotIn(t, names, t)

	def test_monitor_mode_tool_surface(self):
		"""Monitor reads, re-probes with shell, records outcomes with add_note, retires a gone
		finding (mark_vuln_false_positive) or closes a remediated exploited vuln (mark_vuln_fixed),
		and fixes metadata (update_finding) — but never runs tasks/workflows, adds findings, marks
		exploited, delegates or self-escalates."""
		from secator.ai.tools import build_tool_schemas
		from secator.ai.interactivity import Cli
		names = {s["function"]["name"] for s in build_tool_schemas("monitor", backend=Cli())}
		for present in ["query_workspace", "run_shell", "mark_vuln_false_positive",
		                "mark_vuln_fixed", "update_finding", "add_note", "stop"]:
			self.assertIn(present, names)
		for absent in ["run_task", "run_workflow", "add_finding", "mark_vuln_exploited",
		               "mark_vuln_exploit_failed", "run_subagent", "change_mode"]:
			self.assertNotIn(absent, names)

	def test_research_mode_full_active_surface_minus_change_mode(self):
		"""research is a directly-selected terminal action mode: it gets the full active
		surface (shell to stand up a lab, web_search to find PoCs, run_subagent for
		adversarial fan-out, add_finding to record the Exploit) but NOT change_mode — it
		already has the top surface and must not escalate/de-escalate."""
		from secator.ai.tools import build_tool_schemas
		names = {s["function"]["name"] for s in build_tool_schemas("research", backend=Frontend())}
		for t in ("run_shell", "web_search", "run_subagent", "add_finding", "run_task",
		          "run_workflow", "query_workspace", "mark_vuln_exploited"):
			self.assertIn(t, names, t)
		self.assertNotIn("change_mode", names)

	def test_change_mode_gated_by_pin(self):
		"""change_mode lets the model self-escalate in an AUTO session or from a pinned
		action mode, but a user-PINNED read-only chat must stay read-only (tool withheld),
		and a subagent self-escalates only as the child of an auto run."""
		from secator.ai.tools import build_tool_schemas

		def names(**kw):
			return {s["function"]["name"] for s in build_tool_schemas(backend=Frontend(), **kw)}
		self.assertIn("change_mode", names(mode="chat", mode_is_auto=True))       # auto chat
		self.assertNotIn("change_mode", names(mode="chat", mode_is_auto=False))   # pinned read-only chat
		self.assertIn("change_mode", names(mode="scan", mode_is_auto=False))    # pinned scan
		self.assertIn("change_mode", names(mode="exploit", mode_is_auto=False))   # pinned exploit
		self.assertNotIn("change_mode", names(mode="scan", is_subagent=True, mode_is_auto=False))  # pinned subagent
		self.assertIn("change_mode", names(mode="chat", is_subagent=True, mode_is_auto=True))    # child of an auto run

	def test_subagent_excludes_run_subagent(self):
		"""A subagent has no run_subagent tool (no nested subagents); a non-subagent keeps it."""
		from secator.ai.tools import build_tool_schemas
		from secator.ai.interactivity import Frontend

		def names(**kw):
			return {s["function"]["name"] for s in build_tool_schemas(**kw)}
		self.assertNotIn("run_subagent", names(mode="scan", is_subagent=True, backend=Frontend()))
		self.assertIn("run_subagent", names(mode="scan", is_subagent=False, backend=Frontend()))

	def test_unknown_mode_falls_back_to_chat(self):
		from secator.ai.tools import build_tool_schemas
		chat_schemas = build_tool_schemas("chat", backend=Frontend())
		unknown_schemas = build_tool_schemas("nonexistent_mode", backend=Frontend())
		chat_names = {s["function"]["name"] for s in chat_schemas}
		unknown_names = {s["function"]["name"] for s in unknown_schemas}
		self.assertEqual(chat_names, unknown_names)

	def test_returns_list_of_dicts(self):
		from secator.ai.tools import build_tool_schemas
		schemas = build_tool_schemas("scan", backend=Frontend())
		self.assertIsInstance(schemas, list)
		for s in schemas:
			self.assertIsInstance(s, dict)
			self.assertEqual(s["type"], "function")

	def test_stop_injected_for_every_backend(self):
		"""Every front end offers `stop`: with choices when someone can pick one, without otherwise."""
		from secator.ai.tools import build_tool_schemas
		from secator.ai.interactivity import Cli, Frontend, Remote, Tui
		for backend in (Cli(), Remote(), Tui()):
			stop = next(s for s in build_tool_schemas("scan", backend=backend)
			            if s["function"]["name"] == "stop")
			self.assertIn("choices", stop["function"]["parameters"]["properties"])
		auto_stop = next(s for s in build_tool_schemas("scan", backend=Frontend())
		                 if s["function"]["name"] == "stop")
		self.assertNotIn("choices", auto_stop["function"]["parameters"]["properties"])


class _AdmissionCase(unittest.TestCase):
	"""Sends provider tool calls through ``pipeline.execute`` with the tool's ``run`` replaced by a no-op."""

	def _admit(self, name, arguments):
		from secator.ai.actions import ActionContext
		from secator.ai.tools import TOOLS_BY_NAME
		# Admission is the subject: every registered tool is offered and the permission engine is bypassed.
		ctx = ActionContext(targets=["127.0.0.1"], model="m", dry_run=True, tools=set(TOOLS_BY_NAME), dangerous=True)
		tool = TOOLS_BY_NAME.get(name)
		if tool is None:
			return _execute([_tool_call(name, arguments)], ctx)
		with mock.patch.object(type(tool), "run", _no_run):
			return _execute([_tool_call(name, arguments)], ctx)

	def _call(self, name, arguments):
		"""The ``Call`` a tool call is admitted as."""
		items, out = self._admit(name, arguments)
		self.assertEqual(len(out.ran), 1, [r.content for r in out.results])
		self.assertEqual((out.ran[0].name, out.ran[0].id), (name, "call_1"))
		return out.ran[0]

	def _rejection(self, name, arguments):
		"""The (kind, payload) of a tool call that is not admitted; its item answers the call."""
		items, out = self._admit(name, arguments)
		self.assertEqual(out.ran, [])
		self.assertEqual(len(out.results), 1)
		self.assertEqual([i.ai_type for i in items], ["tool_result"])
		self.assertEqual(items[0].extra_data["error"], True)
		self.assertEqual(items[0].extra_data["tool_name"], name)
		self.assertEqual(items[0].extra_data["blocked"], False)
		self.assertEqual(items[0].message, {
			"role": "tool", "tool_call_id": "call_1", "name": name, "content": out.results[0].content})
		return out.results[0].kind, json.loads(out.results[0].content)

	def _action(self, call):
		from secator.ai.tools import TOOLS_BY_NAME
		return TOOLS_BY_NAME[call.name].action


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestAdmission(_AdmissionCase):
	"""A provider tool call becomes a ``Call`` (or a rejection the model reads) in ``pipeline.execute``."""

	def test_run_task_call(self):
		call = self._call("run_task", {"name": "nmap", "targets": ["127.0.0.1"]})
		self.assertEqual(self._action(call), "task")
		self.assertEqual(dict(call), {"name": "nmap", "targets": ["127.0.0.1"]})

	def test_run_workflow_call(self):
		call = self._call("run_workflow", {"name": "host_recon", "targets": ["example.com"]})
		self.assertEqual(self._action(call), "workflow")
		self.assertEqual(call["name"], "host_recon")

	def test_run_shell_call(self):
		call = self._call("run_shell", {"command": "whoami"})
		self.assertEqual(self._action(call), "shell")
		self.assertEqual(call["command"], "whoami")

	def test_query_workspace_call(self):
		call = self._call("query_workspace", {"query": {"_type": "vulnerability"}, "limit": 50})
		self.assertEqual(self._action(call), "query")
		self.assertEqual(call["query"], {"_type": "vulnerability"})
		self.assertEqual(call["limit"], 50)

	def test_stop_call(self):
		call = self._call("stop", {"reason": "need guidance", "choices": ["a", "b"]})
		self.assertEqual(self._action(call), "stop")
		self.assertEqual(call["reason"], "need guidance")
		self.assertEqual(call["choices"], ["a", "b"])

	def test_uuid_arg_is_normalized_to_underscore(self):
		# Models often drop the leading underscore (`uuid` instead of `_uuid`): admission
		# renames it so finding tools don't error "requires `_uuid`".
		call = self._call("mark_vuln_exploited", {"uuid": "u1", "poc": "# poc"})
		self.assertEqual(call["_uuid"], "u1")
		self.assertNotIn("uuid", call)

	def test_existing_underscore_uuid_wins_over_uuid(self):
		# If the model already sent `_uuid`, don't clobber it with a stray `uuid`.
		call = self._call("mark_vuln_exploited", {"_uuid": "right", "uuid": "wrong", "poc": "x"})
		self.assertEqual(call["_uuid"], "right")

	def test_add_finding_call(self):
		call = self._call("add_finding", {"_type": "vulnerability", "name": "SQLi", "severity": "high"})
		self.assertEqual(self._action(call), "add_finding")
		self.assertEqual(dict(call), {"_type": "vulnerability", "name": "SQLi", "severity": "high"})

	def test_change_mode_call(self):
		call = self._call("change_mode", {"mode": "scan", "reason": "need to scan"})
		self.assertEqual(self._action(call), "change_mode")
		self.assertEqual(call["mode"], "scan")

	def test_arguments_carry_only_what_the_model_sent(self):
		"""An `action` argument is dropped and nothing is injected next to the model's arguments."""
		call = self._call("run_shell", {"command": "id", "action": "task", "description": "Who am I"})
		self.assertEqual(dict(call), {"command": "id", "description": "Who am I"})

	def test_description_falls_back_to_the_argument_naming_the_call(self):
		"""`Call.description`: the model's description, else name / query / command / mode, else "unknown"."""
		self.assertEqual(self._call("run_shell", {"command": "id", "description": "Who am I"}).description, "Who am I")
		self.assertEqual(self._call("run_task", {"name": "nmap", "targets": ["127.0.0.1"]}).description, "nmap")
		self.assertEqual(self._call("run_shell", {"command": "whoami"}).description, "whoami")
		self.assertEqual(self._call("change_mode", {"mode": "scan"}).description, "scan")
		self.assertEqual(self._call("web_search", {"query": "cve poc"}).description, "cve poc")
		self.assertEqual(self._call("update_plan", {"items": [{"text": "a"}]}).description, "unknown")

	def test_unknown_tool_is_rejected(self):
		for arguments in ({"foo": "bar"}, {}):
			kind, payload = self._rejection("nonexistent_tool", arguments)
			self.assertEqual(kind, "unknown")
			self.assertEqual(payload["error"], "Tool call 'call_1' rejected: unknown tool 'nonexistent_tool'")

	def test_non_dict_arguments_rejected(self):
		"""Non-object arguments (a bare JSON number / array / string) are rejected, naming the type sent."""
		for bad, json_type in ((12345, "number"), (["nmap", "10.0.0.1"], "array"), ('"just a string"', "string")):
			kind, payload = self._rejection("run_task", bad)
			self.assertEqual(kind, "malformed")
			self.assertEqual(
				payload["error"], f"Tool call 'call_1' rejected: arguments must be a JSON object, got a JSON {json_type}")

	def test_malformed_json_arguments_rejected(self):
		kind, payload = self._rejection("run_task", '{"name": "nmap", "targets": [')
		self.assertEqual(kind, "malformed")
		self.assertIn("malformed JSON arguments", payload["error"])
		self.assertEqual(payload["raw_arguments"], '{"name": "nmap", "targets": [')
		self.assertEqual(payload["expected_schema"]["targets"], "array")

	def test_empty_arguments_rejected_for_a_tool_with_required_parameters(self):
		from secator.ai.tools import TOOL_SCHEMAS
		for name, empty in (("run_task", {}), ("query_workspace", None), ("run_shell", "null")):
			kind, payload = self._rejection(name, empty)
			self.assertEqual(kind, "malformed", (name, empty))
			self.assertEqual(payload["error"], "Tool call 'call_1' rejected: empty arguments")
			params = TOOL_SCHEMAS[name]["function"]["parameters"]
			self.assertEqual(payload["required_fields"], params["required"])
			self.assertEqual(set(payload["schema"]), set(params["properties"]))

	def test_stop_with_empty_args_is_valid(self):
		"""`stop` ends a turn and its `reason` is optional, so a bare stop() with empty
		or no args is admitted, not bounced as 'empty arguments' (which left the model
		nagging instead of stopping)."""
		for empty in ({}, None, "null"):
			call = self._call("stop", empty)
			self.assertEqual(self._action(call), "stop", empty)
			self.assertEqual(dict(call), {})
			self.assertEqual(call.description, "stopped")

	def test_bare_stop_ends_the_turn(self):
		from secator.ai.actions import ActionContext
		items, out = _execute([_tool_call("stop", None)], ActionContext(targets=[], model="m", tools={"stop"}))
		self.assertEqual([(i.ai_type, i.content) for i in items], [("stopped", "completed")])
		self.assertEqual(out.results, [])  # the end of the turn gets no tool result

	def test_tool_with_only_optional_args_accepts_empty_args(self):
		"""A tool whose parameters are all optional (list_runners) is valid with no arguments."""
		for empty in ({}, None):
			call = self._call("list_runners", empty)
			self.assertEqual(self._action(call), "list_runners", empty)
			self.assertEqual(call.description, "list_runners")

	@pytest.mark.shell_parser
	def test_tool_outside_the_turn_offer_is_rejected(self):
		"""A registered tool the turn does not offer (`ctx.tools`) is rejected as unavailable."""
		from secator.ai.actions import ActionContext
		ctx = ActionContext(targets=[], model="m", dry_run=True, tools={"query_workspace"})
		items, out = _execute([_tool_call("run_shell", {"command": "id"})], ctx)
		self.assertEqual((out.ran, out.results[0].kind), ([], "unavailable"))
		self.assertEqual(json.loads(out.results[0].content)["error"],
		                 "Tool call 'call_1' rejected: tool 'run_shell' is not available in the current mode")
		ctx.tools = {"run_shell"}
		items, out = _execute([_tool_call("run_shell", {"command": "id"})], ctx)
		self.assertEqual([c.name for c in out.ran], ["run_shell"])



@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestArgumentCoercion(_AdmissionCase):
	"""Models sometimes serialize object / array / integer / boolean parameters as strings
	even though the schema declares the type: admission puts them back in that type."""

	def test_stringified_opts_and_targets_coerced(self):
		call = self._call("run_task", {
			"name": "nmap",
			"targets": '["10.0.0.1", "10.0.0.2"]',       # array sent as string
			"opts": '{"session_name": "scan-x", "top_ports": 100}',  # object sent as string
		})
		self.assertEqual(call["targets"], ["10.0.0.1", "10.0.0.2"])
		self.assertEqual(call["opts"], {"session_name": "scan-x", "top_ports": 100})

	def test_stringified_query_coerced(self):
		call = self._call("query_workspace", {"query": '{"_type": "url"}'})
		self.assertEqual(call["query"], {"_type": "url"})

	def test_stringified_stop_choices_coerced(self):
		call = self._call("stop", {"reason": "pick", "choices": '["a", "b"]'})
		self.assertEqual(call["choices"], ["a", "b"])

	def test_already_typed_args_untouched(self):
		call = self._call("run_task", {"name": "nmap", "targets": ["a"], "opts": {"x": 1}})
		self.assertEqual(call["targets"], ["a"])
		self.assertEqual(call["opts"], {"x": 1})

	def test_malformed_json_left_as_is(self):
		call = self._call("run_task", {"name": "nmap", "targets": ["a"], "opts": "not json"})
		self.assertEqual(call["opts"], "not json")  # left for the tool to reject cleanly

	def test_scalar_string_params_not_coerced(self):
		"""A string-typed param (e.g. run_shell.command) must stay a string."""
		call = self._call("run_shell", {"command": '{"looks": "like json"}'})
		self.assertEqual(call["command"], '{"looks": "like json"}')
		self.assertEqual(self._call("run_shell", {"command": "123"})["command"], "123")

	def test_stringified_integer_coerced(self):
		self.assertEqual(self._call("query_workspace", {"query": {}, "limit": "50"})["limit"], 50)
		self.assertEqual(self._call("run_shell", {"command": "id", "timeout": " 120 "})["timeout"], 120)
		self.assertEqual(self._call("query_workspace", {"query": {}, "limit": 7})["limit"], 7)

	def test_string_that_is_not_an_integer_is_dropped(self):
		"""The parameter is left out, so the tool's default applies."""
		for bad in ("lots", "", "3.5", "[1]", "null"):
			call = self._call("run_shell", {"command": "id", "timeout": bad})
			self.assertEqual(dict(call), {"command": "id"}, bad)

	def test_boolean_string_is_not_an_integer(self):
		call = self._call("run_shell", {"command": "id", "timeout": "true"})
		self.assertEqual(dict(call), {"command": "id"})

	def test_stringified_boolean_coerced(self):
		self.assertIs(self._call("stop", {"reason": "pick", "multiple": "true"})["multiple"], True)
		self.assertIs(self._call("stop", {"reason": "pick", "multiple": "false"})["multiple"], False)
		self.assertIs(self._call("stop", {"reason": "pick", "multiple": True})["multiple"], True)

	def test_string_that_is_not_a_boolean_is_dropped(self):
		for bad in ("yes", "1", "True", ""):
			call = self._call("stop", {"reason": "pick", "multiple": bad})
			self.assertEqual(dict(call), {"reason": "pick"}, bad)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestToolRegistry(unittest.TestCase):
	"""The TOOLS registry is the single source of truth; adding a tool is one class.

	These guard the drift that used to rot the 5 hand-synced surfaces (schema,
	action map, per-mode allowed_actions, dispatch table, permission auto-allow).
	"""

	def test_names_and_actions_unique(self):
		from secator.ai.tools import TOOLS
		names = [t.name for t in TOOLS]
		actions = [t.action for t in TOOLS]
		self.assertEqual(len(names), len(set(names)), "duplicate tool name")
		self.assertEqual(len(actions), len(set(actions)), "duplicate tool action")

	def test_derived_maps_match_registry(self):
		from secator.ai.tools import TOOLS, TOOLS_BY_NAME, TOOLS_BY_ACTION, TOOL_SCHEMAS, STOP_TOOL_SCHEMA
		# The name and action views cover every tool (incl. the injected stop).
		self.assertEqual(TOOLS_BY_NAME, {t.name: t for t in TOOLS})
		self.assertEqual(TOOLS_BY_ACTION, {t.action: t for t in TOOLS})
		self.assertTrue(all(t.action for t in TOOLS))
		# TOOL_SCHEMAS excludes injected tools (stop is injected via the backend).
		self.assertEqual(TOOL_SCHEMAS, {t.name: t.schema for t in TOOLS if not t.injected})
		self.assertNotIn("stop", TOOL_SCHEMAS)
		self.assertIn("stop", TOOLS_BY_NAME)
		self.assertEqual(STOP_TOOL_SCHEMA["function"]["name"], "stop")
		self.assertTrue(all(t.schema["function"]["name"] == t.name for t in TOOLS))

	def test_every_tool_dispatches_to_its_own_run(self):
		"""Built-in and external tools share ONE contract: the handler is the tool's own
		`run` method, defined in its tool file — no `handler` name indirection."""
		import inspect
		from secator.ai.actions import ActionContext
		from secator.ai.tools import TOOLS
		from secator.ai.tools.base import BaseTool, Call
		from secator.ai.tools.pipeline import dispatch
		from secator.output_types import Info
		for t in TOOLS:
			self.assertFalse(hasattr(t, "handler"), f"{t.name}: stale `handler` attribute")
			self.assertIsNot(type(t).run, BaseTool.run, f"{t.name}: does not override run()")
			# run() is defined in the tool's own module (handlers live in the tool file).
			self.assertEqual(inspect.getmodule(type(t).run), inspect.getmodule(type(t)), t.name)
			sentinel = Info(message=t.name)

			def only_sentinel(tool, call, ctx):
				yield sentinel

			preflight = mock.patch.object(type(t), "preflight", autospec=True, return_value=None)
			with preflight, mock.patch.object(type(t), "run", autospec=True, side_effect=only_sentinel) as run:
				out = list(dispatch(Call(t.name), ActionContext(targets=[], model="m")))
			run.assert_called_once()
			self.assertIs(run.call_args.args[0], t, f"{t.name}: dispatched to a different instance")
			self.assertEqual(len(out), 1, t.name)
			self.assertIs(out[0], sentinel, t.name)
		self.assertFalse(hasattr(BaseTool, "handler"), "BaseTool still carries a `handler` attribute")

	def test_auto_allow_only_control_and_finding_actions(self):
		"""task/workflow/shell must NOT be auto-allowed (they get name/scope rule checks);
		everything else the model can call is auto-allowed at the action-type layer."""
		from secator.ai.tools import TOOLS_BY_ACTION
		for act in ("task", "workflow", "shell"):
			self.assertFalse(TOOLS_BY_ACTION[act].auto_allow, f"{act} should not be auto-allowed")
		for act in ("subagent", "stop", "change_mode", "query",
		            "add_finding", "mark_vuln_exploited", "mark_vuln_false_positive",
		            "mark_vuln_exploit_failed", "update_finding"):
			self.assertTrue(TOOLS_BY_ACTION[act].auto_allow, f"{act} should be auto-allowed")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestWebSearch(unittest.TestCase):
	"""DuckDuckGo HTML parsing: snippet/link pairing + uddg unwrap."""

	def test_snippet_paired_with_own_link_when_first_has_none(self):
		# First result has NO snippet; second has one. Index-based pairing would wrongly
		# assign the second's snippet to the first URL — block-based pairing must not.
		from secator.ai.tools.search import duckduckgo_search
		body = (
			'<a class="result__a" href="https://a.example/">Title A</a>'
			'<a class="result__a" href="https://b.example/">Title B</a>'
			'<a class="result__snippet">Snippet for B</a>'
		)

		class _Resp:
			status = 200

			def read(self):
				return body.encode()

			def __enter__(self):
				return self

			def __exit__(self, *a):
				return False

		with mock.patch('secator.ai.tools.search.urllib.request.urlopen', return_value=_Resp()):
			results = duckduckgo_search('q')
		self.assertEqual(results[0]['url'], 'https://a.example/')
		self.assertEqual(results[0]['snippet'], '')
		self.assertEqual(results[1]['url'], 'https://b.example/')
		self.assertEqual(results[1]['snippet'], 'Snippet for B')

	def test_unwrap_ddg_url_preserves_encoded_delimiter(self):
		# parse_qs already decodes uddg; must not decode again (would corrupt %26 -> &).
		from secator.ai.tools.search import _unwrap_ddg_url
		wrapped = '//duckduckgo.com/l/?uddg=https%3A%2F%2Fx.example%2F%3Fa%3D1%2526b%3D2'
		self.assertEqual(_unwrap_ddg_url(wrapped), 'https://x.example/?a=1%26b=2')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestKeenableSearch(unittest.TestCase):
	"""Opt-in Keenable engine: off unless a key is set, keyed endpoint only, fail-soft fallback."""

	class _Resp:
		def __init__(self, payload):
			self._payload = payload

		def raise_for_status(self):
			return None

		def json(self):
			return self._payload

	def _use_cfg(self, **kw):
		"""Patch addons.ai.web_search for this test only."""
		from types import SimpleNamespace
		from secator.ai.tools import search
		base = {'tavily_api_key': '', 'keenable_api_key': ''}
		base.update(kw)
		patcher = mock.patch.object(search.CONFIG.addons.ai, 'web_search', SimpleNamespace(**base))
		patcher.start()
		self.addCleanup(patcher.stop)

	def _patch(self, target, **kw):
		patcher = mock.patch(target, **kw)
		self.addCleanup(patcher.stop)
		return patcher.start()

	def test_disabled_by_default_makes_no_request(self):
		from secator.ai.tools.search import keenable_search
		post = self._patch('secator.ai.tools.search.requests.post')
		self.assertEqual(keenable_search('q'), [])
		post.assert_not_called()

	def test_default_config_keeps_duckduckgo(self):
		from secator.config import CONFIG
		from secator.ai.tools import search
		self.assertEqual(CONFIG.addons.ai.web_search.keenable_api_key, '')
		self.assertNotIn('keenable_keyless', CONFIG.addons.ai.web_search.toDict())
		ddg = [{'_type': 'web_result', 'title': 'D', 'url': 'https://d.example/', 'snippet': ''}]
		self._use_cfg()
		post = self._patch('secator.ai.tools.search.requests.post')
		self._patch('secator.ai.tools.search.duckduckgo_search', return_value=ddg)
		results, engine = search.web_search('q', mode='links')
		post.assert_not_called()
		self.assertEqual(engine, 'duckduckgo')
		self.assertEqual(results, ddg)

	def test_key_uses_keyed_endpoint_and_passes_timeout_and_proxies(self):
		from secator.ai.tools import search
		from secator.ai.tools.web import _TIMEOUT
		payload = {'results': [
			{'title': 'A', 'url': 'https://a.example/', 'description': '', 'snippet': '# A\n' + 'x' * 2000},
			{'title': 'no url'},
		]}
		proxy = 'http://proxy.example:3128'
		self._use_cfg(keenable_api_key='k-123')
		self._patch('secator.ai.tools.search.web_proxy', return_value=proxy)
		post = self._patch('secator.ai.tools.search.requests.post', return_value=self._Resp(payload))
		results, engine = search.web_search('q', mode='links', max_results=3)
		self.assertEqual(engine, 'keenable')
		self.assertEqual(post.call_args.args[0], search._KEENABLE_URL)
		headers = post.call_args.kwargs['headers']
		self.assertEqual(headers['X-API-Key'], 'k-123')
		self.assertNotIn('X-Keenable-Title', headers)
		self.assertEqual(post.call_args.kwargs['json'], {'query': 'q', 'max_results': 3})
		self.assertEqual(post.call_args.kwargs['timeout'], search._KEENABLE_TIMEOUT)
		self.assertLess(search._KEENABLE_TIMEOUT, _TIMEOUT)
		self.assertEqual(post.call_args.kwargs['proxies'], {'http': proxy, 'https': proxy})
		self.assertEqual(len(results), 1)
		self.assertEqual(results[0]['url'], 'https://a.example/')
		self.assertEqual(len(results[0]['snippet']), search._KEENABLE_SNIPPET_CHARS)

	def test_key_uses_keyed_endpoint(self):
		from secator.ai.tools import search
		payload = {'results': [{'title': 'A', 'url': 'https://a.example/', 'snippet': 'body'}]}
		self._use_cfg(keenable_api_key='k-123')
		post = self._patch('secator.ai.tools.search.requests.post', return_value=self._Resp(payload))
		results, engine = search.web_search('q', mode='answer')
		self.assertEqual(engine, 'keenable')
		self.assertEqual(post.call_args.args[0], search._KEENABLE_URL)
		self.assertEqual(post.call_args.kwargs['headers']['X-API-Key'], 'k-123')
		self.assertEqual(results[0]['snippet'], 'body')

	def test_snippet_only_and_title_is_capped(self):
		from secator.ai.tools import search
		payload = {'results': [
			{'title': 'T' * 500, 'url': 'https://a.example/', 'description': 'ignored', 'snippet': 'body'}]}
		self._patch('secator.ai.tools.search.requests.post', return_value=self._Resp(payload))
		results = search.keenable_search('q', api_key='k-123')
		self.assertEqual(results[0]['snippet'], 'body')
		self.assertEqual(len(results[0]['title']), search._KEENABLE_TITLE_CHARS)

	def test_tavily_stays_first_for_answer(self):
		from secator.ai.tools import search
		tav = [{'_type': 'web_answer', 'title': 'Synthesized answer', 'url': '', 'snippet': 'x'}]
		self._use_cfg(tavily_api_key='tv', keenable_api_key='k-123')
		self._patch('secator.ai.tools.search.tavily_search', return_value=tav)
		kn = self._patch('secator.ai.tools.search.keenable_search')
		_, engine = search.web_search('q', mode='answer')
		self.assertEqual(engine, 'tavily')
		kn.assert_not_called()

	def test_error_falls_back_to_duckduckgo(self):
		from secator.ai.tools import search
		ddg = [{'_type': 'web_result', 'title': 'D', 'url': 'https://d.example/', 'snippet': ''}]
		self._use_cfg(keenable_api_key='k-123')
		self._patch('secator.ai.tools.search.requests.post', side_effect=RuntimeError('boom'))
		self._patch('secator.ai.tools.search.duckduckgo_search', return_value=ddg)
		results, engine = search.web_search('q', mode='links')
		self.assertEqual(engine, 'duckduckgo')
		self.assertEqual(results, ddg)

	def test_malformed_response_falls_back_to_duckduckgo(self):
		from secator.ai.tools import search
		ddg = [{'_type': 'web_result', 'title': 'D', 'url': 'https://d.example/', 'snippet': ''}]
		self._use_cfg(keenable_api_key='k-123')
		self._patch('secator.ai.tools.search.duckduckgo_search', return_value=ddg)
		for payload in (None, [], {'results': None}, {'results': 'x'}, {'results': [None, 1]}):
			self._patch('secator.ai.tools.search.requests.post', return_value=self._Resp(payload))
			results, engine = search.web_search('q', mode='links')
			self.assertEqual(engine, 'duckduckgo')
			self.assertEqual(results, ddg)

	def test_malformed_hits_are_skipped(self):
		from secator.ai.tools import search
		payload = {'results': [
			None,
			{'url': 5, 'title': 'bad url'},
			{'url': 'https://ok.example/', 'title': 7, 'snippet': ['x']},
			{'url': 'https://good.example/', 'title': ' Good ', 'snippet': 'a  b'},
		]}
		self._patch('secator.ai.tools.search.requests.post', return_value=self._Resp(payload))
		results = search.keenable_search('q', api_key='k-123')
		self.assertEqual([r['url'] for r in results], ['https://ok.example/', 'https://good.example/'])
		self.assertEqual(results[0]['title'], '')
		self.assertEqual(results[0]['snippet'], '')
		self.assertEqual(results[1]['title'], 'Good')
		self.assertEqual(results[1]['snippet'], 'a b')

	def test_exploit_mode_never_uses_keenable(self):
		from secator.ai.tools import search
		self._use_cfg(keenable_api_key='k-123')
		self._patch('secator.ai.tools.search.sploitus_search', return_value=[])
		kn = self._patch('secator.ai.tools.search.keenable_search')
		_, engine = search.web_search('q', mode='exploit')
		self.assertEqual(engine, 'sploitus')
		kn.assert_not_called()


if __name__ == "__main__":
	unittest.main()
