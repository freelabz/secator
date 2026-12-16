# tests/unit/test_ai_prompts.py
import unittest
from unittest.mock import patch

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.prompts import (
		MODES,
		get_system_prompt,
		get_mode_config,
		format_tool_result,
		format_continue,
		first_message,
		build_scope_section,
		load_prompt,
		tool_matches_mode,
	)
	from secator.ai.tools import TOOLS

	SYSTEM_SCAN, SYSTEM_CHAT, SYSTEM_EXPLOIT, SYSTEM_MONITOR = (
		MODES[m]["system_prompt"] for m in ("scan", "chat", "exploit", "monitor"))
	COMMON_RULES = load_prompt("constraints/common.md")


def mode_actions(mode):
	"""The actions of the built-in tools a mode exposes."""
	return {t.action for t in TOOLS if tool_matches_mode(t.name, MODES[mode]["tools"], external=t.external)}


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestPrompts(unittest.TestCase):

	# === Structure tests: XML tags ===

	def test_system_scan_has_xml_structure(self):
		"""Test SYSTEM_SCAN uses XML tags for structure."""
		self.assertIn("<persona>", SYSTEM_SCAN.template)
		self.assertIn("<instructions>", SYSTEM_SCAN.template)
		self.assertIn("<constraints>", SYSTEM_SCAN.template)
		self.assertIn("<context>", SYSTEM_SCAN.template)

	def test_system_chat_has_xml_structure(self):
		"""Test SYSTEM_CHAT uses XML tags for structure."""
		self.assertIn("<persona>", SYSTEM_CHAT.template)
		self.assertIn("<instructions>", SYSTEM_CHAT.template)
		self.assertIn("<constraints>", SYSTEM_CHAT.template)

	def test_system_exploit_has_xml_structure(self):
		"""Test SYSTEM_EXPLOIT uses XML tags for structure."""
		self.assertIn("<persona>", SYSTEM_EXPLOIT.template)
		self.assertIn("<instructions>", SYSTEM_EXPLOIT.template)
		self.assertIn("<constraints>", SYSTEM_EXPLOIT.template)
		self.assertIn("<context>", SYSTEM_EXPLOIT.template)

	def test_no_markdown_headers_in_templates(self):
		"""Templates should use XML tags, not markdown ### headers (outside examples)."""
		import re
		for template in (SYSTEM_SCAN, SYSTEM_CHAT, SYSTEM_EXPLOIT):
			# Strip content inside <example> tags before checking
			content = re.sub(r'<example\w*>.*?</example\w*>', '', template.template, flags=re.DOTALL)
			self.assertNotIn("### ", content)

	# === Content tests ===

	def test_system_scan_has_actions(self):
		self.assertIn("task", SYSTEM_SCAN.template)
		self.assertIn("workflow", SYSTEM_SCAN.template)
		self.assertIn("shell", SYSTEM_SCAN.template)
		self.assertIn("query", SYSTEM_SCAN.template)
		self.assertIn("stop", SYSTEM_SCAN.template)

	def test_system_chat_has_query(self):
		self.assertIn("query", SYSTEM_CHAT.template)
		self.assertIn("stop", SYSTEM_CHAT.template)

	def test_system_exploit_has_expected_content(self):
		"""Test SYSTEM_EXPLOIT template mentions expected concepts."""
		self.assertIn("exploitation", SYSTEM_EXPLOIT.template)
		self.assertIn("proof-of-concept", SYSTEM_EXPLOIT.template)
		self.assertIn("$shell_environment", SYSTEM_EXPLOIT.template)

	def test_system_scan_has_subagents(self):
		"""Test SYSTEM_SCAN has subagent guidance."""
		self.assertIn("<subagents>", SYSTEM_SCAN.template)
		self.assertIn("run_task", SYSTEM_SCAN.template)
		self.assertIn('name "ai"', SYSTEM_SCAN.template)

	def test_context_is_at_top(self):
		"""Best practice: long data (context) should be at top of prompt."""
		for template in (SYSTEM_SCAN, SYSTEM_EXPLOIT):
			content = template.template.strip()
			context_pos = content.find("<context>")
			persona_pos = content.find("<persona>")
			instructions_pos = content.find("<instructions>")
			self.assertLess(context_pos, persona_pos, "Context should come before persona")
			self.assertLess(context_pos, instructions_pos, "Context should come before instructions")

	# === Rendered prompt tests ===

	def test_get_system_prompt_scan(self):
		prompt = get_system_prompt("scan")
		self.assertIn("task", prompt)
		self.assertIn("<tasks>", prompt)

	def test_get_system_prompt_chat(self):
		prompt = get_system_prompt("chat")
		self.assertIn("query", prompt)

	def test_get_system_prompt_exploit(self):
		"""Test get_system_prompt works for exploit mode."""
		prompt = get_system_prompt("exploit")
		self.assertIn("exploitation verification specialist", prompt)
		self.assertIn("proof-of-concept", prompt)

	def test_get_system_prompt_exploit_uses_given_context(self):
		"""Exploit mode starts from the facts it was given and handles several vulnerabilities in turn."""
		prompt = get_system_prompt("exploit")
		self.assertIn("already lists the exploits linked to it", prompt)
		self.assertIn("ONE AT A TIME, most severe first", prompt)
		self.assertNotIn("_uuid from query_workspace", prompt)
		self.assertIn("stop at proof", prompt)

	def test_attached_finding_blocks_rendered_once(self):
		"""User messages can carry finding blocks: every mode explains them once."""
		for mode in ("scan", "chat", "exploit", "monitor", "research"):
			prompt = get_system_prompt(mode)
			self.assertEqual(prompt.count("<attached_findings>"), 1, mode)
			self.assertIn("use their fields and `_uuid` directly", prompt)
			self.assertIn("the `_uuid` of the target you actually tested", prompt)

	def test_get_system_prompt_exploit_no_leftover_placeholders(self):
		"""D2: exploit renders fully — no unresolved ${include} or template $vars.

		(Literal Mongo operators like $in/$regex and example secrets like $API_KEY
		are content, not Template vars, so we check the template names explicitly.)
		"""
		import re
		prompt = get_system_prompt("exploit")
		# All ${include} directives resolved (load_prompt) and $var substitutions done.
		self.assertEqual(re.findall(r'\$\{\w+\}', prompt), [], "unresolved ${include} in exploit prompt")
		template_vars = [
			"library_reference", "discovery", "common", "queries", "findings",
			"arsenal", "guardrails", "shell_environment", "exploitation_report",
			"workspace_path", "runner_dir", "query_types", "output_types_reference",
		]
		leftover = [v for v in template_vars if f"${v}" in prompt]
		self.assertEqual(leftover, [], f"unresolved template vars in exploit prompt: {leftover}")
		# uses the exploit template, not scan/chat
		self.assertIn("exploitation verification specialist", prompt)

	def test_get_system_prompt_scan_has_library_reference(self):
		prompt = get_system_prompt("scan")
		self.assertIn('<tasks>', prompt)
		self.assertIn('<workflows>', prompt)
		self.assertIn('<profiles>', prompt)
		self.assertIn('<output_types>', prompt)
		self.assertIn('<option_formats>', prompt)

	def test_get_system_prompt_scan_has_query_reference(self):
		prompt = get_system_prompt("scan")
		self.assertIn('$in', prompt)
		self.assertIn('$regex', prompt)

	def test_core_modes_render_a_mode_block(self):
		"""Every mode carries a bespoke <mode> recap in the <constraints> recency tail (in
		addition to the programmatic <current_mode> banner) — kept consistent across modes."""
		for mode in ("scan", "chat", "exploit", "monitor"):
			p = get_system_prompt(mode, workspace_path="<ws>", backend=None)
			self.assertIn("<mode>", p, f"{mode} missing the <mode> block")
			self.assertIn("</mode>", p, f"{mode} missing the </mode> close")

	def test_monitor_prompt_groups_and_batches_per_host(self):
		"""Monitor mode queries each type grouped without duplicates, re-checks in batches per host,
		and records a verdict on every _uuid of an entity."""
		p = get_system_prompt("monitor", workspace_path="<ws>", backend=None)
		self.assertIn('"_duplicate": {"$ne": true}, "is_false_positive": {"$ne": true}', p)
		self.assertIn("Pass include_duplicates=true to list them too.", p)
		self.assertIn("group=True)", p)
		self.assertIn("batches per HOST, never one finding per command", p)
		self.assertIn("EVERY `_uuid` of the entity", p)
		self.assertIn("NEVER act on the `_uuid`s in a finding's `_related`", p)
		self.assertIn("do not retry it another way", p)

	def test_query_tool_describes_every_group_key(self):
		"""The grouping keys live in the query_workspace tool description, not in the mode prompt."""
		from secator.ai.tools.findings import QueryWorkspace
		desc = QueryWorkspace().schema["function"]["parameters"]["properties"]["group"]["description"]
		for name in ('port', 'url', 'ip', 'subdomain', 'domain', 'certificate', 'record', 'user_account',
		             'technology', 'vulnerability', 'tag', 'exploit'):
			self.assertIn(f"{name}->", desc)
		self.assertIn("exploit_attempt is one row per attempt", desc)

	def test_get_system_prompt_invalid_mode_falls_back(self):
		"""Test get_system_prompt falls back to chat for invalid mode (consistent with get_mode_config)."""
		invalid_prompt = get_system_prompt("invalid_mode")
		chat_prompt = get_system_prompt("chat")
		self.assertEqual(invalid_prompt, chat_prompt)

	def test_get_system_prompt_subagent_strips_delegation(self):
		"""A subagent prompt has NO run_subagent/subagents/vulnerability_handling guidance
		and DOES carry the subagent persona's no-nesting rule; a non-subagent keeps them."""
		# Scan: the mode that bakes in both the <subagents> block and <vulnerability_handling>.
		normal = get_system_prompt("scan")
		self.assertIn("run_subagent", normal)
		self.assertIn("<subagents>", normal)
		self.assertIn("<vulnerability_handling>", normal)

		sub = get_system_prompt("scan", is_subagent=True)
		self.assertNotIn("run_subagent", sub)
		self.assertNotIn("<subagents>", sub)
		self.assertNotIn("<vulnerability_handling>", sub)
		# The strip removes only the delegation blocks, not everything between an inline
		# mention of the tag and the block's closing tag.
		for block in ("<tool_calling>", "<guardrails>", "<scope_respect>", "<arsenal>"):
			self.assertIn(block, sub, f"subagent strip removed {block}")
		# Persona wired in, with the explicit no-nesting rule.
		self.assertIn("<subagent>", sub)
		self.assertIn("CANNOT spawn subagents", sub)

		# Chat mode has no <vulnerability_handling> — the strip must be a no-op, not an error.
		chat_sub = get_system_prompt("chat", is_subagent=True)
		self.assertNotIn("run_subagent", chat_sub)
		self.assertNotIn("<subagents>", chat_sub)
		self.assertIn("CANNOT spawn subagents", chat_sub)

	# === Format functions ===

	def test_format_tool_result(self):
		result = format_tool_result("nmap", "success", 5, [{"port": 80}])
		self.assertIn("nmap", result)
		self.assertIn("success", result)
		self.assertNotIn("\n", result)
		self.assertEqual(format_continue(3, 10, None), '{"iteration":3,"max":10}')

	def test_format_tool_result_truncates_max_items(self):
		items = [{"port": i} for i in range(200)]
		result = format_tool_result("nmap", "success", 200, items, max_items=50)
		import json
		data = json.loads(result)
		self.assertEqual(len(data["results"]), 50)
		self.assertTrue(data["truncated"])
		self.assertEqual(data["total_count"], 200)
		# A model-visible narrowing hint must accompany the truncation flags so the
		# model is told HOW to see the rest (the console Warning never reaches it).
		self.assertIn("hint", data)
		self.assertIn("50", data["hint"])
		self.assertRegex(data["hint"].lower(), r"narrow|filter|scope|offset")

	def test_format_tool_result_no_truncation_under_max_items(self):
		items = [{"port": i} for i in range(10)]
		result = format_tool_result("nmap", "success", 10, items, max_items=100)
		import json
		data = json.loads(result)
		self.assertEqual(len(data["results"]), 10)
		self.assertNotIn("truncated", data)
		self.assertNotIn("hint", data)

	def test_format_continue(self):
		result = format_continue(3, 10)
		self.assertIn("3", result)
		self.assertIn("10", result)
		self.assertNotIn("\n", result)

	# === Reference builders ===

	def test_build_tasks_reference_format(self):
		from secator.ai.prompts import build_runner_reference
		result = build_runner_reference('task')
		lines = result.strip().split('\n')
		self.assertTrue(len(lines) > 0)
		first_line = lines[0]
		parts = first_line.split('|')
		self.assertGreaterEqual(len(parts), 4, f"Expected 4+ parts (name|desc|tags|opts[|meta:...]), got: {first_line}")

	def test_build_tasks_reference_leaves_out_what_the_model_never_sets(self):
		from secator.ai.prompts import build_runner_reference
		result = build_runner_reference('task')
		self.assertNotIn('\nai|', '\n' + result)   # run_task refuses it: subagents go through run_subagent
		self.assertNotRegex(result, r'[|,]api_(key|base)\(')
		self.assertNotIn('output_path(', result)
		self.assertIn('ports', result)

	def test_build_workflows_reference_format(self):
		from secator.ai.prompts import build_runner_reference
		lines = build_runner_reference('workflow').strip().split('\n')
		self.assertTrue(lines)
		for line in lines:   # name|description|[tags]: the options come from describe_workflow
			self.assertEqual(len(line.split('|')), 3, line)

	def test_describe_workflow(self):
		from secator.ai.tools.base import ActionContext, Call
		from secator.ai.tools.pipeline import dispatch
		from secator.output_types import Error
		ctx = ActionContext(targets=[], model='m', context={})
		[row] = list(dispatch(Call('describe_workflow', {'name': 'url_crawl'}), ctx))
		name, _, _, opts, meta = row['options'].split('|')
		self.assertEqual(name, 'url_crawl')
		self.assertIn('(', opts)
		self.assertTrue(meta.startswith('meta:'))
		[error] = list(dispatch(Call('describe_workflow', {'name': 'nope'}), ctx))
		self.assertIsInstance(error, Error)
		self.assertIn('url_crawl', error.message)

	def test_build_profiles_reference_format(self):
		from secator.ai.prompts import build_profiles_reference
		result = build_profiles_reference()
		if result:
			lines = result.strip().split('\n')
			first_line = lines[0]
			parts = first_line.split('|')
			self.assertGreaterEqual(len(parts), 1)

	def test_build_wordlists_reference_format(self):
		from secator.ai.prompts import build_wordlists_reference
		result = build_wordlists_reference()
		self.assertIsInstance(result, str)

	def test_build_output_types_reference_format(self):
		from secator.ai.prompts import build_output_types_reference
		result = build_output_types_reference()
		lines = result.strip().split('\n')
		self.assertTrue(len(lines) > 0)
		first_line = lines[0]
		parts = first_line.split('|')
		self.assertEqual(len(parts), 2, f"Expected 2 parts (name|fields), got: {first_line}")

	def test_build_output_types_reference_has_vulnerability(self):
		from secator.ai.prompts import build_output_types_reference
		result = build_output_types_reference()
		self.assertIn('vulnerability|', result)

	def test_option_formats_has_header(self):
		from secator.ai.prompts import OPTION_FORMATS
		self.assertIn('header|', OPTION_FORMATS)
		self.assertIn(';;', OPTION_FORMATS)

	def test_build_library_reference_has_all_sections(self):
		from secator.ai.prompts import build_library_reference
		result = build_library_reference()
		self.assertIn('<tasks>', result)
		self.assertIn('<workflows>', result)
		self.assertIn('<profiles>', result)
		self.assertIn('<wordlists>', result)
		self.assertIn('<output_types>', result)
		self.assertIn('<option_formats>', result)
		self.assertIn('<meta_options>', result)

	# === MODES dict tests ===

	def test_modes_dict_exists_with_expected_modes(self):
		self.assertIn("scan", MODES)
		self.assertIn("chat", MODES)
		self.assertIn("exploit", MODES)
		self.assertIn("monitor", MODES)

	def test_monitor_mode_config_has_correct_allowed_actions(self):
		"""Monitor re-verifies the EXISTING surface: it reads, re-probes with shell, records the
		outcome with add_note, corrects a changed finding (update_finding), retires a gone one
		(mark_vuln_false_positive) or closes a remediated exploited vuln (mark_vuln_fixed) — but it
		never runs tasks/workflows, adds findings, exploits, or self-escalates."""
		actions = mode_actions("monitor")
		self.assertEqual(
			set(actions),
			{"query", "shell", "mark_vuln_false_positive", "mark_vuln_fixed",
			 "update_finding", "add_note", "check_background_jobs", "cancel_background_job", "stop"})
		for a in ["task", "workflow", "add_finding", "mark_vuln_exploited",
		          "mark_vuln_exploit_failed", "subagent", "change_mode"]:
			self.assertNotIn(a, actions)

	def test_monitor_mode_has_no_iteration_override_or_cap(self):
		# Monitor relies on the default iteration budget and the model calling `stop` — it declares
		# neither a max_iterations floor nor a max_iterations_cap hard ceiling (both removed:
		# "the AI knows when to stop"). No mode declares a cap anymore.
		self.assertNotIn("max_iterations", MODES["monitor"])
		for mode in MODES:
			self.assertIsNone(MODES[mode].get("max_iterations_cap"), mode)

	def test_monitor_mode_is_selectable(self):
		"""Pinning -mode monitor resolves to the monitor config (not the chat fallback)."""
		cfg = get_mode_config("monitor")
		self.assertEqual(cfg["system_prompt"], SYSTEM_MONITOR)
		self.assertIn("monitor", MODES)

	def test_exploit_mode_config_has_correct_allowed_actions(self):
		# "query" is included so the model can pull existing exploit intel before
		# exploiting; `stop` ends the turn / asks (confirm before a state-changing
		# action / hand back after a PoC). Subset check (not an
		# exact list) so adding tools doesn't break this.
		actions = mode_actions("exploit")
		for a in ["task", "workflow", "shell", "query", "add_finding",
		          "mark_vuln_exploited", "mark_vuln_false_positive", "mark_vuln_exploit_failed",
		          "update_finding", "stop"]:
			self.assertIn(a, actions)
		self.assertNotIn("add_vuln_poc", actions)  # replaced by the dedicated mark_vuln_* tools

	def test_exploit_mode_config_has_max_iterations_5(self):
		exploit_config = MODES["exploit"]
		self.assertEqual(exploit_config["max_iterations"], 5)

	def test_scan_mode_config_has_correct_allowed_actions(self):
		actions = mode_actions("scan")
		for a in ["task", "workflow", "shell", "query", "add_finding",
		          "mark_vuln_exploited", "mark_vuln_false_positive", "stop"]:
			self.assertIn(a, actions)

	def test_chat_mode_config_has_correct_allowed_actions(self):
		actions = mode_actions("chat")
		# Chat is strictly read-only: read (query), gather read-only context (fetch_url,
		# web_search, list_runners), plan (update_plan), delegate a same-mode helper
		# (subagent) and message it, stop. `change_mode` lets an AUTO-resolved chat turn self-escalate — it
		# is withheld from a user-PINNED chat in build_tool_schemas (see
		# test_ai_tools.test_change_mode_gated_by_pin), so read-only stays read-only. Nothing
		# else here acts on the world or the data.
		self.assertEqual(
			set(actions),
			{"query", "fetch_url", "web_search", "list_runners", "get_runner", "update_plan",
			 "subagent", "message_subagent", "check_background_jobs", "cancel_background_job", "change_mode", "stop"},
		)
		for a in ["shell", "task", "workflow", "add_finding", "update_finding", "stop_runner",
		          "mark_vuln_exploited", "mark_vuln_false_positive", "mark_vuln_exploit_failed"]:
			self.assertNotIn(a, actions)

	def test_all_modes_have_max_iterations_5(self):
		self.assertEqual(MODES["scan"]["max_iterations"], 5)
		self.assertEqual(MODES["chat"]["max_iterations"], 5)
		self.assertEqual(MODES["exploit"]["max_iterations"], 5)

	def test_legacy_attack_mode_aliases_to_scan(self):
		from secator.ai.prompts import normalize_mode
		self.assertEqual(normalize_mode("attack"), "scan")
		self.assertEqual(normalize_mode(" Attack "), "scan")
		self.assertEqual(normalize_mode("chat"), "chat")
		self.assertNotIn("attack", MODES)
		self.assertIs(get_mode_config("attack"), MODES["scan"])
		self.assertEqual(get_system_prompt("attack"), get_system_prompt("scan"))

	def test_get_mode_config_returns_correct_mode(self):
		scan_config = get_mode_config("scan")
		self.assertEqual(scan_config["system_prompt"], SYSTEM_SCAN)
		chat_config = get_mode_config("chat")
		self.assertEqual(chat_config["system_prompt"], SYSTEM_CHAT)
		exploit_config = get_mode_config("exploit")
		self.assertEqual(exploit_config["system_prompt"], SYSTEM_EXPLOIT)

	def test_get_mode_config_falls_back_to_chat_for_unknown_modes(self):
		unknown_config = get_mode_config("unknown_mode")
		chat_config = get_mode_config("chat")
		self.assertEqual(unknown_config, chat_config)

	# === Common rules tests ===

	def test_common_rules_has_xml_tags(self):
		"""COMMON_RULES holds the UNIVERSAL blocks (safe for read-only chat too).
		The run_*/shell-specific blocks live in runners.txt now (scan/exploit only)."""
		self.assertIn("<tool_calling>", COMMON_RULES)
		self.assertIn("<response_style>", COMMON_RULES)
		self.assertIn("<encrypted_data>", COMMON_RULES)
		# These moved out of common into runners.txt (not in chat's read-only surface).
		self.assertNotIn("<guardrails>", COMMON_RULES)
		self.assertNotIn("<truncated_output>", COMMON_RULES)
		runners = load_prompt("constraints/runners.md")
		# Truncated-output guidance was removed (the model re-runs/filters on its own and
		# shell commands are short/safe to repeat). file_io (output dir) still lives here.
		self.assertNotIn("<truncated_output>", runners)
		self.assertIn("<file_io>", runners)
		# guardrails is a SINGLE source (constraints/guardrails.txt), not duplicated in
		# runners — so scan and exploit get the one strong block, never a weak dup.
		self.assertNotIn("<guardrails>", runners)

	def test_scan_and_exploit_have_single_strong_guardrails(self):
		"""Both offensive modes render exactly one guardrails block, and it's the STRONG
		one (host-secret paths + scope hostname/IP rule). Exploit runs untrusted PoCs, so
		it must not be left with only a weaker block."""
		for mode in ("scan", "exploit", "monitor"):
			p = get_system_prompt(mode)
			self.assertEqual(p.count("</guardrails>"), 1, f"{mode}: expected one guardrails block")
			self.assertIn("~/.secator/config.yml", p, f"{mode}: missing STRONG guardrails")
			self.assertIn("scope is matched literally", p, f"{mode}: missing scope hostname/IP rule")
		# chat is read-only and carries no guardrails block
		self.assertNotIn("</guardrails>", get_system_prompt("chat"))

	@patch("secator.ai.context.load_context_blocks", return_value=[])
	def test_every_mode_has_single_scope_respect_section(self, _load_context):
		"""Every mode (and its subagent variant) renders exactly one <scope_respect>
		block: never bypass a scope/guardrail denial, and write targets literally so
		target extraction sees them."""
		from secator.ai.prompts import MODES
		for mode in MODES:
			for is_subagent in (False, True):
				p = get_system_prompt(mode, is_subagent=is_subagent)
				label = f"{mode} (subagent={is_subagent})"
				self.assertEqual(p.count("<scope_respect>"), 1, f"{label}: expected one scope_respect block")
				self.assertEqual(p.count("</scope_respect>"), 1, f"{label}: unterminated scope_respect block")
				self.assertNotIn("${scope_respect}", p, f"{label}: unresolved include")
				section = p.split("<scope_respect>", 1)[1].split("</scope_respect>", 1)[0]
				self.assertIn("Never bypass a denial", section, f"{label}: missing no-bypass rule")
				self.assertIn("Write every target literally", section, f"{label}: missing literal-target rule")
				self.assertIn("legal and contractual", section, f"{label}: missing rationale")
				self.assertIn("listed in scope", section, f"{label}: missing listed-form exception")
				self.assertIn("False positives on non-target strings", section, f"{label}: missing false-positive item")
				self.assertIn("justify why in your reply", section, f"{label}: false-positive item must require a justification")
				self.assertIn("Never use this for a host, IP or URL you will send traffic to", section,
				              f"{label}: false-positive item must exclude real targets")

	def test_guardrails_has_no_container_retry_hint(self):
		"""run_shell already runs in the sandbox when --isolated is set (and the model cannot
		choose it otherwise), so guardrails must not suggest retrying a denied command in a
		Docker container."""
		from secator.ai.prompts import load_prompt
		g = load_prompt("constraints/guardrails.md")
		self.assertNotIn("isolated Docker container", g)
		self.assertNotIn("<isolation> section", g)

	def test_common_rules_has_no_shouting(self):
		"""COMMON_RULES should not have excessive ALL CAPS directives."""
		# Aggressive NEVER/ALWAYS at start of sentences should be toned down
		self.assertNotIn("NEVER INVENT", COMMON_RULES)
		self.assertNotIn("ALWAYS provide", COMMON_RULES)

	# === Template-drift regression tests (D1) ===

	def test_rendered_prompts_have_no_unsubstituted_template_vars(self):
		"""Rendered prompts must not leak $query_types / $output_types_reference (D1)."""
		for mode in ("scan", "chat", "exploit", "monitor"):
			prompt = get_system_prompt(mode)
			self.assertNotIn("$query_types", prompt, f"$query_types leaked in {mode!r} prompt")
			self.assertNotIn("$output_types_reference", prompt, f"$output_types_reference leaked in {mode!r} prompt")

	def test_rendered_prompts_substitute_query_types_from_registry(self):
		"""$query_types renders to the real FINDING_TYPES names, not a placeholder."""
		from secator.ai.prompts import build_query_types
		expected = build_query_types()
		self.assertIn("vulnerability", expected)
		for mode in ("scan", "chat", "exploit", "monitor"):
			self.assertIn(expected, get_system_prompt(mode))

	def test_rendered_prompts_have_no_phantom_run_query_tool(self):
		"""Examples must call the real query_workspace tool, never a phantom run_query (D1)."""
		from secator.ai.tools import TOOLS_BY_NAME
		self.assertEqual(TOOLS_BY_NAME["query_workspace"].action, "query")
		self.assertNotIn("run_query", TOOLS_BY_NAME)
		for mode in ("scan", "chat", "exploit", "monitor"):
			prompt = get_system_prompt(mode)
			self.assertNotIn("run_query", prompt, f"phantom run_query in {mode!r} prompt")
			self.assertIn("query_workspace", prompt)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestIsolationPrompts(unittest.TestCase):
	"""Isolation is a run setting: with --isolated, run_shell already runs in the per-run
	sandbox container (secator.ai.tools.shell). The <shell_environment> block is picked
	from that runtime state (sandbox vs host), with the sandbox image from config and its
	package manager derived from the image name."""

	SHELL_MODES = ("scan", "exploit", "contribute", "monitor", "research")

	def _prompt(self, mode, isolated, image=None):
		with patch("secator.ai.context.load_context_blocks", return_value=[]):
			if image is None:
				return get_system_prompt(mode, workspace_path="/tmp/ws", isolated=isolated)
			with patch("secator.ai.tools.shell._sandbox_image", return_value=image):
				return get_system_prompt(mode, workspace_path="/tmp/ws", isolated=isolated)

	@staticmethod
	def _block(prompt):
		block = prompt.split("<shell_environment>\nShell isolation", 1)[1].split("\n</shell_environment>", 1)[0]
		return "Shell isolation" + block

	def test_guardrails_has_no_container_retry_hint(self):
		from secator.ai.prompts import load_prompt
		g = load_prompt("constraints/guardrails.md")
		self.assertNotIn("isolated Docker container", g)
		self.assertNotIn("outside of docker run", g)

	def test_every_shell_mode_renders_one_block_matching_isolation(self):
		for mode in self.SHELL_MODES:
			for isolated in (True, False):
				p = self._prompt(mode, isolated)
				self.assertEqual(p.count("\n</shell_environment>"), 1, f"{mode}/{isolated}")
				self.assertNotIn("$shell_environment", p)
				self.assertNotIn("$sandbox_", p)
				blk = self._block(p)
				self.assertIn("Shell isolation is ON" if isolated else "Shell isolation is OFF", blk)
		self.assertNotIn("\n</shell_environment>", self._prompt("chat", True))  # chat has no shell

	def test_sandbox_block(self):
		blk = self._block(self._prompt("exploit", True, image="freelabz/secator:1.2.3-lite"))
		self.assertIn("image `freelabz/secator:1.2.3-lite`", blk)
		self.assertIn("Docker is not available inside the\nsandbox", blk)
		self.assertNotIn("docker run", blk)
		self.assertIn("[sandbox error] could not start isolation container", blk)
		self.assertIn("Tasks and workflows do NOT run in the sandbox", blk)
		self.assertNotIn("$sandbox_loopback", blk)
		self.assertIn("Tasks and workflows do NOT run in the sandbox", blk)
		self.assertIn("/tmp/ws/.outputs/poc", blk)  # $runner_dir substituted

	def test_host_block(self):
		blk = self._block(self._prompt("contribute", False))
		self.assertIn("run_shell executes directly on THIS host", blk)
		self.assertIn("working Docker daemon", blk)  # the host may have Docker; the sandbox has none
		self.assertNotIn("sandbox container", blk)
		self.assertIn("is scoped like any other target", blk)
		self.assertIn("java -jar", blk)

	def test_every_shell_mode_renders_shell_efficiency(self):
		for mode in self.SHELL_MODES:
			for isolated in (True, False):
				p = self._prompt(mode, isolated)
				self.assertEqual(p.count("\n</shell_efficiency>"), 1, f"{mode}/{isolated}")
				self.assertNotIn("${shell_efficiency}", p)
				blk = p.split("<shell_efficiency>", 1)[1].split("</shell_efficiency>", 1)[0]
				self.assertIn("/tmp/ws/.outputs/", blk)  # $runner_dir substituted
				self.assertIn('rc=$?; echo "exit=$rc"', blk)  # shell vars are not Template vars
				self.assertNotIn("probe=true", blk)
				# write-and-run a self-contained script in one call (deps included)
				self.assertIn("uv run --with", blk)
				self.assertIn('python3 -m venv "$V"', blk)  # reusable venv, $V not a Template var
				self.assertIn("/tmp/ws/.venv", blk)  # $runner_dir in the venv path substituted
				# compute the argument in the command that uses it
				self.assertIn('cat "$(find . -name pyproject.toml | head -n1)"', blk)
				self.assertIn("${f##*/}", blk)  # POSIX parameter expansion survives templating
				self.assertIn("xargs -0", blk)  # busybox fan-out, -0 not -d
				self.assertLess(p.index("<shell_efficiency>"), p.index("<operating_rules>"))
		self.assertNotIn("<shell_efficiency>", self._prompt("chat", True))  # chat has no shell

	def test_discovery_greps_instead_of_cat(self):
		blk = self._prompt("scan", True).split("<discovery>", 1)[1].split("</discovery>", 1)[0]
		self.assertNotIn('command="cat ', blk)
		self.assertIn("grep -nE", blk)
		self.assertIn("grep -rlI", blk)
		self.assertIn("list every fact you still need", load_prompt("constraints/tool_result_analysis.md"))

	def test_sandbox_install_examples_are_quiet(self):
		blk = self._block(self._prompt("exploit", True))
		self.assertIn("pip install -q --user", blk)
		self.assertIn("git clone -q --depth 1", blk)
		self.assertIn("cargo install -q", blk)
		self.assertNotIn("apk add --no-cache", blk)

	def test_isolated_none_follows_config_default(self):
		from secator.config import CONFIG
		with patch.object(CONFIG.security, "shell_isolated", True):
			self.assertIn("Shell isolation is ON", self._prompt("scan", None))
		with patch.object(CONFIG.security, "shell_isolated", False):
			self.assertIn("Shell isolation is OFF", self._prompt("scan", None))

	def test_sandbox_error_string_matches_run_shell(self):
		import inspect
		from secator.ai.tools import shell
		self.assertIn("[sandbox error] could not start isolation container", inspect.getsource(shell))

	def test_package_manager_variants(self):
		"""The default image (Alpine, unprivileged `secator` user with sudo for `apk add`) gets
		concrete commands; an overridden image gets a detect-once step (OS, manager, root)."""
		from secator.ai.prompts import build_sandbox_packages
		for image in ("freelabz/secator:1.0.0-lite", "freelabz/secator:1.0.0-lite@sha256:abc"):
			out = build_sandbox_packages(image)
			self.assertIn("sudo apk add -q --no-cache openjdk17-jre-headless", out, image)
			self.assertIn("java -jar", out, image)
		# full flavor drops the apk sudo rule -> detect-once, like any non-default image
		for image in ("freelabz/secator:1.0.0", "alpine:3.21", "kalilinux/kali-rolling", "myorg/freelabz/secator:1-lite"):
			out = build_sandbox_packages(image)
			self.assertIn("cat /etc/os-release; id -u", out, image)
			self.assertNotIn("sudo apk add -q --no-cache openjdk17", out, image)
			self.assertIn("java -jar", out, image)

	def test_sandbox_loopback_follows_network_mode(self):
		from secator.ai.prompts import build_sandbox_loopback
		with patch.dict("os.environ", {"SECATOR_AI_SANDBOX_NETWORK": ""}):
			self.assertIn("its own network namespace", build_sandbox_loopback())
		with patch.dict("os.environ", {"SECATOR_AI_SANDBOX_NETWORK": "host"}):
			self.assertIn("scoped like any other target", build_sandbox_loopback())

	def test_subagent_keeps_block(self):
		with patch("secator.ai.context.load_context_blocks", return_value=[]):
			p = get_system_prompt("exploit", workspace_path="/tmp/ws", isolated=True, is_subagent=True)
		self.assertIn("Shell isolation is ON", self._block(p))

	def test_host_docker_is_labs_only(self):
		blk = self._block(self._prompt("scan", False))
		self.assertIn("Docker commands are not\n  inspected for targets", blk)

	def test_image_override_reaches_prompt(self):
		blk = self._block(self._prompt("research", True, image="registry.local/kali:2"))
		self.assertIn("image `registry.local/kali:2`", blk)
		self.assertIn("cat /etc/os-release", blk)
		self.assertNotIn("sudo apk add -q --no-cache go", blk)

	def test_contribute_does_not_hardcode_image(self):
		p = self._prompt("contribute", True, image="registry.local/custom:1")
		self.assertNotIn("`freelabz/secator:<version>-lite` sandbox", p)
		self.assertIn("image `registry.local/custom:1`", p)

	def test_runner_dir_token_is_fully_substituted(self):
		"""Prompt paths use $runner_dir (the runner's reports folder); no stale token remains."""
		for mode in self.SHELL_MODES:
			p = self._prompt(mode, True)
			self.assertNotIn("$runner_dir", p, mode)
			self.assertNotIn("$workspace_path", p, mode)

	def test_research_subagent_ports_when_loopback_shared(self):
		from secator.ai.prompts import load_prompt
		r = load_prompt("modes/research.md")
		self.assertIn("give each subagent a DISTINCT local port", r)
		self.assertNotIn("it does NOT share your lab or your loopback", r)  # no longer unconditional

	def test_research_has_no_docker_lab_in_sandbox(self):
		from secator.ai.prompts import load_prompt
		r = load_prompt("modes/research.md")
		self.assertNotIn("in your sandbox: `docker run", r)
		self.assertIn("no Docker daemon", r)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellProxyGuidance(unittest.TestCase):
	"""When ``addons.ai.web_proxy_url`` is set, the <shell_environment> block tells the model to
	route run_shell's EXTERNAL fetches (git clone, curl, pip, …) through that proxy with a
	ready-to-paste env prefix; when empty, nothing about a proxy is added."""

	def _guidance(self, proxy_url):
		from secator.config import CONFIG
		from secator.ai.prompts import build_shell_proxy_guidance
		with patch.dict(CONFIG.addons.ai, {'web_proxy_url': proxy_url}):
			return build_shell_proxy_guidance()

	def _blocks(self, proxy_url):
		"""Both rendered <shell_environment> blocks (host + sandbox) for a given proxy url."""
		from secator.config import CONFIG
		from secator.ai.prompts import build_shell_environment
		with patch.dict(CONFIG.addons.ai, {'web_proxy_url': proxy_url}):
			with patch("secator.ai.tools.shell._sandbox_image", return_value="freelabz/secator:1.2.3-lite"):
				return build_shell_environment(False), build_shell_environment(True)

	def test_http_proxy_exports_http_https(self):
		g = self._guidance('http://proxy.example:3128')
		self.assertIn('http_proxy=http://proxy.example:3128', g)
		self.assertIn('https_proxy=http://proxy.example:3128', g)
		self.assertNotIn('ALL_PROXY=', g)
		self.assertIn('git clone https://example.com/org/repo', g)
		# external fetches only — never force in-scope scan targets through the proxy
		self.assertIn('scan targets', g)

	def test_socks_proxy_exports_all_proxy_and_http(self):
		# socks: ALL_PROXY for git/curl + http_proxy/https_proxy so wget/Go (which ignore
		# ALL_PROXY) also route through it.
		g = self._guidance('socks5h://proxy.example:1080')
		self.assertIn('ALL_PROXY=socks5h://proxy.example:1080', g)
		self.assertIn('http_proxy=socks5h://proxy.example:1080', g)
		self.assertIn('https_proxy=socks5h://proxy.example:1080', g)

	def test_credentials_are_stripped_from_prompt(self):
		# the system prompt reaches the model provider, so the proxy password must never be in it.
		for url in ('http://alice:s3cret@proxy.example:3128', 'socks5h://bob:hunter2@proxy.example:1080'):
			g = self._guidance(url)
			self.assertNotIn('s3cret', g)
			self.assertNotIn('hunter2', g)
			self.assertNotIn('alice', g)
			self.assertNotIn('bob', g)
			self.assertIn('proxy.example:', g)  # host:port is still shown

	def test_ipv6_proxy_host_keeps_brackets(self):
		# parts.hostname drops the brackets an IPv6 authority needs; the prefix must put them back.
		g = self._guidance('http://[::1]:3128')
		self.assertIn('http_proxy=http://[::1]:3128', g)
		self.assertIn('https_proxy=http://[::1]:3128', g)
		self.assertNotIn('::1:3128', g)  # malformed (unbracketed) form must not appear
		gs = self._guidance('socks5h://[2001:db8::1]:1080')
		self.assertIn('ALL_PROXY=socks5h://[2001:db8::1]:1080', gs)
		self.assertIn('http_proxy=socks5h://[2001:db8::1]:1080', gs)

	def test_prefix_clears_inherited_no_proxy(self):
		# egress is proxy-only, so an inherited no_proxy/NO_PROXY exclusion must not let the
		# external fetch connect directly; the prefix clears both for that one command.
		for url in ('http://proxy.example:3128', 'socks5h://proxy.example:1080'):
			g = self._guidance(url)
			self.assertIn('no_proxy= NO_PROXY=', g)

	def test_prefix_sets_lower_and_upper_proxy_vars(self):
		# both cases are set so an inherited conflicting value (Go reads the upper-case names
		# first) cannot take precedence over the configured proxy.
		g = self._guidance('http://proxy.example:3128')
		for var in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY'):
			self.assertIn(f'{var}=http://proxy.example:3128', g)

	def test_empty_proxy_adds_no_guidance(self):
		self.assertEqual(self._guidance(''), '')

	def test_unsupported_scheme_adds_no_guidance(self):
		# a scheme-less or unsupported proxy is what web.check_proxy_url rejects: skip the
		# guidance rather than emit a broken prefix the model would paste verbatim.
		self.assertEqual(self._guidance('proxy.example:3128'), '')
		self.assertEqual(self._guidance('ftp://proxy.example:3128'), '')

	def test_hostless_proxy_adds_no_guidance(self):
		# a scheme-only URL has no usable host: skip rather than emit "http_proxy=http://".
		self.assertEqual(self._guidance('http://'), '')
		self.assertEqual(self._guidance('socks5h://'), '')

	def test_rendered_blocks_gate_on_proxy(self):
		# proxy set -> both host and sandbox blocks carry the env prefix
		for blk in self._blocks('http://proxy.example:3128'):
			self.assertIn('http_proxy=http://proxy.example:3128', blk)
		# no proxy -> neither block mentions a proxy at all
		for blk in self._blocks(''):
			self.assertNotIn('proxy', blk.lower())
			self.assertNotIn('${shell_proxy}', blk)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestScopeInPrompt(unittest.TestCase):
	"""Authorized scope is surfaced in the system prompt so the model stays in
	scope up front (fewer guardrail-denied retries), and is omitted when absent."""

	def test_scope_absent_by_default(self):
		p = get_system_prompt("scan", workspace_path="<ws>", backend=None)
		self.assertNotIn("<scope>", p)
		self.assertEqual(build_scope_section(), "")
		self.assertEqual(build_scope_section([], []), "")

	def test_in_scope_surfaced(self):
		p = get_system_prompt(
			"scan", workspace_path="<ws>", backend=None,
			in_scope=["scanme.nmap.org", "10.0.0.1"])
		self.assertIn("<scope>", p)
		self.assertIn("scanme.nmap.org", p)
		self.assertIn("10.0.0.1", p)

	def test_out_of_scope_surfaced(self):
		section = build_scope_section(in_scope="a.example.com", out_of_scope="b.example.com")
		self.assertIn("In-scope", section)
		self.assertIn("a.example.com", section)
		self.assertIn("Out-of-scope", section)
		self.assertIn("b.example.com", section)

	def test_in_scope_prefers_hostname_wording(self):
		"""The in-scope guidance proactively tells the model to use the hostname, not its
		resolved IP, up front (not only reactively after a deny)."""
		section = build_scope_section(in_scope=["scanme.nmap.org"])
		self.assertIn("hostname", section)
		self.assertIn("not its resolved IP", section)

	def test_current_mode_banner_is_programmatic(self):
		"""Every mode's rendered prompt starts with a registry-derived current-mode
		statement, so the model always knows its mode. Adding a mode to MODES gets this
		for free (no per-prompt-file edit)."""
		from secator.ai.prompts import get_system_prompt, build_mode_banner, MODES
		for m in MODES:
			prompt = get_system_prompt(m)
			self.assertIn("<current_mode>", prompt)
			self.assertIn(f"operating in {m.upper()} mode", prompt)
		# programmatic: a mode name not in MODES still yields a correct banner.
		banner = build_mode_banner("monitor", {"description": "re-verify the attack surface",
		                                       "tools": ["query_workspace", "stop"]})
		self.assertIn("operating in MONITOR mode", banner)
		self.assertIn("re-verify the attack surface", banner)
		# no change_mode in that mode -> no change_mode hint
		self.assertNotIn("change_mode", banner)
		# a mode WITH change_mode gets the escalation hint
		self.assertIn("change_mode", build_mode_banner("scan", MODES["scan"]))

	def test_system_prompt_head_is_cache_stable(self):
		"""The system prompt must LEAD with stable, cacheable content (the
		registry-derived current-mode banner) — never a volatile per-call value such
		as a second-precise timestamp — so a prompt-prefix cache is not invalidated on
		every call. If date/time info is ever added, it must NOT be the leading bytes.
		"""
		from secator.ai.prompts import get_system_prompt, MODES
		for m in MODES:
			prompt = get_system_prompt(m)
			# Leading content is the stable current-mode banner, not a clock.
			self.assertTrue(prompt.startswith("<current_mode>"))
			head = prompt[:200]
			# No second-precise UTC clock / UNIX timestamp in the leading bytes.
			self.assertNotRegex(head, r"\d{2}:\d{2}:\d{2}")
			self.assertNotIn("UNIX timestamp", head)
			self.assertNotRegex(head.lower(), r"current date|current time")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestContributeMode(unittest.TestCase):
	"""The contribute mode prompt: library-enabled, WORKS in the isolated sandbox (secator is
	installed there), reproducible-test + lab + memory-handoff + security guidance present, the
	deliverable depends on where the run is, and the parallel-subagent block strips for subagents."""

	def test_contribute_prompt_builds_fully(self):
		from secator.ai.prompts import get_system_prompt
		p = get_system_prompt("contribute", workspace_path="/tmp/ws", isolated=True)
		self.assertIn("CONTRIBUTE mode", p)
		self.assertIn("<mode>", p)                     # bespoke <mode> block in <constraints> (consistent across modes)
		self.assertNotIn("$library_reference", p)      # task/workflow library substituted
		self.assertNotIn("$deliverable", p)            # deliverable block substituted
		self.assertIn("<subagents>", p)                # parallelization guidance present
		self.assertIn("docker-compose", p)             # integration test lab
		self.assertIn("fixture", p.lower())            # reproducible real fixtures
		self.assertIn("worker", p.lower())             # sync + with-worker matrix
		# isolated no longer refuses — the sandbox is the workbench (secator is installed there):
		self.assertNotIn("cannot reach the secator repo", p)
		self.assertIn("templates dir", p.lower())      # author-and-run via ~/.secator/templates
		self.assertIn("Memory limit", p)               # memory/OOM hand-off (real run_shell wording)
		self.assertIn("PUBLIC", p)                     # never leak confidential/org data

	def test_contribute_deliverable_depends_on_a_local_front_end(self):
		from secator.ai.prompts import build_contribute_deliverable
		from secator.ai.interactivity import Cli, Frontend
		# A local front end: can fork + open the PR.
		self.assertIn("OFFER to fork", build_contribute_deliverable(Cli()))
		# Not on the user's machine: inline files only, no PR attempt.
		elsewhere = build_contribute_deliverable(Frontend())
		self.assertNotIn("OFFER to fork", elsewhere)
		self.assertIn("CANNOT open a PR", elsewhere)

	def test_contribute_subagent_strips_delegation(self):
		from secator.ai.prompts import get_system_prompt
		p = get_system_prompt("contribute", workspace_path="/tmp/ws", is_subagent=True)
		self.assertNotIn("<subagents>", p)
		self.assertNotIn("run_subagent", p)
		self.assertIn("CANNOT spawn subagents", p)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestResearchMode(unittest.TestCase):
	"""The research mode prompt: library-enabled, adversarial-subagent block present and
	(like scan/exploit) stripped when rendered for a subagent."""

	def test_research_prompt_builds_fully(self):
		from secator.ai.prompts import get_system_prompt
		p = get_system_prompt("research", workspace_path="/tmp/ws")
		self.assertIn("RESEARCH mode", p)
		self.assertNotIn("$library_reference", p)   # task/workflow library substituted
		self.assertIn("<subagents>", p)             # adversarial fan-out guidance present
		self.assertIn("run_subagent", p)            # orchestrator is told how to fan out
		self.assertIn("add_finding", p)             # records the validated Exploit

	def test_research_subagent_strips_all_delegation(self):
		"""A research SUBAGENT has no run_subagent tool and its own sandbox, so the rendered
		prompt must carry NO fan-out/delegation guidance at all — the <subagents> block AND
		every mention of run_subagent (delegation only lives inside that stripped block)."""
		from secator.ai.prompts import get_system_prompt
		p = get_system_prompt("research", workspace_path="/tmp/ws", is_subagent=True)
		self.assertNotIn("<subagents>", p)          # fan-out block stripped
		self.assertNotIn("run_subagent", p)         # no delegation instruction leaks into steps
		self.assertIn("CANNOT spawn subagents", p)  # subagent persona's no-nesting rule wired in


if __name__ == '__main__':
	unittest.main()


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestOperatingRulesRecap(unittest.TestCase):
	"""Every mode ends with the operating-rules recap in the recency slot.

	The library reference is inlined at the TOP of scan/exploit (long data
	first), which pushes the persona to the middle of a ~15-60k prompt. A terse
	recap near the END keeps the rules the model most often breaks (use
	stop with choices, description=intent, persist, restate-before-retry) in
	the high-attention tail. Regression guard for that structural fix.

	With no user AI context files present, the recap is the LAST block. When
	user context files exist, the ``<user_context>`` overlay is the legitimate
	tail (recency slot) and the recap sits immediately before it — the recap
	must still be the last of the baked-in blocks.
	"""

	def test_recap_present_and_last_in_every_mode(self):
		# No user context files => the operating-rules recap is the final block.
		with patch("secator.ai.context.load_context_blocks", return_value=[]):
			for mode in ("chat", "scan", "exploit", "monitor", "research"):
				p = get_system_prompt(mode, workspace_path="<ws>", backend=None)
				self.assertIn("<operating_rules>", p, f"{mode} missing recap")
				self.assertTrue(
					p.rstrip().endswith("</operating_rules>"),
					f"{mode} recap is not the LAST block (recency slot)")

	def test_user_context_is_the_tail_after_the_recap(self):
		# With a user context file, its typed block is the tail and the recap
		# precedes it — the recap stays last among the baked-in blocks.
		block = "<context:notes.md>\nengagement notes\n</context>"
		with patch("secator.ai.context.load_context_blocks", return_value=[block]):
			p = get_system_prompt("scan", workspace_path="<ws>", backend=None)
		self.assertTrue(
			p.rstrip().endswith("</context>"),
			"user context block is not the LAST block (recency slot)")
		self.assertLess(
			p.index("</operating_rules>"), p.index("<context:notes.md>"),
			"operating-rules recap must sit immediately before the user context tail")

	def test_recap_covers_the_known_failure_modes(self):
		p = get_system_prompt("scan", workspace_path="<ws>", backend=None)
		recap = p[p.index("<operating_rules>"):]
		self.assertIn("stop", recap)               # prose-choices failure (stop carries choices)
		self.assertIn("description", recap)         # description-echo failure
		self.assertIn("Persist", recap)             # early-yield failure
		self.assertIn("worth narrating", recap)     # narrate real steps, skip routine ones
		self.assertIn("silent too long", recap)     # but summarize after a batch of unnarrated steps
		self.assertIn("in the SAME response", recap)  # announce-then-end-turn failure

	def test_stop_rules_ask_open_questions_without_choices(self):
		# Interactive stop guidance: info only the user has (e.g. a target) is asked in
		# `reason` with no `choices` — a choice like "Provide a target" is a wasted turn.
		p = get_system_prompt("scan", workspace_path="<ws>", backend=None)
		self.assertIn("Ask open questions in `reason` with NO `choices`", p)
		self.assertIn('stop(reason="The workspace is empty. Which target should I scan? (domain, IP or URL)")', p)
		recap = p[p.index("<operating_rules>"):]
		self.assertIn("ask in `reason` and omit `choices`", recap)

	def test_stop_rules_put_a_single_next_step_in_reason(self):
		# One next step is not a menu: propose it in `reason`, never as a one-item `choices`.
		p = get_system_prompt("scan", workspace_path="<ws>", backend=None)
		self.assertIn("A single choice is not a menu", p)
		self.assertNotIn("offer one only if", get_system_prompt("monitor", workspace_path="<ws>", backend=None))

	def test_user_context_body_is_verbatim_not_token_substituted(self):
		# $runner_dir in a user note must survive verbatim (substitution happens
		# on the baked-in prompt before the user block is appended).
		block = "<context:n.md>\npath is $runner_dir\n</context>"
		with patch("secator.ai.context.load_context_blocks", return_value=[block]):
			p = get_system_prompt("scan", workspace_path="/tmp/ws", backend=None)
		self.assertIn("path is $runner_dir", p)

	def test_subagent_inherits_user_context(self):
		# A subagent runs on the same path and must NOT have the user context
		# overlay stripped (it inherits the engagement notes).
		block = "<context:notes.md>\nengagement notes\n</context>"
		with patch("secator.ai.context.load_context_blocks", return_value=[block]):
			p = get_system_prompt("scan", workspace_path="<ws>", backend=None, is_subagent=True)
		self.assertIn("<context:notes.md>", p, "subagent must inherit the user context overlay")
		self.assertIn("engagement notes", p)
		self.assertTrue(p.rstrip().endswith("</context>"))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSessionContext(unittest.TestCase):
	"""The dynamic <session_context> block: clock + the shell env the AI actually runs in."""

	def _build(self, isolated):
		from secator.ai.prompts import build_session_context
		return build_session_context(isolated=isolated)

	def test_date_present_in_both_modes(self):
		for iso in (True, False):
			blk = self._build(iso)
			self.assertIn("<session_context>", blk)
			self.assertIn("</session_context>", blk)
			self.assertIn("Current date", blk)
			self.assertRegex(blk, r"\d{4}-\d{2}-\d{2}")  # a day-granular date is present

	def test_no_clock_time_for_cache_stability(self):
		"""DATE only — no second-precision timestamp that would be stale-on-arrival and
		bust prompt caching. Guards against reintroducing a live clock in the cached prefix."""
		for iso in (True, False):
			blk = self._build(iso)
			self.assertNotIn("UNIX timestamp", blk)
			# No HH:MM:SS clock time in the block.
			self.assertNotRegex(blk, r"\d{2}:\d{2}:\d{2}")
			# Tells the model how to get the exact time on demand.
			self.assertIn("date", blk.lower())

	def test_block_is_stable_across_calls(self):
		"""Within a day/process the block must be byte-identical across calls, so it never
		silently invalidates the system-prompt cache."""
		for iso in (True, False):
			self.assertEqual(self._build(iso), self._build(iso))

	def test_isolated_points_at_shell_environment(self):
		blk = self._build(True)
		self.assertIn("sandbox", blk.lower())
		self.assertIn("<shell_environment>", blk)
		self.assertNotIn("running as root", blk)
		self.assertNotIn("sudo requires a password", blk)

	def test_host_describes_os_pm_and_sudo(self):
		blk = self._build(False)
		self.assertIn("Package manager:", blk)
		self.assertIn("Privileges:", blk)
		# Host block must NOT falsely claim the Alpine sandbox.
		self.assertNotIn("this run's sandbox container", blk)

	def test_package_manager_override(self):
		# SECATOR_PACKAGE_MANAGER forces the package manager shown to the model.
		from secator.ai import prompts
		prompts._host_shell_env.cache_clear()
		with patch.dict("os.environ", {"SECATOR_PACKAGE_MANAGER": "apk"}):
			blk = prompts.build_session_context(isolated=False)
		prompts._host_shell_env.cache_clear()
		self.assertIn("Package manager: apk — install packages with `apk add --no-cache <pkg>`.", blk)

	# --- sudo status branches (no real sudo call) ---

	def _sudo_lines(self, *, euid=1000, which="/usr/bin/sudo", rc=1, configured=""):
		from secator.ai import prompts
		from secator.config import CONFIG
		with patch("os.geteuid", return_value=euid, create=True), \
		     patch("shutil.which", return_value=which), \
		     patch.dict(CONFIG.security, {"sudo_password": configured}), \
		     patch("subprocess.run", return_value=type("R", (), {"returncode": rc})()):
			return prompts._sudo_status()

	def test_sudo_root(self):
		self.assertIn("running as root", self._sudo_lines(euid=0))

	def test_sudo_configured_password(self):
		self.assertIn("configured password", self._sudo_lines(configured="hunter2"))

	def test_sudo_not_installed(self):
		self.assertIn("NOT installed", self._sudo_lines(which=None))

	def test_sudo_passwordless(self):
		self.assertIn("passwordless sudo IS available", self._sudo_lines(rc=0))

	def test_sudo_requires_password(self):
		line = self._sudo_lines(rc=1)
		self.assertIn("Do NOT run sudo", line)
		self.assertIn("SECATOR_SECURITY_SUDO_PASSWORD", line)

	# --- wiring into get_system_prompt ---

	def test_get_system_prompt_appends_context_only_when_isolated_set(self):
		self.assertNotIn("<session_context>", get_system_prompt("chat", backend=None))
		self.assertNotIn("<session_context>", get_system_prompt("chat", backend=None, isolated=None))
		self.assertIn("<session_context>", get_system_prompt("chat", backend=None, isolated=True))
		self.assertIn("<session_context>", get_system_prompt("scan", backend=None, isolated=False))


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestPromptFrontmatter(unittest.TestCase):
	"""Phase 1: prompt files are .md with a YAML frontmatter header, and the
	rendered body is byte-identical to the pre-frontmatter content."""

	def _prompt_files(self):
		from secator.ai.prompts import PROMPTS_DIR
		return sorted(PROMPTS_DIR.glob("**/*.md"))

	def test_no_legacy_txt_prompts_remain(self):
		from secator.ai.prompts import PROMPTS_DIR
		self.assertEqual(list(PROMPTS_DIR.glob("**/*.txt")), [], "prompts migrated to .md")

	def test_every_prompt_has_valid_frontmatter(self):
		"""name == stem, type in PROMPT_TYPES, description present; mode prompts carry
		a `modes` list of real modes."""
		from secator.ai.prompts import load_prompt_meta, PROMPT_TYPES, PROMPTS_DIR, MODES
		for path in self._prompt_files():
			rel = str(path.relative_to(PROMPTS_DIR))
			meta = load_prompt_meta(rel)
			self.assertTrue(meta, f"{rel}: missing frontmatter")
			self.assertEqual(meta.get("name"), path.stem, f"{rel}: name must equal file stem")
			self.assertIn(meta.get("type"), PROMPT_TYPES, f"{rel}: bad type {meta.get('type')!r}")
			self.assertTrue(str(meta.get("description", "")).strip(), f"{rel}: description required")
			if meta["type"] == "mode":
				modes = meta.get("modes")
				self.assertIsInstance(modes, list, f"{rel}: mode prompt needs a `modes` list")
				for mode in modes:
					self.assertIn(mode, MODES, f"{rel}: unknown mode {mode!r}")

	def test_every_mode_has_a_mode_prompt_file(self):
		"""Each MODES entry is backed by exactly one `type: mode` prompt file."""
		from secator.ai.prompts import load_prompt_meta, PROMPTS_DIR, MODES
		served = {}
		for path in self._prompt_files():
			meta = load_prompt_meta(str(path.relative_to(PROMPTS_DIR)))
			if meta.get("type") == "mode":
				for mode in meta.get("modes", []):
					served.setdefault(mode, []).append(path.name)
		for mode in MODES:
			self.assertIn(mode, served, f"mode {mode!r} has no `type: mode` prompt file")

	def test_frontmatter_is_stripped_from_rendered_body(self):
		"""The rendered prompt never leaks the YAML header."""
		from secator.ai.prompts import load_prompt, PROMPTS_DIR
		for path in self._prompt_files():
			body = load_prompt(str(path.relative_to(PROMPTS_DIR)))
			self.assertNotIn("\nname:", "\n" + body.split("\n", 1)[0])
			self.assertFalse(body.lstrip().startswith("---\nname:"), f"{path.name}: frontmatter leaked")

	def test_split_frontmatter_roundtrip(self):
		from secator.ai.prompts import split_frontmatter
		meta, body = split_frontmatter("---\nname: x\ntype: partial\n---\nBODY\nkeep")
		self.assertEqual(meta["name"], "x")
		self.assertEqual(body, "BODY\nkeep")
		# No frontmatter -> returned untouched.
		meta2, body2 = split_frontmatter("no header here")
		self.assertEqual((meta2, body2), ({}, "no header here"))


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestModeToolPatterns(unittest.TestCase):
	"""Phase 1: each mode's frontmatter `tools:` globs are the declared source of truth
	for which tools the mode exposes."""

	def test_every_mode_declares_tools_patterns(self):
		from secator.ai.prompts import MODES
		for mode, cfg in MODES.items():
			self.assertIn("tools", cfg, f"{mode}: missing tools patterns")
			self.assertTrue(cfg["tools"], f"{mode}: empty tools patterns")

	def test_glob_include_exclude_and_literals(self):
		from secator.ai.prompts import tool_matches_mode as m
		# plain glob includes
		self.assertTrue(m("run_task", ["run_*"]))
		self.assertTrue(m("run_shell", ["run_*"]))
		self.assertFalse(m("query_workspace", ["run_*"]))
		# `*` includes everything
		self.assertTrue(m("anything", ["*"]))
		# exclusion removes from a broad include
		self.assertTrue(m("run_task", ["*", "!change_mode"]))
		self.assertFalse(m("change_mode", ["*", "!change_mode"]))
		# exact literal
		self.assertTrue(m("stop", ["stop"]))
		self.assertFalse(m("stop", ["query_workspace"]))

	def test_external_tools_never_matched_by_mode_globs(self):
		"""A mode's globs match CORE tools only: an external tool is NEVER pulled in by the
		mode's `tools:` patterns, not even by an exact-name entry. (It is added on top via
		the ai task's extra_tools option — see Phase 2.)"""
		from secator.ai.prompts import tool_matches_mode as m
		self.assertFalse(m("add_suggestion", ["*"], external=True))
		self.assertFalse(m("run_suggestion", ["run_*"], external=True))
		# even an exact-name entry does not match an external tool
		self.assertFalse(m("add_suggestion", ["query_workspace", "add_suggestion"], external=True))
		# a built-in with the same patterns IS matched by the glob (not external)
		self.assertTrue(m("run_task", ["run_*"], external=False))

	def test_mode_excludes_tool(self):
		from secator.ai.prompts import mode_excludes_tool as ex
		self.assertTrue(ex("change_mode", ["*", "!change_mode"]))
		self.assertTrue(ex("run_shell", ["*", "!run_*"]))
		self.assertFalse(ex("run_task", ["*"]))
		self.assertFalse(ex("query_workspace", ["*", "!change_mode"]))

	def test_every_include_pattern_matches_a_known_tool(self):
		"""Validation: a mode include pattern that matches no known tool is a bug."""
		import fnmatch
		from secator.ai.tools import TOOLS
		from secator.ai.prompts import MODES
		names = [t.name for t in TOOLS]
		for mode, cfg in MODES.items():
			for pat in cfg["tools"]:
				if pat.startswith("!"):
					continue
				self.assertTrue(
					any(fnmatch.fnmatchcase(n, pat) for n in names),
					f"{mode}: include pattern {pat!r} matches no known tool")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestFirstMessage(unittest.TestCase):
	"""first_message() adds the run targets to the opening user message."""

	def test_targets_are_appended_when_absent_from_the_prompt(self):
		msg = first_message("Scan it", ["example.com", "1.2.3.4"])
		self.assertIn("Targets:", msg)
		self.assertIn("- example.com", msg)
		self.assertIn("- 1.2.3.4", msg)
		self.assertTrue(msg.startswith("Scan it"))

	def test_target_already_in_the_prompt_is_not_duplicated(self):
		msg = first_message("Scan example.com now", ["example.com"])
		self.assertEqual(msg.count("example.com"), 1)
		self.assertNotIn("Targets:", msg)

	def test_mixed_targets_only_lists_the_missing_ones(self):
		msg = first_message("Focus on example.com", ["example.com", "1.2.3.4"])
		self.assertIn("Targets:", msg)
		self.assertIn("- 1.2.3.4", msg)
		self.assertNotIn("- example.com", msg)

	def test_a_longer_name_does_not_count_as_a_mention(self):
		self.assertIn("- 10.0.0.1", first_message("Scan 10.0.0.15", ["10.0.0.1"]))
		self.assertIn("- example.com", first_message("Scan notexample.com", ["example.com"]))

	def test_a_mention_at_the_end_of_a_sentence_counts(self):
		self.assertEqual(first_message("Scan example.com.", ["example.com"]), "Scan example.com.")

	def test_no_targets_returns_the_prompt_unchanged(self):
		self.assertEqual(first_message("Just chat", []), "Just chat")

	def test_empty_prompt_still_carries_targets(self):
		msg = first_message("", ["h"])
		self.assertEqual(msg, "Targets:\n- h")
