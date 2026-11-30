"""Subagent permissions under the guardrails.

A subagent runs non-interactively: an action that needs approval can never be approved
there. These tests cover how it gets its permissions and how it stops when it lacks them:

A. it reads its parent's grants live (by reference), never the other way round;
B. the user is asked ONCE, before the spawn, for the commands/targets it declared;
C. it stops after N denials in a row that nobody could approve, and hands back what was blocked;
D. its prompt says what it may do.

No network: LLM calls, runners and backends are mocked.
"""
import contextlib
import json
import shlex
import sys
import unittest
from types import SimpleNamespace as NS
from unittest.mock import MagicMock, patch

from secator.definitions import ADDONS_ENABLED

HAS_AI = ADDONS_ENABLED.get('ai', False)

if HAS_AI:
	from secator.config import CONFIG
	from secator.ai.actions import (
		ActionContext, UNANSWERED_ASK, UnansweredDenial, _ask_and_check, check_guardrails_sync as check_guardrails)
	from secator.ai.guardrails import PermissionEngine
	from secator.ai.interactivity import AutoBackend, InteractivityBackend
	from secator.ai.prompts import build_subagent_permissions
	from secator.ai.tools._runner import _run_runner
	from secator.output_types import Ai
	from secator.tasks.ai import ai as AiTask


RULES = {
	"allow": ["target({targets})", "shell(curl)", "task(*)", "workflow(*)"],
	"deny": ["shell(dd)", "target(169.254.169.254)"],
	"ask": ["target(*)", "shell(python3,perl)"],
}


# The real shell parser needs the shfmt binary: split simple commands instead, so the
# per-command rules are what decides (not the whole-command fallback).
_SPLIT = patch('secator.ai.guardrails._parse_subcommands', lambda command: [shlex.split(command)])


@contextlib.contextmanager
def _ai_config(**values):
	"""Set ``CONFIG.addons.ai`` values for the block, restore them after; never saved to disk."""
	ai_config = CONFIG.addons.ai
	saved = {key: ai_config[key] for key in values}
	try:
		with patch.object(type(CONFIG), 'save', return_value=True):
			for key, value in values.items():
				ai_config[key] = value
			yield
	finally:
		for key, value in saved.items():
			ai_config[key] = value


def _engine(targets=("10.0.0.5",), **kwargs):
	return PermissionEngine(RULES, targets=list(targets), workspace="/ws", **kwargs)


if HAS_AI:
	class _Backend(InteractivityBackend):
		"""An interactive backend answering every prompt with ``answer`` and recording them."""
		interactive = True

		def __init__(self, answer="allow"):
			self.answer = answer
			self.asked = []

		def ask_user(self, question, choices, session_id, prompt_type="stopped", **context):
			self.asked.append({"question": question, "prompt_type": prompt_type, **context})
			return {"answer": self.answer}


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestLiveInheritance(unittest.TestCase):
	"""A. A child reads its parent's grants by reference; nothing flows back up."""

	def _pair(self):
		parent, child = _engine(), _engine()
		child.inherit_runtime_allow(parent.live_runtime_allow())
		return parent, child

	def test_parent_grant_after_spawn_reaches_child(self):
		parent, child = self._pair()
		self.assertEqual(child._check_value("shell", "python3").decision, "ask")
		parent.add_runtime_allow(["shell(python3)"])  # the user approves in the parent, after the spawn
		self.assertEqual(child._check_value("shell", "python3").decision, "allow")
		parent.add_runtime_allow(["target(10.9.9.9)"])
		self.assertEqual(child.check_action({"action": "task", "name": "httpx", "targets": ["10.9.9.9"]}).decision,
		                 "allow")

	def test_child_grant_never_reaches_parent(self):
		parent, child = self._pair()
		child.add_runtime_allow(["shell(perl)", "target(10.9.9.9)"])
		self.assertEqual(parent._check_value("shell", "perl").decision, "ask")
		self.assertEqual(parent.live_runtime_allow(), [])
		self.assertEqual(child.inherited_allow, [])

	def test_hard_denies_beat_inherited_grants(self):
		parent = _engine()
		child = _engine(out_of_scope=["10.6.6.6"])
		child.inherit_runtime_allow(parent.live_runtime_allow())
		parent.add_runtime_allow(["shell(dd)", "target(169.254.169.254)", "target(10.6.6.6)"])
		self.assertEqual(child._check_value("shell", "dd").decision, "deny")
		self.assertEqual(child._check_value("target", "169.254.169.254").decision, "deny")
		self.assertEqual(child._check_value("target", "10.6.6.6").decision, "deny")

	def test_inherit_ignores_non_list(self):
		child = _engine()
		child.inherit_runtime_allow(None)
		child.inherit_runtime_allow("shell(*)")
		self.assertEqual(child.inherited_allow, [])
		self.assertEqual(child._check_value("shell", "python3").decision, "ask")

	def test_export_snapshot_unchanged(self):
		parent = _engine()
		parent.add_runtime_allow(["shell(python3)"])
		snapshot = parent.export_runtime_allow()
		parent.add_runtime_allow(["shell(perl)"])
		self.assertEqual(snapshot, ["shell(python3)"])


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSpawnHandsDownPermissions(unittest.TestCase):
	"""A + B. _run_runner hands the child the parent's LIVE list and only its own spawn grants."""

	def _spawn(self, ctx, action, granted=None):
		with patch('secator.ai.tools._runner.TemplateLoader'), \
				patch('secator.ai.tools._runner.Task') as task_cls, \
				patch('secator.ai.tools._runner._build_hooks_from_context', return_value={}), \
				patch('secator.ai.tools._runner._gather_subagent_evidence', return_value=""):
			runner = MagicMock()
			runner.id, runner.reports_folder = 'r1', None
			runner.__iter__.return_value = iter([])
			task_cls.return_value = runner
			list(_run_runner(action, ctx, 'task', granted=granted))
		return task_cls.call_args[1]['context']

	def test_child_context_carries_live_list_and_own_grants(self):
		engine = _engine()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=engine, context={})
		action = {'action': 'task', 'name': 'ai', 'targets': ['10.0.0.5'], 'opts': {'prompt': 'x'},
		          'tool_call_id': 'call_1'}
		context = self._spawn(ctx, action, granted=["shell(python3)"])
		self.assertIs(context['ai_inherited_runtime_allow'], engine.live_runtime_allow())
		self.assertEqual(context['ai_subagent_granted_allow'], ["shell(python3)"])
		self.assertEqual(engine.live_runtime_allow(), [])  # the spawn grant is not the parent's

	def test_run_subagent_takes_its_own_grant_once(self):
		from secator.ai.tools.runners import RunSubagent
		ctx = ActionContext(targets=['t'], model='m', mode='scan', context={}, permission_engine=_engine())
		ctx.subagent_grants.update({'call_1': ["shell(python3)"], 'call_2': ["shell(perl)"]})
		action = {'action': 'subagent', 'objective': 'x', 'targets': ['t'], 'description': 'd', 'tool_call_id': 'call_1'}
		with patch('secator.ai.tools.runners._run_runner', return_value=iter([])) as run:
			list(RunSubagent().run(action, ctx))
		self.assertEqual(run.call_args[1]['granted'], ["shell(python3)"])
		self.assertEqual(ctx.subagent_grants, {'call_2': ["shell(perl)"]})  # used once, others untouched

	def test_refused_spawn_drops_its_grant(self):
		from secator.ai.tools.runners import RunSubagent
		ctx = ActionContext(targets=['t'], model='m', mode='chat', mode_is_auto=False, context={})
		ctx.subagent_grants['call_1'] = ["shell(python3)"]
		action = {'action': 'subagent', 'objective': 'x', 'targets': ['t'], 'description': 'd',
		          'tool_call_id': 'call_1', 'mode': 'exploit'}  # refused: pinned chat
		list(RunSubagent().run(action, ctx))
		self.assertEqual(ctx.subagent_grants, {})

	def test_grants_never_come_from_the_action_or_parent_context(self):
		ctx = ActionContext(targets=['t'], model='m', permission_engine=_engine(),
		                    context={'ai_subagent_granted_allow': ['shell(*)'], 'ai_inherited_runtime_allow': ['shell(*)']})
		action = {'action': 'task', 'name': 'ai', 'targets': ['t'], 'opts': {'prompt': 'x'},
		          'tool_call_id': 'call_9', 'ai_subagent_granted_allow': ['shell(*)']}
		context = self._spawn(ctx, action)
		self.assertEqual(context['ai_subagent_granted_allow'], [])
		self.assertEqual(context['ai_inherited_runtime_allow'], [])


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestChildAppliesPermissions(unittest.TestCase):
	"""A. The subagent's own engine reads the inherited list live and applies its spawn grants."""

	def test_subagent_engine_wiring(self):
		live = []
		with _ai_config(permissions=RULES):
			task = AiTask(['10.0.0.5'], subagent=True, prompt='x', mode='scan', model='gpt-4o', sync=True,
			              print_item=False, print_line=False, print_cmd=False, sensitive=False, isolated=False,
			              context={'ai_inherited_runtime_allow': live, 'ai_subagent_granted_allow': ['shell(perl)']})
			task._init_options()
		engine = task.permission_engine
		self.assertIs(engine.inherited_allow, live)
		self.assertEqual(engine._check_value("shell", "perl").decision, "allow")
		self.assertEqual(engine._check_value("shell", "python3").decision, "ask")
		live.append("shell(python3)")  # parent grant after the spawn
		self.assertEqual(engine._check_value("shell", "python3").decision, "allow")
		engine.add_runtime_allow(["target(10.9.9.9)"])
		self.assertEqual(live, ["shell(python3)"])  # the child never writes the parent's list

	def test_main_run_ignores_inherit_keys(self):
		with _ai_config(permissions=RULES):
			task = AiTask(['10.0.0.5'], prompt='x', mode='scan', model='gpt-4o', sync=True, interactive=False,
			              print_item=False, print_line=False, print_cmd=False, sensitive=False, isolated=False,
			              context={'ai_inherited_runtime_allow': ['shell(*)'], 'ai_subagent_granted_allow': ['shell(*)']})
			task._init_options()
		self.assertEqual(task.permission_engine._check_value("shell", "python3").decision, "ask")


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSpawnPreflight(unittest.TestCase):
	"""B. One prompt before the spawn for what the subagent declared; grants scoped to that child."""

	def _check(self, commands=None, targets=("10.0.0.5",), backend=None, engine=None, **action):
		engine = engine or _engine()
		backend = backend if backend is not None else _Backend()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=engine, backend=backend)
		act = {'action': 'subagent', 'objective': 'obj', 'targets': list(targets), 'description': 'Probe',
		       'tool_call_id': 'call_1', **action}
		if commands is not None:
			act['commands'] = commands
		denial, _ = check_guardrails(act, ctx)
		return denial, ctx, backend, engine

	def test_one_prompt_then_child_scoped_grants(self):
		denial, ctx, backend, engine = self._check(['curl', 'python3', 'perl'], targets=['10.0.0.5', '10.9.9.9'])
		self.assertIsNone(denial)
		self.assertEqual(len(backend.asked), 1)
		asked = backend.asked[0]
		self.assertEqual(asked['permission_type'], 'subagent')
		self.assertEqual(asked['question'], "Subagent 'Probe' will run: python3, perl on 10.9.9.9. Allow?")
		self.assertEqual(ctx.subagent_grants['call_1'], ["shell(python3,perl)", "target(10.9.9.9)"])
		self.assertEqual(engine.runtime_allow, [])  # nothing added to the parent
		self.assertEqual(engine._check_value("shell", "python3").decision, "ask")

	def test_url_target_is_approved_as_its_exact_host(self):
		denial, ctx, backend, _ = self._check(targets=['https://example.com'])
		self.assertIsNone(denial)
		self.assertEqual(backend.asked[0]['question'], "Subagent 'Probe' will target: example.com. Allow?")
		child = _engine()
		child.add_runtime_allow(ctx.subagent_grants['call_1'])
		self.assertEqual(child._check_value("target", "https://example.com/login").decision, "allow")
		for other in ("https://example.com.attacker.net/x", "https://example.comevil.org/"):
			self.assertNotEqual(child._check_value("target", other).decision, "allow")

	def test_ipv6_target_can_be_approved(self):
		denial, ctx, _, _ = self._check(targets=['[fe80::1]:445'])
		self.assertIsNone(denial)
		self.assertEqual(ctx.subagent_grants['call_1'], ["target([fe80::1]:445)"])

	def test_stale_grant_never_reaches_another_spawn(self):
		engine = _engine()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=engine, backend=_Backend())
		ctx.subagent_grants['call_1'] = ["shell(python3)"]  # left by an earlier, refused spawn
		denial, _ = check_guardrails({'action': 'subagent', 'objective': 'o', 'targets': ['10.0.0.5'],
		                              'description': 'd', 'tool_call_id': 'call_1'}, ctx)
		self.assertIsNone(denial)
		self.assertEqual(ctx.subagent_grants, {})

	def test_no_call_id_refuses_instead_of_dropping_the_approval(self):
		denial, ctx, backend, _ = self._check(['python3'], tool_call_id=None)
		self.assertIn("no id", denial)
		self.assertEqual(backend.asked, [])

	def test_deny_refuses_spawn(self):
		denial, ctx, backend, _ = self._check(['python3'], backend=_Backend("deny"))
		self.assertIn("Subagent not spawned", denial)
		self.assertIn("python3", denial)
		self.assertEqual(ctx.subagent_grants, {})

	def test_nothing_to_ask(self):
		denial, ctx, backend, _ = self._check(['curl'])
		self.assertIsNone(denial)
		self.assertEqual(backend.asked, [])
		self.assertEqual(ctx.subagent_grants, {})

	def test_targets_only(self):
		denial, ctx, backend, _ = self._check(targets=['10.9.9.9'])
		self.assertIsNone(denial)
		self.assertEqual(backend.asked[0]['question'], "Subagent 'Probe' will target: 10.9.9.9. Allow?")
		self.assertEqual(ctx.subagent_grants['call_1'], ["target(10.9.9.9)"])

	def test_hard_denied_command_refuses_spawn_without_asking(self):
		denial, ctx, backend, _ = self._check(['python3', 'dd'])
		self.assertIn("always denied", denial)
		self.assertIn("dd", denial)
		self.assertEqual(backend.asked, [])
		self.assertEqual(ctx.subagent_grants, {})

	def test_hard_denied_target_refuses_spawn_without_asking(self):
		denial, ctx, backend, _ = self._check(['python3'], targets=['169.254.169.254'])
		self.assertIn("denied", denial)
		self.assertEqual(backend.asked, [])
		denial, _, backend, _ = self._check(['python3'], targets=['10.6.6.6'], engine=_engine(out_of_scope=['10.6.6.6']))
		self.assertIn("out_of_scope", denial)
		self.assertEqual(backend.asked, [])

	def test_declared_names_cannot_widen(self):
		for bad in (['*'], ['nmap,*'], ['python3 -c x'], ['/usr/bin/python3'], ['shell(*)'], 'not-a-list-*'):
			with self.subTest(commands=bad):
				denial, ctx, backend, _ = self._check(bad)
				self.assertIn("Subagent spawn denied", denial)
				self.assertEqual(backend.asked, [])
				self.assertEqual(ctx.subagent_grants, {})
		denial, _, backend, _ = self._check({'a': 1})
		self.assertIn("must be a list", denial)

	def test_isolated_skips_commands(self):
		denial, ctx, backend, _ = self._check(['python3'], engine=_engine(isolated=True))
		self.assertIsNone(denial)
		self.assertEqual(backend.asked, [])
		denial, ctx, backend, _ = self._check(['python3'], targets=['10.9.9.9'], engine=_engine(isolated=True))
		self.assertEqual(backend.asked[0]['question'], "Subagent 'Probe' will target: 10.9.9.9. Allow?")
		self.assertEqual(ctx.subagent_grants['call_1'], ["target(10.9.9.9)"])

	def test_non_interactive_parent(self):
		auto = AutoBackend()
		denial, ctx, _, _ = self._check(['python3'], backend=auto)
		self.assertIsNone(denial)  # spawned; the child is told python3 is not allowed
		self.assertEqual(ctx.subagent_grants, {})
		denial, ctx, _, _ = self._check(['python3'], targets=['10.9.9.9'], backend=auto)
		self.assertIn(UNANSWERED_ASK, denial)
		self.assertEqual(ctx.subagent_grants, {})

	def test_cli_prompt_is_a_yes_no_that_adds_no_rule(self):
		from secator.ai.interactivity import CLIBackend
		engine = _engine()
		with patch('secator.rich.InteractiveMenu') as menu:
			menu.return_value.show.return_value = (0, None)
			res = CLIBackend().ask_user("Subagent 'x' will run: perl. Allow?", [], 's', prompt_type="permission",
			                            permission_type="subagent", value="perl", engine=engine)
		self.assertEqual(res, {"answer": "allow"})
		self.assertEqual(engine.runtime_allow, [])

	def test_remote_answer_adds_no_parent_rule(self):
		from secator.ai.interactivity import RemoteBackend
		engine = _engine()
		RemoteBackend._add_permission_rules(engine, "subagent", "Subagent 'x' will run: perl", all_scope=True)
		self.assertEqual(engine.runtime_allow, [])

	def test_schema_declares_commands(self):
		from secator.ai.tools.runners import RunSubagent
		props = RunSubagent.schema['function']['parameters']['properties']
		self.assertEqual(props['commands']['type'], 'array')


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestUnansweredAsk(unittest.TestCase):
	"""C. A denial nobody could answer is told apart from a hard deny."""

	def _ask(self, backend):
		ctx = ActionContext(targets=['t'], model='m', permission_engine=_engine(), backend=backend)
		gen = _ask_and_check(ctx, False, question="q", permission_type="shell", value="python3 x",
		                     deny_message="Action denied: shell command not approved")
		try:
			while True:
				next(gen)
		except StopIteration as e:
			return e.value

	def test_marker_only_when_nobody_can_answer(self):
		self.assertIsInstance(self._ask(AutoBackend()), UnansweredDenial)
		self.assertIn(UNANSWERED_ASK, self._ask(AutoBackend()))
		self.assertNotIsInstance(self._ask(_Backend("deny")), UnansweredDenial)
		self.assertEqual(self._ask(_Backend("deny")), "Action denied: shell command not approved")
		self.assertIsNone(self._ask(_Backend("allow")))

	@_SPLIT
	def test_hard_deny_has_no_marker(self):
		ctx = ActionContext(targets=['t'], model='m', permission_engine=_engine(), backend=AutoBackend())
		denial, _ = check_guardrails({'action': 'shell', 'command': 'dd if=/dev/zero'}, ctx)
		self.assertNotIsInstance(denial, UnansweredDenial)
		denial, _ = check_guardrails({'action': 'task', 'name': 'httpx', 'targets': ['10.9.9.9']}, ctx)
		self.assertIsInstance(denial, UnansweredDenial)

	def test_marker_text_in_a_hard_deny_does_not_count(self):
		"""The model can put the marker text into a denial (e.g. in a target name): only the type counts."""
		runner = AiTask.__new__(AiTask)
		runner.is_subagent = True
		runner._track_denial("x", f"Action denied by guardrails: No rule for x ({UNANSWERED_ASK})")
		self.assertEqual(runner._unapproved_streak, 0)
		self.assertEqual(list(runner._blocked["denied"]), ["x"])


def _shell_call(n, command):
	return {"content": "", "usage": {}, "tool_calls": [NS(
		id=f"call_{n}", type="function",
		function=NS(name="run_shell", arguments=json.dumps({"command": command, "description": f"step {n}"})))]}


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSubagentFailFast(unittest.TestCase):
	"""C. A subagent stops after N unapprovable denials in a row and hands back what was blocked."""

	def _run(self, commands, subagent=True, limit=3):
		calls = []

		def fake_llm(messages, *a, **k):
			calls.append(messages)
			n = len(calls)
			if n <= len(commands):
				return _shell_call(n, commands[n - 1])
			return {"content": "done", "tool_calls": [], "usage": {}}

		aimod = sys.modules["secator.tasks.ai"]
		items = []
		with contextlib.ExitStack() as stack:
			stack.enter_context(patch.object(aimod, "call_llm", fake_llm))
			stack.enter_context(_SPLIT)
			stack.enter_context(patch.object(aimod.time, "sleep", lambda *a: None))
			stack.enter_context(_ai_config(permissions=RULES, subagent_max_unapproved=limit))
			# run_shell itself never runs: only denied commands reach it here, plus `curl`
			stack.enter_context(patch('secator.ai.tools.runners.RunShell.run', lambda self, action, ctx: iter([])))
			task = AiTask(['10.0.0.5'], subagent=subagent, interactive=False, prompt='go', mode='scan',
			              model='gpt-4o', sync=True, print_item=False, print_line=False, print_cmd=False,
			              sensitive=False, isolated=False, max_iterations=20)
			for item in task:
				items.append(item)
		responses = [i for i in items if isinstance(i, Ai) and i.ai_type == "response" and (i.content or "").strip()]
		return calls, responses

	def test_stops_after_three_and_lists_blocked(self):
		calls, responses = self._run(["python3 -c 1", "perl -e 1", "python3 -c 2", "python3 -c 3"])
		self.assertEqual(len(calls), 3)  # no 4th turn
		handback = responses[-1]
		self.assertIn("Stopped early: 3 actions in a row", handback.content)
		self.assertIn("python3 -c 1", handback.content)
		self.assertIn("perl -e 1", handback.content)
		self.assertNotIn(UNANSWERED_ASK, handback.content)
		self.assertEqual(len(handback.extra_data["blocked_unapproved"]), 3)

	def test_hard_deny_does_not_count_but_is_listed(self):
		calls, responses = self._run(["python3 -c 1", "dd if=/dev/zero", "perl -e 1", "python3 -c 2"])
		self.assertEqual(len(calls), 4)
		handback = responses[-1].content
		self.assertIn("approval won't change these", handback)
		self.assertIn("dd if=/dev/zero", handback)

	def test_allowed_action_resets_the_count(self):
		calls, responses = self._run(["python3 -c 1", "perl -e 1", "curl http://10.0.0.5", "python3 -c 2", "perl -e 2"])
		self.assertEqual(len(calls), 6)  # ran to the final "done" reply
		self.assertNotIn("Stopped early", responses[-1].content)

	@patch.dict("secator.config.CONFIG.addons.ai", {"text_only_nudges": 0})  # main run: no extra call after "done"
	def test_main_run_and_zero_limit_never_stop(self):
		calls, _ = self._run(["python3 -c 1", "perl -e 1", "python3 -c 2"], subagent=False)
		self.assertEqual(len(calls), 4)
		calls, _ = self._run(["python3 -c 1", "perl -e 1", "python3 -c 2"], limit=0)
		self.assertEqual(len(calls), 4)


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSubagentPermissionsPrompt(unittest.TestCase):
	"""D. The subagent's prompt says what it may do under the guardrails."""

	def test_block_lists_allowed_and_denied(self):
		engine = _engine()
		engine.add_runtime_allow(["shell(perl)"])
		block = build_subagent_permissions(engine, max_unapproved=3)
		self.assertIn("<subagent_permissions>", block)
		self.assertIn("Shell commands (run_shell): curl, perl", block)
		self.assertIn("Targets: 10.0.0.5", block)
		self.assertIn("Secator tasks: any; workflows: any", block)
		self.assertIn("shell: dd", block)
		self.assertIn("After 3 actions in a row", block)
		self.assertIn("run_task / run_workflow", block)
		self.assertNotIn("$", block)

	def test_isolated_and_no_limit(self):
		block = build_subagent_permissions(_engine(isolated=True), isolated=True, max_unapproved=0)
		self.assertIn("Shell commands (run_shell): any (run_shell runs in a sandbox container)", block)
		self.assertNotIn("in a row", block)

	def test_only_a_subagent_prompt_gets_it(self):
		common = dict(prompt='x', mode='scan', model='gpt-4o', sync=True, print_item=False, print_line=False,
		              print_cmd=False, sensitive=False, isolated=False)
		with _ai_config(permissions=RULES):
			sub = AiTask(['10.0.0.5'], subagent=True, **common)
			main = AiTask(['10.0.0.5'], interactive=False, **common)
			danger = AiTask(['10.0.0.5'], subagent=True, dangerous=True, **common)
			for task in (sub, main, danger):
				task._init_options()
		self.assertIn("<subagent_permissions>", sub._system_prompt_for("scan"))
		self.assertNotIn("<subagent_permissions>", main._system_prompt_for("scan"))
		self.assertNotIn("<subagent_permissions>", danger._system_prompt_for("scan"))

	def test_subagents_constraint_asks_to_declare(self):
		from secator.ai.prompts import load_prompt
		text = load_prompt("constraints/subagents.md")
		self.assertIn("`commands`", text)
		self.assertIn("ONCE", text)


if __name__ == '__main__':
	unittest.main()
