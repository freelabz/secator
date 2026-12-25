"""Subagent permissions under the guardrails.

A subagent runs non-interactively: an action that needs approval can never be approved
there. These tests cover how it gets its permissions and how it stops when it lacks them:

A. it reads its parent's grants live (by reference), never the other way round;
B. the user is asked ONCE, before the spawn, for the commands/targets it declared;
C. it stops after N denials in a row that nobody could approve, and hands back what was blocked;
D. its prompt says what it may do.

No network: no model is called, runners and front ends are scripted.
"""
import contextlib
import inspect
import json
import shlex
import unittest
from types import SimpleNamespace as NS
from unittest.mock import MagicMock, patch

from secator.definitions import ADDONS_ENABLED

HAS_AI = ADDONS_ENABLED.get('ai', False)

if HAS_AI:
	from secator.config import CONFIG
	from secator.ai.guardrails import PermissionEngine, Rule, Verdict, approvals
	from secator.ai.guardrails.shell import Parsed
	from secator.ai.agent import TERMINAL, Agent, Budget, Run, State
	from secator.ai.prompts import system_prompt
	from secator.ai.interactivity import Answer, Cli, Frontend, Prompt
	from secator.ai.prompts import build_subagent_permissions
	from secator.ai.tools import TOOLS_BY_NAME, runners, subagent
	from secator.ai.tools.base import ActionContext, Call
	from secator.ai.tools.permissions import UNANSWERED_ASK, ask, authorize
	from secator.ai.tools.pipeline import execute
	from secator.runners import Task
	from secator.tasks.ai import ai as AiTask


RULES = {
	"allow": ["target({targets})", "shell(curl)", "task(*)", "workflow(*)"],
	"deny": ["shell(dd)", "target(169.254.169.254)"],
	"ask": ["target(*)", "shell(python3,perl)"],
}


# The real shell parser needs the shfmt binary: split simple commands instead, so the
# per-command rules are what decides (not the whole-command fallback).
_SPLIT = patch('secator.ai.guardrails.shell.parse', lambda command: Parsed(command, commands=[shlex.split(command)]))


@contextlib.contextmanager
def _ai_config(**values):
	"""Set ``CONFIG.addons.ai`` values for the block, restore them after; never saved to disk."""
	with patch.dict(CONFIG.addons.ai, values):
		yield


def _engine(targets=("10.0.0.5",), **kwargs):
	return PermissionEngine(RULES, targets=list(targets), workspace="/ws", **kwargs)


def _returned(step):
	"""What a pipeline step returns, whether it is a generator (it may yield prompts) or a plain value."""
	return _driven(step)[1] if inspect.isgenerator(step) else step


def _driven(step):
	"""The items a generator yields, and what it returns."""
	items = []
	while True:
		try:
			items.append(next(step))
		except StopIteration as stop:
			return items, stop.value


def _check(call, ctx):
	"""What a batch decides on a call before it runs: the denial of its permission check or of its preflight."""
	return _returned(authorize(call, ctx)) or _returned(TOOLS_BY_NAME[call.name].preflight(call, ctx))


if HAS_AI:
	class _Backend(Frontend):
		"""A front end somebody answers: every prompt gets ``answer`` and is recorded."""
		interactive = True

		def __init__(self, answer="allow"):
			self.answer = answer
			self.asked = []

		def ask(self, prompt):
			yield from ()
			self.asked.append(prompt)
			return Answer(self.answer)


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestLiveInheritance(unittest.TestCase):
	"""A. A child reads its parent's grants by reference; nothing flows back up."""

	def _pair(self):
		parent, child = _engine(), _engine()
		child.inherit_runtime_allow(parent.live_runtime_allow())
		return parent, child

	def test_parent_grant_after_spawn_reaches_child(self):
		parent, child = self._pair()
		self.assertEqual(child.check_value("shell", "python3").decision, "ask")
		parent.add_runtime_allow([Rule("shell", "python3")])  # the user approves in the parent, after the spawn
		self.assertEqual(child.check_value("shell", "python3").decision, "allow")
		parent.add_runtime_allow([Rule("target", "10.9.9.9")])
		self.assertEqual(child.check_action({"action": "task", "name": "httpx", "targets": ["10.9.9.9"]}).decision,
		                 "allow")

	def test_child_grant_never_reaches_parent(self):
		parent, child = self._pair()
		child.add_runtime_allow([Rule("shell", "perl"), Rule("target", "10.9.9.9")])
		self.assertEqual(parent.check_value("shell", "perl").decision, "ask")
		self.assertEqual(parent.live_runtime_allow(), [])
		self.assertEqual(child.inherited_allow, [])

	def test_hard_denies_beat_inherited_grants(self):
		parent = _engine()
		child = _engine(out_of_scope=["10.6.6.6"])
		child.inherit_runtime_allow(parent.live_runtime_allow())
		parent.add_runtime_allow([Rule("shell", "dd"), Rule("target", "169.254.169.254"), Rule("target", "10.6.6.6")])
		self.assertEqual(child.check_value("shell", "dd").decision, "deny")
		self.assertEqual(child.check_value("target", "169.254.169.254").decision, "deny")
		self.assertEqual(child.check_value("target", "10.6.6.6").decision, "deny")

	def test_inherit_ignores_non_list(self):
		child = _engine()
		child.inherit_runtime_allow(None)
		child.inherit_runtime_allow("shell(*)")
		self.assertEqual(child.inherited_allow, [])
		self.assertEqual(child.check_value("shell", "python3").decision, "ask")


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSpawnHandsDownPermissions(unittest.TestCase):
	"""A + B. The spawn hands the child the parent's LIVE list and only its own spawn grants."""

	def _spawn(self, ctx, id="call_1", **args):
		"""Check then run one run_subagent call; returns the context its child was built with."""
		call = Call("run_subagent", {'objective': 'x', 'targets': ['10.0.0.5'], 'description': 'd', **args}, id=id)
		self.assertIsNone(_check(call, ctx))
		child = MagicMock(reports_folder=None)
		child.__iter__.return_value = iter([])
		task_cls = MagicMock(return_value=child, **{"get_task_class.side_effect": Task.get_task_class})
		with patch.object(runners, 'Task', task_cls), patch.object(subagent, '_evidence', return_value=""):
			list(TOOLS_BY_NAME[call.name].run(call, ctx))
		return task_cls.call_args[1]['context']

	def test_child_context_carries_live_list_and_own_grants(self):
		engine = _engine()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=engine, backend=_Backend(), context={},
		                    budget=Budget())
		context = self._spawn(ctx, commands=['python3'])
		self.assertIs(context['ai_inherited_runtime_allow'], engine.live_runtime_allow())
		self.assertEqual(context['ai_subagent_granted_allow'], [Rule("shell", "python3")])
		self.assertEqual(engine.live_runtime_allow(), [])  # the spawn grant is not the parent's

	def test_each_spawn_gets_only_its_own_grant(self):
		backend = _Backend()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', mode='scan', context={}, permission_engine=_engine(),
		                    backend=backend, budget=Budget())
		first = self._spawn(ctx, id='call_1', commands=['python3'])
		second = self._spawn(ctx, id='call_2', commands=['perl'])
		third = self._spawn(ctx, id='call_3')
		self.assertEqual(first['ai_subagent_granted_allow'], [Rule("shell", "python3")])
		self.assertEqual(second['ai_subagent_granted_allow'], [Rule("shell", "perl")])
		self.assertEqual(third['ai_subagent_granted_allow'], [])
		self.assertEqual(len(backend.asked), 2)

	def test_grants_never_come_from_the_call_or_parent_context(self):
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=_engine(), backend=_Backend(),
		                    budget=Budget(),
		                    context={'ai_subagent_granted_allow': ['shell(*)'], 'ai_inherited_runtime_allow': ['shell(*)']})
		context = self._spawn(ctx, id='call_9', ai_subagent_granted_allow=['shell(*)'], granted=['shell(*)'])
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
			              context={'ai_inherited_runtime_allow': live, 'ai_subagent_granted_allow': [Rule('shell', 'perl')]})
			engine = task._wire()[0].permission_engine
		self.assertIs(engine.inherited_allow, live)
		self.assertEqual(engine.check_value("shell", "perl").decision, "allow")
		self.assertEqual(engine.check_value("shell", "python3").decision, "ask")
		live.append(Rule("shell", "python3"))  # parent grant after the spawn
		self.assertEqual(engine.check_value("shell", "python3").decision, "allow")
		engine.add_runtime_allow([Rule("target", "10.9.9.9")])
		self.assertEqual(live, [Rule("shell", "python3")])  # the child never writes the parent's list

	def test_main_run_ignores_inherit_keys(self):
		with _ai_config(permissions=RULES):
			task = AiTask(['10.0.0.5'], prompt='x', mode='scan', model='gpt-4o', sync=True, interactive=False,
			              print_item=False, print_line=False, print_cmd=False, sensitive=False, isolated=False,
			              context={'ai_inherited_runtime_allow': ['shell(*)'], 'ai_subagent_granted_allow': ['shell(*)']})
			engine = task._wire()[0].permission_engine
		self.assertEqual(engine.check_value("shell", "python3").decision, "ask")


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSpawnPreflight(unittest.TestCase):
	"""B. One prompt before the spawn for what the subagent declared; grants scoped to that child."""

	def _check(self, commands=None, targets=("10.0.0.5",), backend=None, engine=None, id='call_1'):
		"""Check one run_subagent call; returns (denial, what the child was granted, backend, engine)."""
		engine = engine or _engine()
		backend = backend if backend is not None else _Backend()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=engine, backend=backend)
		args = {'objective': 'obj', 'targets': list(targets), 'description': 'Probe'}
		if commands is not None:
			args['commands'] = commands
		call = Call("run_subagent", args, id=id)
		denial = _check(call, ctx)
		return denial, (call.state.granted if call.state else []), backend, engine

	def test_one_prompt_then_child_scoped_grants(self):
		denial, granted, backend, engine = self._check(['curl', 'python3', 'perl'], targets=['10.0.0.5', '10.9.9.9'])
		self.assertIsNone(denial)
		self.assertEqual(len(backend.asked), 1)
		asked = backend.asked[0]
		self.assertEqual((asked.kind, asked.ptype), ('permission', 'subagent'))
		self.assertEqual(asked.question, "Subagent 'Probe' will run: python3, perl on 10.9.9.9. Allow?")
		self.assertEqual(asked.value, "command(s) python3, perl; target(s) 10.9.9.9")
		self.assertEqual(asked.command, "run_subagent(objective=obj, targets=['10.0.0.5', '10.9.9.9'], "
		                                "commands=['curl', 'python3', 'perl'])")
		self.assertEqual(granted, [Rule("shell", "python3"), Rule("shell", "perl"), Rule("target", "10.9.9.9")])
		self.assertEqual(engine.runtime_allow, [])  # nothing added to the parent
		self.assertEqual(engine.check_value("shell", "python3").decision, "ask")

	def test_url_target_is_approved_as_its_exact_host(self):
		denial, granted, backend, _ = self._check(targets=['https://example.com'])
		self.assertIsNone(denial)
		self.assertEqual(backend.asked[0].question, "Subagent 'Probe' will target: example.com. Allow?")
		child = _engine()
		child.add_runtime_allow(granted)
		self.assertEqual(child.check_value("target", "https://example.com/login").decision, "allow")
		for other in ("https://example.com.attacker.net/x", "https://example.comevil.org/"):
			self.assertNotEqual(child.check_value("target", other).decision, "allow")

	def test_ipv6_target_can_be_approved(self):
		denial, granted, _, _ = self._check(targets=['[fe80::1]:445'])
		self.assertIsNone(denial)
		self.assertEqual(granted, [Rule("target", "[fe80::1]:445")])

	def test_approval_is_kept_on_the_call_whatever_its_id(self):
		denial, granted, backend, _ = self._check(['python3'], id="")
		self.assertIsNone(denial)
		self.assertEqual(len(backend.asked), 1)
		self.assertEqual(granted, [Rule("shell", "python3")])

	def test_deny_refuses_spawn(self):
		denial, granted, backend, _ = self._check(['python3'], backend=_Backend("deny"))
		self.assertIn("Subagent not spawned", denial)
		self.assertIn("python3", denial)
		self.assertFalse(denial.unanswered)
		self.assertEqual(granted, [])

	def test_nothing_to_ask(self):
		denial, granted, backend, _ = self._check(['curl'])
		self.assertIsNone(denial)
		self.assertEqual(backend.asked, [])
		self.assertEqual(granted, [])

	def test_targets_only(self):
		denial, granted, backend, _ = self._check(targets=['10.9.9.9'])
		self.assertIsNone(denial)
		self.assertEqual(backend.asked[0].question, "Subagent 'Probe' will target: 10.9.9.9. Allow?")
		self.assertEqual(granted, [Rule("target", "10.9.9.9")])

	def test_hard_denied_command_refuses_spawn_without_asking(self):
		denial, granted, backend, _ = self._check(['python3', 'dd'])
		self.assertIn("always denied", denial)
		self.assertIn("dd", denial)
		self.assertEqual(backend.asked, [])
		self.assertEqual(granted, [])

	def test_hard_denied_target_refuses_spawn_without_asking(self):
		denial, _, backend, _ = self._check(['python3'], targets=['169.254.169.254'])
		self.assertIn("denied", denial)
		self.assertEqual(backend.asked, [])
		denial, _, backend, _ = self._check(['python3'], targets=['10.6.6.6'], engine=_engine(out_of_scope=['10.6.6.6']))
		self.assertIn("out_of_scope", denial)
		self.assertEqual(backend.asked, [])

	def test_declared_names_cannot_widen(self):
		for bad in (['*'], ['nmap,*'], ['python3 -c x'], ['/usr/bin/python3'], ['shell(*)'], 'not-a-list-*'):
			with self.subTest(commands=bad):
				denial, granted, backend, _ = self._check(bad)
				self.assertIn("Subagent spawn denied", denial)
				self.assertEqual(backend.asked, [])
				self.assertEqual(granted, [])
		denial, _, backend, _ = self._check({'a': 1})
		self.assertIn("must be a list", denial)

	def test_isolated_skips_commands(self):
		denial, _, backend, _ = self._check(['python3'], engine=_engine(isolated=True))
		self.assertIsNone(denial)
		self.assertEqual(backend.asked, [])
		denial, granted, backend, _ = self._check(['python3'], targets=['10.9.9.9'], engine=_engine(isolated=True))
		self.assertEqual(backend.asked[0].question, "Subagent 'Probe' will target: 10.9.9.9. Allow?")
		self.assertEqual(granted, [Rule("target", "10.9.9.9")])

	def test_non_interactive_parent(self):
		auto = Frontend()
		denial, granted, _, _ = self._check(['python3'], backend=auto)
		self.assertIsNone(denial)  # spawned; the child is told python3 is not allowed
		self.assertEqual(granted, [])
		denial, granted, _, _ = self._check(['python3'], targets=['10.9.9.9'], backend=auto)
		self.assertIn(UNANSWERED_ASK, denial)
		self.assertTrue(denial.unanswered)
		self.assertEqual(granted, [])

	def test_cli_prompt_is_a_yes_no_that_adds_no_rule(self):
		engine = _engine()
		ctx = ActionContext(targets=['10.0.0.5'], model='m', permission_engine=engine, backend=Cli())
		ctx.backend.on_session(ctx)
		for picked, answer in (((0, None), "allow"), ((1, None), "deny"), (None, "deny")):
			with self.subTest(picked=picked), patch('secator.rich.InteractiveMenu') as menu:
				menu.return_value.show.return_value = picked
				reply = _returned(ctx.backend.ask(Prompt(
					"permission", "Subagent 'x' will run: perl. Allow?", ptype="subagent", value="perl")))
				self.assertEqual(reply, Answer(answer))
				self.assertEqual(engine.runtime_allow, [])

	def test_remote_answer_adds_no_parent_rule(self):
		engine = _engine()
		engine.add_runtime_allow(approvals.rules_for(engine, "subagent", "Subagent 'x' will run: perl", broad=True))
		self.assertEqual(engine.runtime_allow, [])

	def test_schema_declares_commands(self):
		props = subagent.RunSubagent.schema['function']['parameters']['properties']
		self.assertEqual(props['commands']['type'], 'array')


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestUnansweredAsk(unittest.TestCase):
	"""C. A denial nobody could answer is told apart from a hard deny."""

	def _ask(self, backend):
		ctx = ActionContext(targets=['t'], model='m', permission_engine=_engine(), backend=backend)
		return _returned(ask(ctx, "q", "shell", "python3 x", "Action denied: shell command not approved"))

	def test_marker_only_when_nobody_can_answer(self):
		self.assertTrue(self._ask(Frontend()).unanswered)
		self.assertIn(UNANSWERED_ASK, self._ask(Frontend()))
		self.assertFalse(self._ask(_Backend("deny")).unanswered)
		self.assertEqual(self._ask(_Backend("deny")), "Action denied: shell command not approved")
		self.assertIsNone(self._ask(_Backend("allow")))

	@_SPLIT
	def test_hard_deny_has_no_marker(self):
		ctx = ActionContext(targets=['t'], model='m', permission_engine=_engine(), backend=Frontend())
		denial = _check(Call("run_shell", {'command': 'dd if=/dev/zero'}), ctx)
		self.assertFalse(denial.unanswered)
		denial = _check(Call("run_task", {'name': 'httpx', 'targets': ['10.9.9.9']}), ctx)
		self.assertTrue(denial.unanswered)

	def test_marker_text_in_a_hard_deny_does_not_count(self):
		"""The model can put the marker text into a denial (e.g. in a target name): only the type counts."""
		engine = MagicMock()
		engine.check_action.return_value = Verdict("deny", "rule_deny", reason=f"No rule for x ({UNANSWERED_ASK})")
		ctx = ActionContext(targets=['t'], model='m', permission_engine=engine, subagent=True, tools={'run_shell'})
		outcome = _returned(execute(_shell_call(1, "x")["tool_calls"], ctx))
		self.assertEqual([result.kind for result in outcome.results], ["denied"])
		self.assertEqual(ctx.unapproved_streak, 0)
		self.assertEqual(list(ctx.blocked["denied"]), ["x"])
		self.assertEqual(ctx.blocked["unapproved"], {})


def _shell_call(n, command):
	return {"content": "", "usage": {}, "tool_calls": [NS(
		id=f"call_{n}", type="function",
		function=NS(name="run_shell", arguments=json.dumps({"command": command, "description": f"step {n}"})))]}


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSubagentFailFast(unittest.TestCase):
	"""C. A subagent stops after N unapprovable denials in a row and hands back what was blocked."""

	def _turns(self, commands, subagent=True, limit=3):
		"""The TOOLS state once per command, until the run ends: the state after each turn and the last items."""
		run = Run(targets=['10.0.0.5'], model='gpt-4o', mode='scan', backend=Frontend(), permission_engine=_engine(),
		          subagent=subagent, emit=lambda item: None, relocate=lambda folder: None, tools={'run_shell'})
		run.backend.on_session(run)
		agent, states, items = Agent(run), [], []
		with contextlib.ExitStack() as stack:
			stack.enter_context(_SPLIT)
			stack.enter_context(_ai_config(subagent_max_unapproved=limit))
			stack.enter_context(patch('secator.rich.display_denial'))
			# run_shell itself never runs: only denied commands reach it here, plus `curl`
			stack.enter_context(patch('secator.ai.tools.shell.RunShell.run', lambda self, call, ctx: iter([])))
			for n, command in enumerate(commands, 1):
				run.calls = _shell_call(n, command)["tool_calls"]
				items, state = _driven(agent.steps[State.TOOLS]())
				states.append(state.name)
				if state in TERMINAL:
					break
		return states, items, run

	# The commands stay literals in the test bodies: the verdict corpus reads its inputs from this file, in order.

	def test_stops_after_three_and_lists_blocked(self):
		states, items, run = self._turns(["python3 -c 1", "perl -e 1", "python3 -c 2", "python3 -c 3"])
		self.assertEqual(states, ["PREPARE", "PREPARE", "DONE"])  # no 4th turn
		handback = items[-1]
		self.assertEqual((handback.ai_type, handback.summary), ("response", True))
		self.assertIn("Stopped early: 3 actions in a row", handback.content)
		self.assertIn("python3 -c 1", handback.content)
		self.assertIn("perl -e 1", handback.content)
		self.assertNotIn(UNANSWERED_ASK, handback.content)
		self.assertEqual(len(handback.extra_data["blocked_unapproved"]), 3)
		self.assertEqual(run.history.messages[-1]["role"], "assistant")

	def test_hard_deny_does_not_count_but_is_listed(self):
		states, items, _ = self._turns(["python3 -c 1", "dd if=/dev/zero", "perl -e 1", "python3 -c 2"])
		self.assertEqual(states, ["PREPARE", "PREPARE", "PREPARE", "DONE"])
		handback = items[-1]
		self.assertIn("approval won't change these", handback.content)
		self.assertIn("dd if=/dev/zero", handback.content)
		self.assertEqual(handback.extra_data["blocked_denied"], ["dd if=/dev/zero"])

	def test_allowed_action_resets_the_count(self):
		states, _, _ = self._turns(["python3 -c 1", "perl -e 1", "curl http://10.0.0.5", "python3 -c 2", "perl -e 2"])
		self.assertEqual(states, ["PREPARE"] * 5)

	def test_main_run_and_zero_limit_never_stop(self):
		states, _, _ = self._turns(["python3 -c 1", "perl -e 1", "python3 -c 2"], subagent=False)
		self.assertEqual(states, ["PREPARE"] * 3)
		states, _, _ = self._turns(["python3 -c 1", "perl -e 1", "python3 -c 2"], limit=0)
		self.assertEqual(states, ["PREPARE"] * 3)


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSubagentPermissionsPrompt(unittest.TestCase):
	"""D. The subagent's prompt says what it may do under the guardrails."""

	def test_block_lists_allowed_and_denied(self):
		engine = _engine()
		engine.add_runtime_allow([Rule("shell", "perl")])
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
			sub, main, danger = (system_prompt(task._wire()[0], "scan") for task in (sub, main, danger))
		self.assertIn("<subagent_permissions>", sub)
		self.assertNotIn("<subagent_permissions>", main)
		self.assertNotIn("<subagent_permissions>", danger)

	def test_subagents_constraint_asks_to_declare(self):
		from secator.ai.prompts import load_prompt
		text = load_prompt("constraints/subagents.md")
		self.assertIn("`commands`", text)
		self.assertIn("ONCE", text)


@unittest.skipUnless(HAS_AI, 'ai addon not installed')
class TestSubagentModelInheritance(unittest.TestCase):
	"""A subagent inherits the parent's ACTIVE model; on the fallback it has no fallback of its own."""

	def _child_opts(self, **ctx_fields):
		"""Spawn one run_subagent call and return the run_opts the child runner was built with."""
		from unittest.mock import MagicMock
		call = Call("run_subagent", {'objective': 'x', 'targets': ['10.0.0.5'], 'description': 'd'}, id='call_1')
		ctx = ActionContext(targets=['10.0.0.5'], model='main', permission_engine=_engine(), backend=_Backend(),
		                    context={}, budget=Budget(), **ctx_fields)
		self.assertIsNone(_check(call, ctx))
		child = MagicMock(reports_folder=None)
		child.__iter__.return_value = iter([])
		task_cls = MagicMock(return_value=child, **{"get_task_class.side_effect": Task.get_task_class})
		with patch.object(runners, 'Task', task_cls), patch.object(subagent, '_evidence', return_value=""):
			list(TOOLS_BY_NAME['run_subagent'].run(call, ctx))
		return task_cls.call_args[1]['run_opts']

	def test_on_the_main_model_the_child_inherits_it_and_the_parents_fallback(self):
		opts = self._child_opts(fallback_model='fb')
		self.assertEqual((opts['model'], opts['fallback_model']), ('main', 'fb'))

	def test_on_the_fallback_the_child_runs_there_with_no_further_fallback(self):
		# The parent is on its fallback: the child starts there too, and the main model already declined
		# this work, so the child has nothing left to fall back to.
		opts = self._child_opts(fallback_model='fb', model_override='fb', override_reason='refused')
		self.assertEqual((opts['model'], opts['fallback_model']), ('fb', ''))


if __name__ == '__main__':
	unittest.main()
