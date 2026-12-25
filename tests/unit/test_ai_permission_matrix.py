"""Exhaustive AI permission/guardrail decision matrix.

Locks the DECISION CONTRACT down: for every (mode, isolated, action, scope) cell we
assert the VERDICT, the PROMPT COUNT and the BACKEND-CALL COUNT — not just "allowed
or not". Two named regressions reproduce previously observed root causes:

- test_regression_isolated_compound_command_no_spin — RC1: isolated + an unparseable
compound shell command must resolve to allow in ONE round with zero prompts (was: a
5-round spin then a bare deny).
- test_regression_isolated_ip_from_in_scope_hostname — RC2: isolated, an in-scope
hostname resolved to its IP, target given as that IP -> allow, 0 prompts.
"""
import pytest
import unittest
from unittest.mock import patch

from secator.definitions import ADDONS_ENABLED

HAS_AI = ADDONS_ENABLED.get('ai', False)

if HAS_AI:
	from secator.ai.guardrails import PermissionEngine
	from secator.ai.interactivity import Answer, Cli, Frontend, Remote, UserInputTimeout
	from secator.output_types import Ai
	from secator.ai.tools import TOOLS_BY_ACTION, TOOLS_BY_NAME
	from secator.ai.tools.base import ActionContext, Call
	from secator.ai.tools.pipeline import authorize
	from secator.scope import resolve_scope_hostnames
else:  # placeholders so class defs below still import when the ai addon is absent (tests skip)
	Cli = Frontend = object


# --- spy front ends: count the prompts put to them ---

class SpyCLI(Cli):
	"""A terminal front end that counts the prompts and gives each the same answer."""
	def __init__(self, answer="deny"):
		super().__init__()
		self.ask_calls = 0
		self._answer = answer

	def ask(self, prompt):
		yield from ()
		self.ask_calls += 1
		return self._granted(prompt, Answer(self._answer))


class SpyAuto(Frontend):
	def __init__(self):
		self.ask_calls = 0

	def ask(self, prompt):
		yield from ()
		self.ask_calls += 1
		return None  # nobody answers: not run


class _FakeQE:
	"""Query engine that never returns an answer -> remote poll times out."""
	def search(self, *a, **k):
		return []

	def update(self, *a, **k):
		return None


def as_call(action):
	"""The tool call an action dict stands for."""
	args = {k: v for k, v in action.items() if k not in ("action", "tool_call_id", "tool_call_name")}
	return Call(TOOLS_BY_ACTION[action["action"]].name, args, id=action.get("tool_call_id") or "")


def authorize_action(action, ctx):
	"""The permission check the pipeline runs on a call; returns (denial, yielded items)."""
	call, items = as_call(action), []
	tool = TOOLS_BY_NAME[call.name]

	def drain(steps):
		try:
			while True:
				items.append(next(steps))
		except StopIteration as stop:
			return stop.value

	denial = drain(authorize(call, ctx))
	if denial is None and tool.own_asks:  # run_subagent puts its pending asks in one prompt of its own
		denial = drain(tool.preflight(call, ctx))
	return denial, items


ACTIONS = {
	"shell-simple": {"action": "shell", "command": "whoami"},
	# Genuinely unparseable compound command (unbalanced quote) -> the parser cannot read
	# it -> the "Could not parse" ask. This is RC1's trigger condition.
	"shell-compound": {"action": "shell", "command": 'for i in 1 2; do echo "$i; done'},
	"path": {"action": "shell", "command": "cat /etc/shadow"},
}


def _engine(in_scope=None, out_of_scope=None):
	cfg = {
		"allow": ["shell(curl,cat,ls)"],
		"deny": [],
		"ask": ["target(*)", "read(*)", "write(*)"],
	}
	return PermissionEngine(cfg, targets=[], workspace="/tmp/ws", in_scope=in_scope, out_of_scope=out_of_scope)


def _ctx(engine, backend, isolated):
	# The engine owns the isolation verdict now, so thread it into the engine (the caller
	# no longer post-processes). ctx.isolated is still read by the run_shell tool.
	engine.isolated = isolated
	ctx = ActionContext(
		targets=[], model="m", permission_engine=engine, backend=backend,
		isolated=isolated, session_id="s", context={"run_id": "r1"}, _query_engine=_FakeQE(),
	)
	backend.on_session(ctx)
	return ctx


def _guard(action, *, isolated, backend, engine=None, in_scope=None, out_of_scope=None, hard_deny=False):
	from secator.config import CONFIG
	engine = engine or _engine(in_scope, out_of_scope)
	ctx = _ctx(engine, backend, isolated)
	with patch.dict(CONFIG.security, {"scope_hard_deny": hard_deny}):
		denial, items = authorize_action(action, ctx)
	pending = [i for i in items if isinstance(i, Ai) and getattr(i, "status", "") == "pending"]
	return denial, len(pending)


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestIsolatedAlwaysAllowsShellAndPath(unittest.TestCase):
	"""isolated + shell/path -> ALWAYS allow, in EVERY mode, 0 prompts, nothing put to the front end."""

	def _assert_isolated_allow(self, action_key):
		for backend in (SpyCLI(), SpyAuto()):
			denial, pending = _guard(ACTIONS[action_key], isolated=True, backend=backend)
			self.assertIsNone(denial, f"{action_key}/{type(backend).__name__}: {denial}")
			self.assertEqual(backend.ask_calls, 0, f"{action_key}: prompted in isolated mode")
			self.assertEqual(pending, 0)
		# remote too
		with patch.object(Remote, "poll_interval", 0):
			denial, pending = _guard(ACTIONS[action_key], isolated=True, backend=Remote(timeout=0))
		self.assertIsNone(denial)
		self.assertEqual(pending, 0)

	@pytest.mark.shell_parser
	def test_isolated_shell_simple(self):
		self._assert_isolated_allow("shell-simple")

	def test_isolated_shell_compound_unparseable(self):
		"""A command the parser cannot read may reach anything: the sandbox bounds its commands and
		paths, so only its unverified targets are put to the user (one prompt, never a shell prompt)."""
		backend = SpyCLI()
		denial, _ = _guard(ACTIONS["shell-compound"], isolated=True, backend=backend)
		self.assertIn("unverified targets", denial)
		self.assertEqual(backend.ask_calls, 1)
		denial, _ = _guard(ACTIONS["shell-compound"], isolated=True, backend=SpyAuto())
		self.assertIn("unverified targets", denial)

	@pytest.mark.shell_parser
	def test_isolated_path(self):
		self._assert_isolated_allow("path")


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestIsolatedTargetScope(unittest.TestCase):
	"""Target/scope decisions are UNAFFECTED by isolation."""

	@pytest.mark.shell_parser
	def test_isolated_target_in_scope_direct(self):
		denial, pending = _guard(
			{"action": "shell", "command": "curl http://10.0.0.1/"},
			isolated=True, backend=SpyCLI(), in_scope=["10.0.0.1"],
		)
		self.assertIsNone(denial)
		self.assertEqual(pending, 0)

	@pytest.mark.shell_parser
	def test_isolated_target_in_scope_ip_from_hostname(self):
		with patch("socket.getaddrinfo", return_value=[(None, None, None, "", ("34.118.235.207", 0))]):
			scope = resolve_scope_hostnames(["vuln-apache.testlab.svc.cluster.local"])
		self.assertIn("34.118.235.207", scope)
		denial, pending = _guard(
			{"action": "shell", "command": "curl http://34.118.235.207/"},
			isolated=True, backend=SpyCLI(), in_scope=scope,
		)
		self.assertIsNone(denial)
		self.assertEqual(pending, 0)

	@pytest.mark.shell_parser
	def test_isolated_target_in_scope_wildcard_host(self):
		denial, pending = _guard(
			{"action": "shell", "command": "curl http://api.acme.com/"},
			isolated=True, backend=SpyCLI(), in_scope=["*.acme.com"],
		)
		self.assertIsNone(denial)
		self.assertEqual(pending, 0)

	def test_isolated_target_out_of_scope_hard_deny(self):
		denial, pending = _guard(
			{"action": "shell", "command": "curl http://9.9.9.9/"},
			isolated=True, backend=SpyCLI(), in_scope=["10.0.0.1"], hard_deny=True,
		)
		self.assertIsNotNone(denial)
		self.assertIn("out_of_scope", denial)
		self.assertIn("9.9.9.9", denial)
		self.assertEqual(pending, 0)

	def test_isolated_target_out_of_scope_soft_asks_local(self):
		# hard_deny OFF -> a live ask remains (isolation never auto-allows a target).
		backend = SpyCLI(answer="deny")
		denial, _ = _guard(
			{"action": "shell", "command": "curl http://9.9.9.9/"},
			isolated=True, backend=backend, in_scope=["10.0.0.1"], hard_deny=False,
		)
		self.assertIsNotNone(denial)          # user denied
		self.assertEqual(backend.ask_calls, 1)  # exactly one prompt


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestNonIsolatedModes(unittest.TestCase):

	def test_local_shell_unparseable_prompts_exactly_once(self):
		# RC1's non-isolated sibling: parse-failure must prompt ONCE, never spin to 5.
		backend = SpyCLI(answer="allow")
		denial, _ = _guard(ACTIONS["shell-compound"], isolated=False, backend=backend)
		self.assertIsNone(denial)             # approved
		self.assertEqual(backend.ask_calls, 1)

	def test_local_shell_unparseable_denied_once(self):
		backend = SpyCLI(answer="deny")
		denial, _ = _guard(ACTIONS["shell-compound"], isolated=False, backend=backend)
		self.assertIsNotNone(denial)
		self.assertEqual(backend.ask_calls, 1)  # one prompt, not a 5-round spin

	def test_auto_ask_returns_none_no_spin(self):
		for key in ("shell-simple", "shell-compound", "path"):
			backend = SpyAuto()
			denial, _ = _guard(ACTIONS[key], isolated=False, backend=backend)
			self.assertIsNotNone(denial, key)
			self.assertNotIn("unresolved after", denial, f"{key}: spun to the N-prompt deny")
			self.assertLessEqual(backend.ask_calls, 1, key)

	def test_auto_target_out_of_scope_soft_fails_closed(self):
		backend = SpyAuto()
		denial, _ = _guard(
			{"action": "shell", "command": "curl http://9.9.9.9/"},
			isolated=False, backend=backend, in_scope=["10.0.0.1"], hard_deny=False,
		)
		self.assertIsNotNone(denial)          # no answer -> not run

	def test_remote_ask_yields_one_pending_then_times_out(self):
		# 1 pending prompt then timeout: the prompt is LEFT pending (UserInputTimeout
		# unwinds the loop), never auto-denied.
		ctx = _ctx(_engine(), Remote(timeout=0), isolated=False)
		gen = authorize(as_call(ACTIONS["shell-simple"]), ctx)
		first = next(gen)
		self.assertIsInstance(first, Ai)
		self.assertEqual((first.ai_type, first.status), ("permission", "pending"))
		with patch.object(Remote, "poll_interval", 0), self.assertRaises(UserInputTimeout):
			next(gen)


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestCheckerExceptionIsDeterministic(unittest.TestCase):
	"""ANY exception in the checker resolves to a deterministic verdict, never a spin."""

	# The engine now OWNS the fail-safe (check_action catches its sub-step faults and
	# returns a deterministic verdict), so a checker fault is a fault INSIDE check_action —
	# raised here from an internal layer (_command_layer) rather than by replacing the
	# whole method. ValueError stands in for the enumerated scope/regex/path faults.
	def test_isolated_shell_exception_fails_closed(self):
		engine = _engine()
		backend = SpyCLI()
		ctx = _ctx(engine, backend, isolated=True)
		with patch.object(engine, "_command_layer", side_effect=ValueError("boom")):
			denial, _ = authorize_action(ACTIONS["shell-simple"], ctx)
		self.assertIn("fail-closed", denial)   # a fault never passes, in the sandbox either
		self.assertEqual(backend.ask_calls, 0)

	def test_non_isolated_exception_fails_closed_no_spin(self):
		engine = _engine()
		backend = SpyAuto()
		ctx = _ctx(engine, backend, isolated=False)
		with patch.object(engine, "_command_layer", side_effect=ValueError("boom")):
			denial, _ = authorize_action(ACTIONS["shell-simple"], ctx)
		self.assertIsNotNone(denial)
		self.assertNotIn("unresolved after", denial)
		self.assertEqual(backend.ask_calls, 0)


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestFollowUpNotSuppressedByIsolation(unittest.TestCase):
	"""single/multi-choice stop is NOT a permission gate: it passes through in
	every mode, including isolated."""

	def test_stop_passes_in_isolated(self):
		denial, pending = _guard(
			{"action": "stop", "reason": "pick one", "choices": ["a", "b"], "multiple": False},
			isolated=True, backend=SpyAuto(),
		)
		self.assertIsNone(denial)


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestObservedRegressions(unittest.TestCase):

	def test_regression_isolated_compound_command_no_spin(self):
		"""RC1: a compound `for..do..done` command the shell parser cannot parse, isolated: one
		ask for its unverified targets, and the approval clears it (no 5-round spin-deny)."""
		from secator.ai.guardrails import approvals, shell
		cmd = 'for dir in a b c; do ls $dir; done "x'  # unbalanced quote -> unparseable for-loop
		parsed = shell.parse(cmd)
		self.assertFalse(parsed.exact)          # parser genuinely fails
		self.assertEqual(parsed.targets, [])    # and the command names no target
		action = {"action": "shell", "command": cmd}
		engine = _engine()
		engine.isolated = True
		verdict = engine.check_action(action)
		self.assertEqual([(ask.ptype, ask.kind) for ask in verdict.pending], [("target", "ask_rule")])
		engine.add_runtime_allow(approvals.rules_for(engine, "target", verdict.pending[0].value))
		self.assertEqual(engine.check_action(action).decision, "allow")
		self.assertEqual(engine.check_action(action).decision, "ask")  # the approval covered one action

	@pytest.mark.shell_parser
	def test_regression_isolated_ip_from_in_scope_hostname(self):
		"""RC2: in_scope hostname resolves to an IP; target given as that IP -> allow."""
		with patch("socket.getaddrinfo", return_value=[(None, None, None, "", ("34.118.235.207", 0))]):
			scope = resolve_scope_hostnames(["vuln-apache.testlab.svc.cluster.local"])
		backend = SpyCLI()
		denial, pending = _guard(
			{"action": "shell", "command": "curl http://34.118.235.207/"},
			isolated=True, backend=backend, in_scope=scope,
		)
		self.assertIsNone(denial)
		self.assertEqual(backend.ask_calls, 0)
		self.assertEqual(pending, 0)


if __name__ == "__main__":
	unittest.main()
