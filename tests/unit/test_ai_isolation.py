"""`--isolated` run_shell sandbox (gVisor+DinD Path A).

Covers the two behavioral guarantees of isolated mode, without any real Docker:
- guardrails: path + command asks are dropped, network-target asks remain;
- `run_shell`: the command is routed through `docker exec` into the per-runner container,
while the transcript still shows the original command.
"""
import pytest
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from secator.definitions import ADDONS_ENABLED
HAS_AI = ADDONS_ENABLED.get('ai', False)

if HAS_AI:
	from secator.ai.tools import shell
	from secator.ai.tools.base import ActionContext, Call, lookup
	from secator.ai.tools.jobs import CANCELLED, Job, Jobs
	from secator.ai.tools.pipeline import authorize, dispatch
	from secator.ai.tools.runners import _sanitize_child_opts, child_run_opts
	from secator.ai.guardrails import PermissionEngine
	from secator.ai.interactivity import Frontend
	from secator.output_types import Ai


def _config():
	# curl is allowed; no allowed paths/targets beyond 10.0.0.1 → everything else is "ask".
	return {"allow": ["target(10.0.0.1)", "shell(curl,cat,ls)"], "deny": [], "ask": []}


def _ctx(isolated, **kwargs):
	# The engine owns the isolation verdict (isolated shell/path -> allow): it is told at build time.
	engine = PermissionEngine(_config(), targets=["10.0.0.1"], workspace="/tmp/ws", isolated=isolated)
	return ActionContext(
		targets=["10.0.0.1"], model="m", backend=Frontend(),
		session_id="s", permission_engine=engine, isolated=isolated,
		context={"run_id": "r123"}, **kwargs,
	)


def _denial(command, ctx):
	"""What the permission check answers to a run_shell call: a denial, or None."""
	check = authorize(Call("run_shell", {"command": command}), ctx)
	try:
		while True:
			next(check)
	except StopIteration as done:
		return done.value


def _shell(command, ctx):
	"""Run one run_shell call on a stand-in `command` task; returns (items, the task class mock)."""
	with patch('secator.tasks.command.command') as mock_cmd:
		mock_cmd.return_value.configure_mock(output="uid=0", timed_out=False)
		return list(dispatch(Call("run_shell", {"command": command}), ctx)), mock_cmd


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestIsolatedGuardrails(unittest.TestCase):

	@pytest.mark.shell_parser
	def test_shell_and_path_asks_dropped_when_isolated(self):
		# Unknown command + a non-allowed path. Nobody answers: any ask is a denial.
		command = "unknowncmd /etc/shadow"
		# Baseline: not isolated → the shell/path ask is blocked (denied) in auto mode.
		self.assertIsNotNone(_denial(command, _ctx(isolated=False)))
		# Isolated → shell + path asks dropped → allowed.
		denial = _denial(command, _ctx(isolated=True))
		self.assertIsNone(denial, f"isolated should drop shell/path asks, got: {denial}")

	def test_target_asks_remain_when_isolated(self):
		# curl is allowed (no shell ask); 9.9.9.9 is NOT an allowed target → target ask.
		denial = _denial("curl http://9.9.9.9/", _ctx(isolated=True))
		self.assertIsNotNone(denial)                 # target prompt still enforced
		self.assertIn("9.9.9.9", denial)

	def test_isolated_target_check_error_fails_closed(self):
		# A fault in the TARGET layer (network egress) must fail CLOSED even under isolation
		# — isolation drops only the shell/path layers, never targets. Force the target layer to
		# raise and assert the verdict is deny (not the isolated-shell allow). CodeRabbit CWE-863.
		eng = PermissionEngine(_config(), targets=["10.0.0.1"], workspace="/tmp/ws", isolated=True)
		with patch.object(eng, "_target_layer", side_effect=ValueError("boom")):
			res = eng.check_action({"action": "shell", "command": "curl http://9.9.9.9/"})
		self.assertEqual(res.decision, "deny")
		self.assertEqual(res.kind, "checker_error")


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestIsolatedShellRouting(unittest.TestCase):

	def test_wrap_docker_exec_is_quoting_safe(self):
		wrapped = shell._wrap_docker_exec("sbx-r123", "echo 'a b' && ls $HOME")
		self.assertTrue(wrapped.startswith("docker exec sbx-r123 sh -lc "))
		self.assertIn("base64 -d | sh", wrapped)     # command carried as base64, not inline

	def test_run_shell_execs_in_container_but_transcript_shows_original(self):
		ctx = _ctx(isolated=True)
		with patch.object(shell, '_ensure_sandbox_container', return_value="sbx-r123") as ensure:
			results, mock_cmd = _shell("id && whoami", ctx)

		ensure.assert_called_once_with(ctx)                          # sandbox container spawned
		ran = mock_cmd.call_args.kwargs['command']                   # CommandTask([], command=exec_command, ...)
		self.assertTrue(ran.startswith("docker exec sbx-r123 "), f"not routed to container: {ran}")
		shell_docs = [r for r in results if isinstance(r, Ai) and r.ai_type == "shell"]
		self.assertEqual(shell_docs[0].content, "id && whoami")      # transcript shows the ORIGINAL
		self.assertTrue(any(isinstance(r, Ai) and r.ai_type == "shell_output" for r in results))

	def test_a_background_shell_cancelled_while_its_sandbox_starts_never_runs(self):
		call = Call("run_shell", {"command": "id"})
		call.background = True
		ctx = _ctx(isolated=True, jobs=Jobs())
		ctx.jobs.jobs["bg-1"] = Job("bg-1", call)

		def cancel(ctx):
			ctx.jobs.jobs["bg-1"].status = CANCELLED
			return "sbx-r123"
		with patch.object(shell, '_ensure_sandbox_container', cancel), patch('secator.tasks.command.command') as mock_cmd:
			self.assertEqual(list(lookup("run_shell").run(call, ctx)), [])
		mock_cmd.assert_not_called()


class _CP:
	def __init__(self, rc=0, out="", err=""):
		self.returncode, self.stdout, self.stderr = rc, out, err


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestSandboxCreateRace(unittest.TestCase):
	"""`_ensure_sandbox_container` must survive the create race and surface real errors."""

	def test_run_collision_uses_existing_container(self):
		ctx = _ctx(isolated=True)
		# inspect: initial=false, under-lock=false, post-run-failure=true (a racer won).
		inspects = iter(["false", "false", "true"])

		def fake_run(argv, **kw):
			if argv[:2] == ["docker", "inspect"]:
				return _CP(0, next(inspects))
			if argv[:2] == ["docker", "run"]:
				return _CP(1, "", "Conflict. The container name is already in use")
			return _CP(0)

		with patch("subprocess.run", side_effect=fake_run):
			name = shell._ensure_sandbox_container(ctx)
		self.assertEqual(name, "sbx-r123")
		self.assertEqual(name, shell._sandbox_container_name(ctx))

	def test_run_failure_surfaces_stderr(self):
		ctx = _ctx(isolated=True)
		inspects = iter(["false", "false", "false"])  # never comes up

		def fake_run(argv, **kw):
			if argv[:2] == ["docker", "inspect"]:
				return _CP(0, next(inspects))
			if argv[:2] == ["docker", "run"]:
				return _CP(125, "", "docker: Error response from daemon: no space left on device")
			return _CP(0)

		with patch("subprocess.run", side_effect=fake_run):
			with self.assertRaises(RuntimeError) as cm:
				shell._ensure_sandbox_container(ctx)
		self.assertIn("no space left on device", str(cm.exception))


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestSandboxStartAndBootstrap(unittest.TestCase):
	"""Sandbox start overrides the image entrypoint; base packages use the image's package manager."""

	def _create(self, pm="apk", install_rc=0, running_after_start=True, image_present=True):
		from secator.output_types import Warning
		calls = []
		inspects = iter(["false", "false", "true" if running_after_start else "false"])

		def fake_run(argv, **kw):
			calls.append(argv)
			if argv[:2] == ["docker", "inspect"]:
				return _CP(0, next(inspects))
			if argv[:3] == ["docker", "image", "inspect"]:
				return _CP(0 if image_present else 1)
			if argv[:2] == ["docker", "exec"] and "command -v" in argv[-1]:
				return _CP(0 if pm else 1, f"{pm}\n" if pm else "")
			if argv[:2] == ["docker", "exec"] and "/etc/gai.conf" not in argv[-1]:
				return _CP(install_rc, "", "ERROR: unable to select packages" if install_rc else "")
			return _CP(0)

		pkgs = patch.object(shell, "_SANDBOX_PACKAGES", "git curl python3-pip")

		@contextmanager
		def record_status(msg, **kw):
			calls.append(["status-on", msg])
			yield
			calls.append(["status-off"])

		status = patch.object(shell, "maybe_status", side_effect=record_status)
		printed = patch.object(shell.console, "print")
		with patch("subprocess.run", side_effect=fake_run), printed as printed, pkgs, status as status:
			name = shell._ensure_sandbox_container(_ctx(isolated=True))
		installs = [c for c in calls if c[:2] == ["docker", "exec"] and "command -v" not in c[-1]
		            and "/etc/gai.conf" not in c[-1]]
		self.printed = [c[0][0] for c in printed.call_args_list]
		self.statuses = [c[0][0] for c in status.call_args_list]
		warnings = [i.message for i in self.printed if isinstance(i, Warning)]
		return name, calls, installs, warnings

	def test_work_dir_is_made_writable_as_root(self):
		_, calls, _, _ = self._create()
		prep = next(c for c in calls if c[:2] == ["docker", "exec"] and "/etc/gai.conf" in c[-1])
		self.assertEqual(prep[2:4], ["-u", "0"])
		self.assertIn("chmod 1777 /work", prep[-1])

	def test_dead_container_warns_with_the_exec_error(self):
		def fake_run(argv, **kw):
			return _CP(1, "", "Error response from daemon: container abc is not running")

		with patch("subprocess.run", side_effect=fake_run), patch.object(shell.console, "print") as printed:
			shell._install_base_packages("sbx-x")
		self.assertIn("is not running", printed.call_args[0][0].message)

	def test_entrypoint_is_overridden_to_keep_alive(self):
		_, calls, _, _ = self._create()
		run = next(c for c in calls if c[:2] == ["docker", "run"])
		i = run.index("--entrypoint")
		self.assertEqual(run[i + 1], "sleep")
		self.assertEqual(run[-1], "infinity")
		self.assertNotIn("sleep", run[i + 2:])

	def test_container_exiting_after_start_is_an_error(self):
		with self.assertRaises(RuntimeError) as cm:
			self._create(running_after_start=False)
		self.assertIn("exited right after start", str(cm.exception))

	def test_alpine_uses_apk_with_mapped_names_as_root(self):
		_, _, installs, warnings = self._create(pm="apk")
		self.assertEqual(len(installs), 1)
		self.assertEqual(installs[0][2:4], ["-u", "0"])
		self.assertIn("apk add --no-cache -q git curl py3-pip", installs[0][-1])
		self.assertEqual(warnings, [])

	def test_debian_uses_apt_get(self):
		_, _, installs, _ = self._create(pm="apt-get")
		self.assertIn("apt-get -o Acquire::ForceIPv4=true install", installs[0][-1])
		self.assertIn("python3-pip", installs[0][-1])

	def test_dnf_is_supported(self):
		_, _, installs, _ = self._create(pm="dnf")
		self.assertIn("dnf install -y -q git curl python3-pip", installs[0][-1])

	def test_no_package_manager_warns(self):
		name, _, installs, warnings = self._create(pm="")
		self.assertTrue(name)
		self.assertEqual(installs, [])
		self.assertIn("no supported package manager", warnings[-1])

	def test_failed_install_warns_but_sandbox_is_usable(self):
		name, _, _, warnings = self._create(pm="apk", install_rc=1)
		self.assertTrue(name)
		msg = warnings[-1]
		self.assertIn("apk exited 1", msg)
		self.assertIn("unable to select packages", msg)

	def test_missing_image_shows_pull_status(self):
		self._create(image_present=False)
		self.assertIn(f"Pulling image {shell._sandbox_image()} (first run, this can take a minute)", self.statuses[0])
		self.assertIn("ready", self.printed[-1].message)

	def test_status_spans_the_docker_run(self):
		_, calls, _, _ = self._create(image_present=False)
		kinds = [c[0] if c[0].startswith("status") else " ".join(c[:2]) for c in calls]
		i = kinds.index("docker run")
		self.assertEqual((kinds[i - 1], kinds[i + 1]), ("status-on", "status-off"))

	def test_present_image_shows_start_status_only(self):
		self._create(image_present=True)
		self.assertIn("Starting the isolated container", self.statuses[0])
		self.assertFalse(any("Pulling image" in s for s in self.statuses))
		self.assertIn("ready", self.printed[-1].message)

	def test_default_run_has_no_pull_or_mount_flags(self):
		_, calls, _, _ = self._create()
		run = next(c for c in calls if c[:2] == ["docker", "run"])
		self.assertNotIn("--pull", run)
		self.assertNotIn("--mount", run)

	def test_mounts_and_no_pull_policy(self):
		from secator.config import CONFIG
		mounts = ["type=bind,src=/opt/tools,dst=/opt/tools,readonly", "type=volume,src=lists,dst=/lists"]
		config = patch.dict(CONFIG.addons.ai, isolated_container_mounts=mounts, isolated_container_pull="never")
		with config:
			_, calls, _, _ = self._create(image_present=False)
		run = next(c for c in calls if c[:2] == ["docker", "run"])
		self.assertEqual(run[run.index("--pull") + 1], "never")
		self.assertEqual([run[i + 1] for i, arg in enumerate(run) if arg == "--mount"], mounts)
		self.assertLess(run.index("--mount"), run.index("--entrypoint"))
		self.assertNotIn(["docker", "image", "inspect"], [c[:3] for c in calls])  # no pull, nothing to probe
		self.assertIn("Starting the isolated container", self.statuses[0])

	def test_running_container_is_silent(self):
		status = patch.object(shell, "maybe_status")
		printed = patch.object(shell.console, "print")
		with patch("subprocess.run", return_value=_CP(0, "true")), printed as printed, status as status:
			shell._ensure_sandbox_container(_ctx(isolated=True))
		status.assert_not_called()
		printed.assert_not_called()


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestChildInheritsIsolated(unittest.TestCase):
	"""A spawned child force-inherits the parent's `isolated` and can never lower it."""

	def test_child_inherits_parent_isolated(self):
		self.assertTrue(child_run_opts(_ctx(isolated=True))["isolated"])
		self.assertFalse(child_run_opts(_ctx(isolated=False))["isolated"])

	def test_llm_cannot_set_isolated_on_child(self):
		# An `isolated` the model supplied is stripped before it can reach the child run_opts.
		self.assertNotIn("isolated", _sanitize_child_opts({"isolated": False, "ports": "80"}))

	def test_child_cannot_lower_isolated(self):
		# Parent is isolated; the model tries isolated=False. After sanitize + the merge order
		# of a child's run_opts ({**child_run_opts(ctx), **model_opts}), isolation stays True.
		llm_opts = _sanitize_child_opts({"isolated": False})
		run_opts = {**child_run_opts(_ctx(isolated=True)), **llm_opts}
		self.assertTrue(run_opts["isolated"])


@unittest.skipUnless(HAS_AI, "ai addon required")
class TestShellNeverBlocksOnSudo(unittest.TestCase):
	"""AI-issued shell runs with tty=False so a password-requiring sudo fails fast
	(Command._prompt_sudo's non-interactive path) instead of hanging on getpass."""

	def test_run_shell_forces_tty_false(self):
		# tty=False is set for every model-issued command (what makes a sudo command fail fast
		# rather than hang), and the command task is never dangerous, even under a dangerous run.
		_, mock_cmd = _shell("ls -la", _ctx(isolated=False, dangerous=True))
		self.assertIs(mock_cmd.call_args.kwargs.get("tty"), False)
		self.assertIs(mock_cmd.call_args.kwargs.get("dangerous"), False)


if __name__ == '__main__':
	unittest.main()
