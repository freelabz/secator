import os
import unittest
from unittest import mock

from secator.runners import Command
from secator.tasks.command import command


class TestCommandTask(unittest.TestCase):
	"""The generic `command` task runs an arbitrary command line verbatim in shell mode."""

	def test_runs_verbatim_and_captures_stdout(self):
		"""A trivial echo runs through the real Command yielder and reaches SUCCESS with stdout captured."""
		runner = command(command="echo secator-pr3", sync=True, print_line=False, print_item=False)
		runner.run()
		self.assertEqual(runner.status, "SUCCESS")
		self.assertIn("secator-pr3", runner.output)
		self.assertEqual(runner.return_code, 0)

	def test_run_state_flags_exist_when_run_ends_before_start(self):
		"""A run that ends before its process starts (an init error) still exposes the run
		state flags callers read after `run()`: not timed out, not killed, non-zero code."""
		def failing_hook(runner):
			raise RuntimeError('init failed')

		runner = command(
			inputs=["echo never-runs"],
			hooks={command: {'on_init': [failing_hook]}},
			run_opts={"sync": True, "print_line": False, "print_item": False},
		)
		runner.run()
		self.assertEqual(runner.status, "FAILURE")
		self.assertFalse(runner.timed_out)
		self.assertFalse(runner.killed)
		self.assertNotEqual(runner.return_code, 0)

	def test_command_inputs_are_not_persisted_as_targets(self):
		"""The task does not use its targets, so it emits no Target finding for them.
		Other runners keep emitting targets (enable_targets defaults True)."""
		from secator.output_types import Target
		self.assertFalse(command.enable_targets)
		self.assertTrue(Command.enable_targets)  # base default unchanged
		runner = command(["example.com"], command="echo not-a-target", sync=True, print_line=False, print_item=False)
		runner.run()
		self.assertEqual(runner.status, "SUCCESS")
		self.assertFalse(
			[r for r in runner.results if isinstance(r, Target)],
			"command task should not produce Target findings",
		)

	def test_shell_metacharacters_are_interpreted(self):
		"""Shell operators (&&) must be interpreted, not passed as literal echo args.

		Under shell=False the whole string is shlex-split and `&&` becomes a literal echo
		argument, so only the first echo runs and 'world' never appears. This proves the
		task actually runs in shell mode end-to-end.
		"""
		opts = {"sync": True, "print_line": False, "print_item": False}
		runner = command(command="echo hello && echo world", **opts)
		runner.run()
		self.assertEqual(runner.status, "SUCCESS")
		self.assertIn("hello", runner.output)
		self.assertIn("world", runner.output)
		# Under shell=False the whole thing is one echo, so '&&' is echoed literally.
		# Interpreted correctly, '&&' is an operator and never appears in stdout.
		self.assertNotIn("&&", runner.output)
		self.assertTrue(runner.shell)

	def test_bare_single_word_command_runs(self):
		"""A bare single-word command (no space) runs as is."""
		runner = command(command="true", sync=True, print_line=False, print_item=False)
		runner.run()
		self.assertEqual(runner.cmd, "true")
		self.assertEqual(runner.status, "SUCCESS")

	def test_shell_line_is_not_an_input(self):
		"""The shell line is the `command` option: it never lands in the runner's inputs, and the
		positional inputs (targets) are never appended to the command line."""
		runner = command(["example.com", "192.0.2.1"], command="echo hi", sync=True, print_line=False, print_item=False)
		self.assertEqual(runner.cmd, "echo hi")
		self.assertEqual(sorted(runner.inputs), ["192.0.2.1", "example.com"])
		self.assertEqual(runner.toDict()["run_opts"]["command"], "echo hi")
		runner.run()
		self.assertEqual(runner.status, "SUCCESS")
		self.assertEqual(runner.output, "hi")

	def test_no_inputs_runs(self):
		"""Targets are optional: a command with no inputs runs."""
		runner = command(command="echo alone", sync=True, print_line=False, print_item=False)
		self.assertEqual(runner.inputs, [])
		runner.run()
		self.assertEqual(runner.status, "SUCCESS")
		self.assertIn("alone", runner.output)

	def test_no_command_fails(self):
		"""Without a `command` option there is nothing to run: the run fails, it does not run its target."""
		runner = command(["echo from-input"], sync=True, print_line=False, print_item=False)
		self.assertEqual(runner.cmd, "")
		runner.run()
		self.assertEqual(runner.status, "FAILURE")
		self.assertNotIn("from-input", runner.output)
		self.assertFalse(runner.timed_out)

	def test_is_a_command_subclass(self):
		"""Sanity check on the inheritance the rest of the PR relies on."""
		self.assertTrue(issubclass(command, Command))

	def test_env_run_opt_is_honored(self):
		"""A custom `env` run_opt overrides the process env for the subprocess.

		The AI shell handler relies on this to pass a SANITIZED env (LLM key / cloud
		creds stripped) so an AI-run `env`/`printenv` can't leak them. PATH is included
		so /bin/sh can still resolve the shell builtin. Opts are spread as kwargs
		(command takes **run_opts) so `env` actually reaches self.run_opts.
		"""
		custom_env = {'FOO': 'bar', 'PATH': os.environ.get('PATH', '')}
		runner = command(
			command='echo $FOO',
			sync=True, print_line=False, print_item=False, env=custom_env,
		)
		runner.run()
		self.assertEqual(runner.status, 'SUCCESS')
		self.assertIn('bar', runner.output)

	def test_no_env_run_opt_uses_process_env(self):
		"""Control: with no `env` run_opt, the subprocess inherits the process env
		(default behavior unchanged)."""
		with mock.patch.dict(os.environ, {'SECATOR_ENV_PROBE': 'present'}):
			runner = command(
				command='echo $SECATOR_ENV_PROBE',
				sync=True, print_line=False, print_item=False,
			)
			runner.run()
		self.assertEqual(runner.status, 'SUCCESS')
		self.assertIn('present', runner.output)

	def test_empty_env_run_opt_is_honored(self):
		"""An explicit empty `env={}` must be honored (deliberate empty environment),
		NOT silently fall back to the full process env — otherwise a caller asking for a
		locked-down env would leak every process var. Guards the `.get('env', os.environ)`
		(vs truthiness `or os.environ`) semantics.
		"""
		with mock.patch.dict(os.environ, {'ANTHROPIC_API_KEY': 'sk-leakme'}):
			runner = command(
				command='echo "[$ANTHROPIC_API_KEY]"',
				sync=True, print_line=False, print_item=False, env={},
			)
			runner.run()
		self.assertEqual(runner.status, 'SUCCESS')
		# With an empty env the var is unset, so the shell expands it to nothing.
		self.assertNotIn('sk-leakme', runner.output)
		self.assertIn('[]', runner.output)

	def test_env_run_opt_is_not_persisted(self):
		"""The `env` run_opt must be runtime-only, NOT persisted into the runner doc.

		`resolved_opts` -> `toDict()['run_opts']` is written to Mongo by the mongodb driver
		and exposed via the runner-list API. Persisting `env` would write the whole (denylist-
		sanitized) process environment — DB URLs, internal hostnames, etc. that the denylist
		misses — into every AI-shell runner's history, a broader disclosure than the command's
		own output. `resolved_opts` excludes `env` so the subprocess still reads it from
		`run_opts` (command.py) but it never reaches the persisted doc.
		"""
		custom_env = {'FOO': 'bar', 'DATABASE_URL': 'postgres://u:pw@host', 'PATH': os.environ.get('PATH', '')}
		runner = command(command='echo hi', sync=True, print_line=False, print_item=False, env=custom_env)
		persisted_opts = runner.toDict()['run_opts']
		self.assertNotIn('env', persisted_opts)
		# sanity: the runner still holds env at runtime for the subprocess to use
		self.assertEqual(runner.run_opts.get('env'), custom_env)


class TestCommandFromResult(unittest.TestCase):
	"""`command.from_result` imports an already-run command's result into a runner doc,
	without executing anything (the forward-looking seam for importing externally-run
	commands into Secator Cloud).
	"""

	@mock.patch("subprocess.Popen")
	def test_from_result_populates_runner_without_executing(self, mock_popen):
		"""A successful imported result populates output/status and never spawns a subprocess."""
		runner = command.from_result("nmap -p80 x", "PORT 80 open", 0)

		self.assertEqual(runner.output, "PORT 80 open")
		self.assertEqual(runner.status, "SUCCESS")
		mock_popen.assert_not_called()

		data = runner.toDict()
		self.assertEqual(data["cmd"], "nmap -p80 x")
		self.assertEqual(data["run_opts"]["command"], "nmap -p80 x")
		self.assertEqual(data["targets"], [])
		self.assertEqual(data["output"], "PORT 80 open")
		self.assertEqual(data["status"], "SUCCESS")
		self.assertEqual(data["return_code"], 0)

	@mock.patch("subprocess.Popen")
	def test_from_result_bare_command_success(self, mock_popen):
		"""A bare single-word command imports as SUCCESS with its cmd + output intact.

		The passed-in output is a fixed literal so the assertion is deterministic (not
		machine-dependent).
		"""
		runner = command.from_result("whoami", "someoutput", 0)

		self.assertEqual(runner.status, "SUCCESS")
		self.assertEqual(runner.cmd, "whoami")
		self.assertEqual(runner.output, "someoutput")
		mock_popen.assert_not_called()

	@mock.patch("subprocess.Popen")
	def test_from_result_failure_preserves_output_verbatim(self, mock_popen):
		"""A non-zero return code yields FAILURE, and the caller's output is preserved verbatim.

		Regression for the output-corruption bug: the synthetic Error added on the FAILURE
		path must NOT be appended onto self.output (add_result must be called output=False).
		"""
		runner = command.from_result("somecmd", "the real stdout", 1)

		self.assertEqual(runner.status, "FAILURE")
		self.assertEqual(runner.toDict()["status"], "FAILURE")
		# Exact match — no ANSI Error repr appended.
		self.assertEqual(runner.output, "the real stdout")
		self.assertEqual(runner.toDict()["output"], "the real stdout")
		mock_popen.assert_not_called()
