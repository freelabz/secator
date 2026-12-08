# tests/unit/test_ai_actions.py
"""The runner tools of the ai task (run_shell, run_task, run_workflow, run_subagent) and their context."""

import pytest
import base64
import json
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.tools.base import ActionContext, Call, ToolError, clip, result_context
	from secator.ai.tools.pipeline import _run_pool, authorize, dispatch, execute
	from secator.ai.tools import runners, subagent
	from secator.ai.tools.runners import (
		RunTask, _MAX_CHILD_ITERATIONS, _build_hooks_from_context, _sanitize_child_opts, child_context,
		child_run_opts, resolves_to_ai_task)
	from secator.ai.tools.shell import (
		_HEAD_LINES, _MAX_OUTPUT_CHARS, _STORED_CHARS, _TAIL_LINES, is_probe, _missing_help, _plain, _save_output,
		_sandbox_image, _side_run, _stored, _timeout, _usage_help, _view)
	from secator.ai.tools.shell import _capture
	from secator.ai.tools.subagent import _MAX_SUBAGENTS_PER_TURN, _evidence, build_subagent_prompt
	from secator.ai.encryption import SensitiveDataEncryptor, _decrypt_dict
	from secator.ai.agent import Budget
	from secator.ai.interactivity import Answer, Frontend
	from secator.config import CONFIG
	from secator.runners import Task
	from secator.output_types import Ai, Error, Info, Warning, Vulnerability


def _run(tool, args, ctx, id=""):
	"""Items of one call run outside a batch: its preflight, then the tool."""
	return list(dispatch(Call(tool, args, id=id), ctx))


def _drain(generator):
	"""What a generator returns, and the items it yielded on the way."""
	items = []
	while True:
		try:
			items.append(next(generator))
		except StopIteration as stop:
			return stop.value, items


@contextmanager
def _children(items=(), hooks=None):
	"""Replace the class child tasks are built from; yields it. Each child built yields ``items``.

	``hooks`` is what the rebuild of the driver hooks gives (an exception: it fails).
	"""
	child = MagicMock(reports_folder=None)
	child.__iter__.side_effect = lambda: iter(items)
	task_cls = MagicMock(return_value=child, **{"get_task_class.side_effect": Task.get_task_class})
	build = MagicMock(side_effect=hooks) if isinstance(hooks, Exception) else MagicMock(return_value=hooks or {})
	with patch.object(runners, 'Task', task_cls), patch.object(runners, '_build_hooks_from_context', build):
		with patch.object(subagent, '_evidence', return_value=""):
			yield task_cls


def _config(section, **values):
	"""Patch of config values for the test; never saved to disk."""
	return patch.dict(section, values)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSandboxImage(unittest.TestCase):
	"""The --isolated sandbox image is configurable via addons.ai.isolated_container_image,
	with {version} replaced by the running secator version (default freelabz/secator:<version>-lite,
	the release-published lite tag)."""

	_DEFAULT = 'freelabz/secator:{version}-lite'

	def test_default_resolves_secator_lite_tag_with_version(self):
		from secator.definitions import VERSION
		with _config(CONFIG.addons.ai, isolated_container_image=self._DEFAULT):
			self.assertEqual(_sandbox_image(), f'freelabz/secator:{VERSION}-lite')

	def test_custom_image_override_without_version_token(self):
		with _config(CONFIG.addons.ai, isolated_container_image='kalilinux/kali-rolling'):
			self.assertEqual(_sandbox_image(), 'kalilinux/kali-rolling')

	def test_legacy_env_var_honored_only_when_config_is_default(self):
		from secator.definitions import VERSION
		# legacy env used when config is still the default
		with _config(CONFIG.addons.ai, isolated_container_image=self._DEFAULT):
			with patch.dict('os.environ', {'SECATOR_AI_SANDBOX_IMAGE': 'myorg/custom:{version}'}):
				self.assertEqual(_sandbox_image(), f'myorg/custom:{VERSION}')
		# explicit config takes precedence over the legacy env
		with _config(CONFIG.addons.ai, isolated_container_image='myorg/explicit:latest'):
			with patch.dict('os.environ', {'SECATOR_AI_SANDBOX_IMAGE': 'myorg/legacy:x'}):
				self.assertEqual(_sandbox_image(), 'myorg/explicit:latest')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class _Revealing:
	"""Stands in for an encryptor: a placeholder reads back as the value it stands for."""

	def decrypt(self, text):
		return text.replace('[HOST:1]', 'example.com')


class TestDecryptDict(unittest.TestCase):
	"""_decrypt_dict decrypts every string of the arguments of a call."""

	def test_decrypt_string_values(self):
		result = _decrypt_dict({'host': '[HOST:1]', 'port': '443'}, _Revealing())
		self.assertEqual(result, {'host': 'example.com', 'port': '443'})

	def test_decrypt_nested_dict(self):
		result = _decrypt_dict({'outer': {'inner': 'http://[HOST:1]/'}}, _Revealing())
		self.assertEqual(result, {'outer': {'inner': 'http://example.com/'}})

	def test_decrypt_non_dict_returned_unchanged(self):
		"""A non-dict (a stringified argument) is returned as is, never decrypted."""
		encryptor = MagicMock()
		self.assertEqual(_decrypt_dict('{"_type": "url"}', encryptor), '{"_type": "url"}')
		self.assertEqual(_decrypt_dict(['a', 'b'], encryptor), ['a', 'b'])
		encryptor.decrypt.assert_not_called()

	def test_decrypt_list_values(self):
		result = _decrypt_dict({'hosts': ['[HOST:1]', 'b.com']}, _Revealing())
		self.assertEqual(result, {'hosts': ['example.com', 'b.com']})

	def test_decrypt_mixed_list(self):
		result = _decrypt_dict({'items': ['[HOST:1]', 42, {'key': '[HOST:1]'}]}, _Revealing())
		self.assertEqual(result, {'items': ['example.com', 42, {'key': 'example.com'}]})

	def test_decrypt_non_string_values(self):
		values = {'count': 5, 'active': True, 'score': 3.14, 'nothing': None}
		self.assertEqual(_decrypt_dict(dict(values), _Revealing()), values)

	def test_decrypt_keys(self):
		result = _decrypt_dict({'headers': {'[HOST:1]': 'x'}, '[HOST:1]': {'[HOST:1]': '[HOST:1]'}}, _Revealing())
		self.assertEqual(result, {'headers': {'example.com': 'x'}, 'example.com': {'example.com': 'example.com'}})

	def test_decrypt_nested_lists_and_tuples(self):
		args = {
			'matrix': [['[HOST:1]', 1], [{'deep': ['[HOST:1]']}]],
			'pair': ('[HOST:1]', 80, ['[HOST:1]']),
		}
		result = _decrypt_dict(args, _Revealing())
		self.assertEqual(result, {
			'matrix': [['example.com', 1], [{'deep': ['example.com']}]],
			'pair': ('example.com', 80, ['example.com']),
		})
		self.assertIsInstance(result['pair'], tuple)
		self.assertEqual(args['matrix'][0][0], '[HOST:1]')  # the arguments passed in are left as they were

	@pytest.mark.shell_parser
	def test_arguments_are_decrypted_before_the_tool_runs(self):
		"""A placeholder the model wrote in an argument reaches the tool as its value."""
		encryptor = SensitiveDataEncryptor()
		command = encryptor.encrypt("echo host.example.com")
		self.assertNotIn("host.example.com", command)
		tool_call = SimpleNamespace(id="call_1", function=SimpleNamespace(
			name="run_shell", arguments=json.dumps({"command": command, "description": "Print the host"})))
		ctx = ActionContext(targets=['t.com'], model='m', encryptor=encryptor, tools={'run_shell'})
		_, items = _drain(execute([tool_call], ctx))
		shell = next(i for i in items if isinstance(i, Ai) and i.ai_type == 'shell')
		self.assertEqual(shell.content, "echo host.example.com")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunPool(unittest.TestCase):
	"""Several calls of one batch run in parallel."""

	def test_cards_stream_before_completion(self):
		"""Under a TUI each call's items come as produced: every runner card shows up front,
		not one at a time as each call completes."""
		import time
		from secator.output_types import Port
		from secator.rich import set_tui

		def fake_run(self, call, ctx):
			yield Ai(content=call['name'], ai_type='task')
			time.sleep(call['opts']['delay'])
			yield Port(port=80, host=call['name'], ip='1.2.3.4', state='open', _source=call['name'])

		# slow finishes last; its card must still appear before the fast task's finding
		calls = [Call("run_task", {'name': name, 'targets': ['t'], 'opts': {'delay': delay}})
		         for name, delay in (('slow', 0.25), ('fast', 0.01))]
		ctx = ActionContext(targets=['t'], model='m', max_workers=4)
		order = []
		with patch.object(RunTask, 'run', fake_run):
			set_tui(object())
			try:
				for _, item in _run_pool(calls, ctx):
					order.append(('card', item.content) if isinstance(item, Ai) else ('finding', item.host))
			finally:
				set_tui(None)
		cards = [o for o in order if o[0] == 'card']
		self.assertEqual(sorted(c[1] for c in cards), ['fast', 'slow'])
		slow_finding_pos = order.index(('finding', 'slow'))
		self.assertTrue(all(order.index(c) < slow_finding_pos for c in cards),
		                f"a card streamed only after slow completed: {order}")

	def test_runs_every_call(self):
		ctx = ActionContext(targets=["t.com"], model="m", dry_run=True, max_workers=3)
		calls = [Call("run_shell", {"command": f"echo {name}"}) for name in "abc"]
		results = list(_run_pool(calls, ctx))
		self.assertEqual([call for call, _ in results], calls)
		self.assertTrue(all(isinstance(item, Info) and 'DRY RUN' in item.message for _, item in results))

	def test_label_tolerates_stringified_opts(self):
		"""A str `opts` (the model stringified it) must not crash the label of a batch row."""
		call = Call("run_task", {"name": "nmap", "targets": ["10.0.0.1"], "opts": '{"session_name": "x"}'})
		self.assertEqual(RunTask().label(call), "nmap on 10.0.0.1")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestStop(unittest.TestCase):
	"""The stop tool: the single end-of-turn signal."""

	def setUp(self):
		self.ctx = ActionContext(targets=['t.com'], model='m')

	def test_stop_with_reason(self):
		results = _run("stop", {'reason': 'All scanned'}, self.ctx)

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Ai)
		self.assertEqual(results[0].ai_type, 'stopped')
		self.assertEqual(results[0].content, 'All scanned')
		self.assertEqual(results[0].extra_data['choices'], [])
		self.assertEqual(results[0].extra_data['multiple'], False)

	def test_stop_default_reason(self):
		results = _run("stop", {}, self.ctx)

		self.assertEqual(results[0].content, 'completed')
		self.assertEqual(results[0].extra_data['choices'], [])

	def test_stop_with_choices(self):
		results = _run("stop", {
			'reason': 'What next?', 'choices': ['Scan deeper', 'Try SQL injection'], 'multiple': True}, self.ctx)

		self.assertEqual(len(results), 1)
		self.assertEqual(results[0].ai_type, 'stopped')
		self.assertEqual(results[0].content, 'What next?')
		self.assertEqual(results[0].extra_data['choices'], ['Scan deeper', 'Try SQL injection'])
		self.assertEqual(results[0].extra_data['multiple'], True)
		# Choices must also land on the top-level `choices` field (what a front end reads),
		# not only in extra_data — otherwise the stored stopped doc renders no buttons.
		self.assertEqual(results[0].choices, ['Scan deeper', 'Try SQL injection'])
		self.assertEqual(results[0].multiple, True)


def _command(output=''):
	"""A stand-in for the built `command` task."""
	return MagicMock(output=output, timed_out=False, return_code=0)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunShell(unittest.TestCase):

	def test_shell_dry_run(self):
		ctx = ActionContext(targets=['t.com'], model='m', dry_run=True)
		results = _run("run_shell", {'command': 'whoami'}, ctx)

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Info)
		self.assertIn('DRY RUN', results[0].message)
		self.assertIn('whoami', results[0].message)

	def test_shell_execution(self):
		"""The real `command` task runs (no driver: nothing is stored) and its stdout comes back."""
		ctx = ActionContext(targets=['t.com'], model='m')

		results = _run("run_shell", {'command': 'echo hello'}, ctx)

		self.assertEqual(len(results), 2)
		# First: the command being run
		self.assertIsInstance(results[0], Ai)
		self.assertEqual(results[0].ai_type, 'shell')
		self.assertEqual(results[0].content, 'echo hello')
		# Second: the output
		self.assertIsInstance(results[1], Ai)
		self.assertEqual(results[1].ai_type, 'shell_output')
		self.assertIn('hello', results[1].content)

	@patch('secator.tasks.command.command')
	def test_shell_dispatches_command_task_with_parent_context(self, mock_task_cls):
		"""The shell command must run as a `command` task carrying the parent's context
		(notably `session_id`), so it persists nested under the conversation."""
		fake_runner = mock_task_cls.return_value = _command('hello')

		ctx = ActionContext(targets=['t.com'], model='m', session_id='sess-123')
		results = _run("run_shell", {'command': 'echo hello'}, ctx)

		# CommandTask constructed with the raw command line as its sole input (first
		# positional arg, since the concrete class is instantiated directly).
		call_args = mock_task_cls.call_args
		self.assertEqual(call_args[0][0], ['echo hello'])
		captured_context = call_args[1]['context']
		self.assertEqual(captured_context.get('session_id'), 'sess-123')

		fake_runner.run.assert_called_once()
		# No timeout arg -> the configured per-command default (security.shell_default_timeout).
		self.assertEqual(fake_runner.max_timeout, CONFIG.security.shell_default_timeout)

		self.assertEqual(results[0].ai_type, 'shell')
		self.assertEqual(results[0].extra_data.get('runner_type'), 'task')
		# The command's run is keyed on its own task_id, which both items name.
		self.assertTrue(captured_context.get('task_id'))
		self.assertNotIn('task_chunk_id', captured_context)
		self.assertEqual(results[0].extra_data.get('runner_id'), captured_context['task_id'])
		self.assertEqual(results[-1].extra_data.get('runner_id'), captured_context['task_id'])
		self.assertEqual(results[-1].ai_type, 'shell_output')
		self.assertIn('hello', results[-1].content)
		# The run can stop it by that id.
		self.assertIs(ctx.spawned_runners[captured_context['task_id']], fake_runner)

	@patch('secator.tasks.command.command')
	def test_shell_passes_sanitized_env(self, mock_task_cls):
		"""SECURITY: the sanitized process env is passed via the `env` run_opt so a
		model-run `env`/`printenv` can't dump the LLM key / cloud creds into its output."""
		import os as _os
		mock_task_cls.return_value = _command()

		with patch.dict(_os.environ, {'ANTHROPIC_API_KEY': 'sk-secret', 'HOME': '/home/x'}):
			ctx = ActionContext(targets=['t.com'], model='m')
			_run("run_shell", {'command': 'env'}, ctx)

		# run_opts are spread as kwargs (command takes **run_opts), so `env` is a
		# top-level kwarg, not nested under a `run_opts` kwarg.
		passed_env = mock_task_cls.call_args[1]['env']
		self.assertNotIn('ANTHROPIC_API_KEY', passed_env)
		# a benign var still passes through so the command can actually run
		self.assertEqual(passed_env.get('HOME'), '/home/x')

	def test_shell_extracts_task_hooks_and_they_fire(self):
		"""The rebuilt driver hooks are CLASS-keyed ({Task: {on_end: [...]}, ...}). The `command`
		task is built directly, without the Task wrapper that would pick the Task sub-dict, so
		run_shell picks it itself — otherwise no hook resolves and the command runs SUCCESS but
		is never stored. Asserts the hook fired during the real run."""
		fired = []

		def sentinel(runner):
			fired.append(runner)
			return runner  # on_end convention: return the runner

		ctx = ActionContext(targets=['t.com'], model='m')
		with patch.object(runners, '_build_hooks_from_context', return_value={Task: {'on_end': [sentinel]}}):
			results = _run("run_shell", {'command': 'echo hi'}, ctx)

		self.assertTrue(fired, "on_end hook did not fire — Task sub-dict was not extracted")
		self.assertEqual(results[-1].ai_type, 'shell_output')
		self.assertIn('hi', results[-1].content)

	def test_shell_no_output(self):
		ctx = ActionContext(targets=['t.com'], model='m')

		results = _run("run_shell", {'command': 'true'}, ctx)

		self.assertEqual(results[1].content, '(no output, exit 0)')

	@patch('secator.tasks.command.command')
	def test_shell_exception(self, mock_task_cls):
		mock_task_cls.side_effect = Exception('Command timed out')
		ctx = ActionContext(targets=['t.com'], model='m')

		results = _run("run_shell", {'command': 'slow'}, ctx)

		# Only the Error (the shell item comes after the construction, which fails here).
		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Error)
		self.assertIn('failed', results[0].message)

	@patch('secator.tasks.command.command')
	def test_shell_output_capped_when_over_limit(self, mock_task_cls):
		big = "HEAD_LINE\n" + ("x" * (_MAX_OUTPUT_CHARS * 3)) + "\nTAIL_LINE"
		mock_task_cls.return_value = _command(big)
		ctx = ActionContext(targets=['t.com'], model='m')

		results = _run("run_shell", {'command': 'dump'}, ctx)

		content = results[1].content
		self.assertLess(len(content), len(big))
		# body is bounded by the cap (plus the marker and status lines)
		self.assertLessEqual(len(content), _MAX_OUTPUT_CHARS + 200)
		self.assertIn('truncated', content)
		# head + tail preserved so the model sees the start AND the final lines
		self.assertIn('HEAD_LINE', content)
		self.assertIn('TAIL_LINE', content)

	def test_shell_output_short_passes_through_unchanged(self):
		# The `command` runner rstrips its captured output, so a trailing newline is not expected.
		ctx = ActionContext(targets=['t.com'], model='m')

		results = _run("run_shell", {'command': 'echo root'}, ctx)

		self.assertEqual(results[1].content, 'root\n[exit 0 | 1 line]')
		self.assertNotIn('truncated', results[1].content)

	def test_shell_output_names_the_failing_exit_code(self):
		ctx = ActionContext(targets=['t.com'], model='m')

		results = _run("run_shell", {'command': 'echo oops; exit 3'}, ctx)

		self.assertTrue(results[1].content.startswith('oops'))
		self.assertRegex(results[1].content, r'\n\[exit 3 \| \d+ lines?\]$')

	@patch('secator.tasks.command.command')
	def test_long_output_is_saved_scrubbed_and_named(self, mock_task_cls):
		"""The full output goes to the run's .outputs/shell/<n>.log, secrets removed first; the result names it."""
		import os as _os
		import tempfile
		big = "\n".join(f"line {i} key=sk-abcdef123456" for i in range(500))
		mock_task_cls.return_value = _command(big)
		with tempfile.TemporaryDirectory() as folder, patch.dict(_os.environ, {'ANTHROPIC_API_KEY': 'sk-abcdef123456'}):
			ctx = ActionContext(targets=['t.com'], model='m')
			ctx.workspace = folder
			results = _run("run_shell", {'command': 'dump'}, ctx)
			content, runner_id = results[1].content, results[1].extra_data['runner_id']
			path = f"{folder}/.outputs/shell/1.log"
			saved = open(path).read()
		self.assertNotIn('sk-abcdef123456', saved)
		self.assertEqual(saved.count('[REDACTED]'), 500)
		self.assertNotIn('sk-abcdef123456', content)
		self.assertTrue(content.startswith(
			f"[exit 0 | 500 lines | 12 KB | full output: {path} (grep it) or "
			f"get_runner(runner_id='{runner_id}', output_grep='...') if the file is gone]\nline 0 "))

	@patch('secator.tasks.command.command')
	def test_runner_record_keeps_the_scrubbed_capped_output(self, mock_task_cls):
		"""A hook run before the drivers store the runner on its end swaps the raw output for the kept one."""
		import os as _os
		raw = "\x1b[1mtoken=sk-abcdef123456\x1b[0m\n" + "y\n" * (_STORED_CHARS // 2)
		task = mock_task_cls.return_value = _command(raw)

		def run():
			for hook in mock_task_cls.call_args.kwargs['hooks']['on_end']:
				hook(task)
		task.run.side_effect = run
		with patch.dict(_os.environ, {'ANTHROPIC_API_KEY': 'sk-abcdef123456'}):
			content = _run("run_shell", {'command': 'dump'}, ActionContext(targets=['t.com'], model='m'))[1].content
		self.assertNotIn('sk-abcdef123456', task.output)
		self.assertNotIn('\x1b', task.output)
		self.assertLessEqual(len(task.output), _STORED_CHARS + 100)
		self.assertIn('line breaks omitted: only the first and last 500,000 characters are kept', task.output)
		self.assertTrue(content.startswith(f'[exit 0 | {_STORED_CHARS // 2 + 1:,} lines'))  # counted on all of it

	def test_clip_short_text_unchanged(self):
		self.assertEqual(clip('short', 100), 'short')

	def test_clip_keeps_head_and_tail(self):
		text = 'START' + ('m' * 500) + 'END'
		out = clip(text, 100)
		self.assertLessEqual(len(out), 100 + 40)
		self.assertTrue(out.startswith('START'))
		self.assertTrue(out.endswith('END'))
		self.assertIn('truncated', out)

	def test_secret_read_is_refused_before_anything_runs(self):
		ctx = ActionContext(targets=['t.com'], model='m', dangerous=True)
		with patch('secator.tasks.command.command') as mock_task_cls:
			results = _run("run_shell", {'command': 'cat ~/.secator/config.yml'}, ctx, id='call_1')
		mock_task_cls.assert_not_called()
		self.assertEqual([r.ai_type for r in results], ['shell', 'shell_output'])
		self.assertTrue(results[1].content.startswith('[denied] '))
		self.assertEqual(results[1]._context['tool_call_id'], 'call_1')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellView(unittest.TestCase):
	"""What the model reads of a shell output: the output, or its head and tail, and a status line."""

	def test_empty_output_names_the_exit_code(self):
		self.assertEqual(_view('', 'exit 0'), '(no output, exit 0)')
		self.assertEqual(_view('  \n', 'exit 2'), '(no output, exit 2)')

	def test_short_output_gets_a_short_status_line(self):
		save = MagicMock(return_value='/x/1.log')
		self.assertEqual(_view('a\nb', 'exit 1', save), 'a\nb\n[exit 1 | 2 lines]')
		save.assert_not_called()

	def test_long_output_keeps_head_and_tail_lines(self):
		lines = [f'l{i}' for i in range(1000)]
		out = _view('\n'.join(lines), 'exit 0', lambda: '/r/.outputs/shell/7.log')
		shown = out.split('\n')
		self.assertEqual(shown[0], '[exit 0 | 1,000 lines | 5 KB | full output: /r/.outputs/shell/7.log, grep it]')
		self.assertEqual(shown[1:_HEAD_LINES + 1], lines[:_HEAD_LINES])
		self.assertEqual(shown[_HEAD_LINES + 1], f'...({1000 - _HEAD_LINES - _TAIL_LINES:,} lines omitted)...')
		self.assertEqual(shown[_HEAD_LINES + 2:], lines[-_TAIL_LINES:])

	def test_status_line_names_the_runner_when_given(self):
		text = '\n'.join(f'l{i}' for i in range(1000))
		again = "get_runner(runner_id='r1', output_grep='...')"
		self.assertIn(f"full output: /x.log (grep it) or {again} if the file is gone]",
		              _view(text, 'exit 0', lambda: '/x.log', 'r1').split('\n')[0])
		self.assertTrue(_view(text, 'exit 0', runner_id='r1').split('\n')[0].endswith(f'| full output: {again}]'))
		self.assertEqual(_view('ok', 'exit 0', runner_id='r1'), 'ok\n[exit 0 | 1 line]')

	def test_stored_output_keeps_head_and_tail_under_the_cap(self):
		self.assertEqual(_stored('a\nb'), 'a\nb')
		half = _STORED_CHARS // 2
		for text in ('\n'.join(f'{i:07d}' for i in range(300_000)), 'z' * (3 * half)):  # many lines, or a single one
			with self.subTest(lines=text.count('\n')):
				kept = _stored(text)
				head, marker, tail = kept.split('\n...(')[0], kept.split('...(')[1].split(')...')[0], kept.split(')...\n')[1]
				self.assertEqual((head, tail), (text[:half], text[-half:]))
				self.assertTrue(marker.startswith(f"{len(text) - 2 * half:,} characters, {text[half:-half].count(chr(10)):,} "))

	def test_long_lines_stay_under_the_char_cap(self):
		out = _view('\n'.join('y' * 500 for _ in range(30)), 'exit 0')
		self.assertLessEqual(len(out), _MAX_OUTPUT_CHARS + 120)
		self.assertIn('truncated', out)
		self.assertTrue(out.split('\n')[0].endswith('| full output not saved]'))

	def test_saved_file_survives_a_cut_to_the_token_budget(self):
		from secator.ai.history import truncate_to_tokens
		from secator.ai.prompts import format_tool_result
		for path, where in (('/r/.outputs/shell/7.log', 'full output: /r/.outputs/shell/7.log'), ('', 'not saved')):
			with self.subTest(path=path):
				out = _view('\n'.join(f'line {i} ' + 'z' * 40 for i in range(500)), 'exit 0', lambda: path)
				text = format_tool_result('run_shell', 'success', 1, [{'content': out}])
				self.assertIn(where, truncate_to_tokens(text, 100, 'gpt-4o'))

	def test_plain_drops_ansi_and_progress_redraws(self):
		self.assertEqual(_plain('\x1b[32mok\x1b[0m\n 10%\r 50%\r100%\r\nend\r\n'), 'ok\n100%\nend\n')
		link = '\x1b]8;;https://x/doc\x1b\\\x1b[1m--color\x1b[0m\x1b]8;;\x1b\\'
		self.assertEqual(_plain(f'{link} x\x1b]0;title\x07'), '--color x')

	def test_saved_outputs_are_numbered(self):
		import tempfile
		with tempfile.TemporaryDirectory() as folder:
			ctx = SimpleNamespace(workspace=folder)
			first, second = _save_output(ctx, 'a'), _save_output(ctx, 'b')
			self.assertEqual((first, second), (f'{folder}/.outputs/shell/1.log', f'{folder}/.outputs/shell/2.log'))
			self.assertEqual(open(second).read(), 'b')
		self.assertEqual(_save_output(SimpleNamespace(), 'a'), '')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellProbes(unittest.TestCase):
	"""Read-only checks marked `probe` run without a chat item; only the shapes the harness allows qualify."""

	PROBES = (
		'nuclei -h', 'ffuf --version', 'httpx -version', 'ssh -V', 'tool help', 'git log --help', 'secator x nuclei --help',
		"nuclei -h 2>&1 | grep -iE -- '-(j|json|o)' | head -n 10", "nuclei -h | grep -E 'json$'", 'nuclei -h | tail -5',
		'nuclei -h | grep -m 3 -e json -e out', 'man -P cat curl', 'command -v rg jq', 'type nmap', 'which go python3',
		'sh -n x.sh', 'bash -n a.sh b.sh', 'python3 -m py_compile exploit.py', 'python3 --version',
		'python3.12 --version', 'nuclei -h | head -n 10', 'nuclei -h | head -c200', 'nuclei -h | grep -ie json',
		'nuclei -h | grep -m 3 json', 'nuclei -h | grep --regexp=json', 'nuclei -h | grep --ignore-case json',
	)
	NOT_PROBES = (
		'', 'nuclei -h; id', 'nuclei -h && curl x', 'nuclei -h || id', 'nuclei -h & id', 'nuclei -h > out.txt',
		'nuclei -h 2> err', 'nuclei -h < in', 'echo `id`', 'which $(id)', 'nuclei -h | tee out', 'nuclei -h | sh',
		'nuclei -u x -json', 'nuclei -h -u x -silent', 'python3 help', 'python3 x.py --help', 'bash x.sh', 'bash -n -c id',
		'sh -n', './tool -h', '/tmp/x --help', 'nuclei -h | grep -r json /', 'nuclei -h | grep json /etc/passwd',
		'nuclei -h | grep -f patterns', 'nuclei -h | head /etc/shadow', 'command id', 'man curl', 'shutdown -h',
		'which $HOME', 'nuclei -h | grep "$(id)"', "nuclei -h | grep 'unterminated", 'nuclei -h\nid', 'curl --help x',
		'python3.12 exploit.py --help', 'python3.12 help', 'nuclei -h | head -n 10 123', 'nuclei -h | tail -5 f',
		'nuclei -h | grep -e json /etc/passwd', 'nuclei -h | grep -m 3 json /etc/passwd', 'nuclei -h | grep',
		'nuclei -h | head -n *', 'sh -n *.sh', 'nuclei -h | grep x?', 'bash -n ~/x.sh',
		# GNU tools take a prefix of a long option: `--reg=` is `--regexp=`, which leaves the file as the operand
		'nuclei -h | grep --reg=. /etc/passwd', 'nuclei -h | head --li=1 /etc/passwd',
	)

	def test_allowlist_accepts_read_only_shapes(self):
		for command in self.PROBES:
			with self.subTest(command=command):
				self.assertTrue(is_probe(command))

	def test_allowlist_rejects_anything_else(self):
		for command in self.NOT_PROBES:
			with self.subTest(command=command):
				self.assertFalse(is_probe(command))

	def _execute(self, command, probe=True):
		tool_call = SimpleNamespace(id="call_1", function=SimpleNamespace(name="run_shell", arguments=json.dumps(
			{"command": command, "description": "Check the tool", "probe": probe})))
		ctx = ActionContext(targets=['t.com'], model='m', tools={'run_shell'}, dangerous=True)
		outcome, items = _drain(execute([tool_call], ctx))
		return outcome, items, ctx

	def test_probe_makes_no_chat_item_but_reaches_the_model(self):
		with patch('secator.ai.tools.shell.debug') as log:
			outcome, items, ctx = self._execute('python3 --version')
		self.assertEqual([i.ai_type for i in items if isinstance(i, Ai)], ['tool_result'])
		self.assertIn('Python 3', outcome.results[0].content)
		self.assertIn('[exit 0 | 1 line]', outcome.results[0].content)
		self.assertTrue(items[-1].message['content'])  # the result stays in the conversation history
		log.assert_called_once()
		self.assertIn('probe', log.call_args[0][0])

	@patch('secator.tasks.command.command')
	def test_probe_builds_no_runner(self, mock_task_cls):
		"""No runner, so no driver (not even the default store) records the probe."""
		outcome, _, ctx = self._execute('python3 --version')
		mock_task_cls.assert_not_called()
		self.assertEqual(ctx.spawned_runners, {})
		self.assertIn('Python 3', outcome.results[0].content)

	def test_sandboxed_probe_is_killed_inside_the_sandbox_and_always_bounded(self):
		import base64
		tool_call = SimpleNamespace(id="call_1", function=SimpleNamespace(name="run_shell", arguments=json.dumps(
			{"command": "nuclei -version", "description": "Check the tool", "probe": True})))
		ctx = ActionContext(targets=['t.com'], model='m', tools={'run_shell'}, dangerous=True)
		ctx.isolated = True
		shell = 'secator.ai.tools.shell'
		with patch(f'{shell}._ensure_sandbox_container', return_value='box'), \
			patch(f'{shell}._sandbox_container_name', return_value='box'), patch(f'{shell}._timeout', return_value=-1), \
			patch(f'{shell}._capture', return_value=('v3', 0, False)) as capture:
			_drain(execute([tool_call], ctx))
		host_command, timeout = capture.call_args[0]
		self.assertEqual(timeout, 30)
		inner = base64.b64decode(host_command.split("echo ")[1].split(" |")[0]).decode()
		self.assertEqual(inner, "timeout -s KILL 30 sh -c 'nuclei -version'")

	def test_ineligible_probe_runs_as_a_normal_command(self):
		_, items, _ = self._execute('echo hi; echo there')
		self.assertEqual([i.ai_type for i in items if isinstance(i, Ai)], ['shell', 'shell_output', 'tool_result'])

	def test_probe_flag_is_in_the_schema(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS['run_shell']['function']['parameters']['properties']
		self.assertEqual(props['probe']['type'], 'boolean')


_NUCLEI_HELP = """Usage:
  nuclei [flags]

Flags:
   -u, -target string[]  target URLs/hosts to scan
   -j, -jsonl            write output in JSONL(ines) format
   -o, -output string    output file to write found issues/vulnerabilities
   -silent               display findings only
   -colour-mode string   colour the output
                         (auto, always or never)
OUTPUT:
   -stats                display statistics
"""


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellFailureHelp(unittest.TestCase):
	"""A usage error gets the help lines of the refused option; a missing command gets close names."""

	def _ctx(self):
		"""A run whose rules allow everything: the help checks are not what these tests are about."""
		return ActionContext(targets=['t.com'], model='m', dangerous=True)

	def test_help_runs_only_when_the_rules_allow_it(self):
		ctx = ActionContext(targets=['t.com'], model='m')
		for decision, calls in (('deny', 0), ('ask', 0), ('allow', 1)):
			with self.subTest(decision=decision), \
					patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP) as side, \
					patch.object(ctx.permission_engine, 'check_action', return_value=SimpleNamespace(decision=decision)):
				out = _usage_help(ctx, 'nuclei -json', 'flag provided but not defined: -json')
				self.assertEqual(side.call_count, calls)
				self.assertEqual(bool(out), bool(calls))

	def test_unknown_flag_gets_its_help_lines(self):
		with patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP) as side:
			out = _usage_help(self._ctx(), 'nuclei -u https://t -json', 'flag provided but not defined: -json')
		side.assert_called_once_with(unittest.mock.ANY, 'nuclei --help')
		self.assertEqual(out, '\n[help for the failing flag, from nuclei --help]\n'
		                      '   -j, -jsonl            write output in JSONL(ines) format')

	def test_error_formats_and_wrappers(self):
		cases = (
			('timeout 5 ffuf -u x --colour', "ffuf: unrecognized option '--colour'", 'ffuf'),
			('X=1 tool --frmt json', 'Error: unknown flag: --frmt', 'tool'),
			('tool -z', "tool: invalid option -- 'z'", 'tool'),
			('tool --nope', 'Error: No such option: --nope', 'tool'),
			('tool --a --nope', 'error: unrecognized arguments: --nope', 'tool'),
		)
		for command, error, binary in cases:
			with self.subTest(error=error), patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP) as side:
				out = _usage_help(self._ctx(), command, f'some output\n{error}\nmore')
				self.assertEqual(side.call_args[0][1], f'{binary} --help')
				self.assertIn(f'{binary} --help', out)

	def test_falls_back_to_short_help(self):
		with patch('secator.ai.tools.shell._side_run', side_effect=['', _NUCLEI_HELP]) as side:
			out = _usage_help(self._ctx(), 'nuclei -outptu x', 'flag provided but not defined: -outptu')
		self.assertEqual(side.call_args[0][1], 'nuclei -h')
		self.assertIn('-o, -output string', out)  # the closest option name

	def test_wrapped_description_comes_with_its_option(self):
		with patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP):
			out = _usage_help(self._ctx(), 'nuclei -colour', 'flag provided but not defined: -colour')
		self.assertTrue(out.endswith('colour the output\n                         (auto, always or never)'))
		with patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP):
			out = _usage_help(self._ctx(), 'nuclei -silen', 'flag provided but not defined: -silen')
		self.assertTrue(out.endswith('display findings only'))

	def test_short_flag_is_not_matched_inside_other_names(self):
		with patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP):
			out = _usage_help(self._ctx(), 'nuclei -t x', 'flag provided but not defined: -t')
		self.assertEqual(out, '\n[nuclei --help lists no option like -t]')

	def test_option_absent_from_help_says_so(self):
		with patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP):
			out = _usage_help(self._ctx(), 'nuclei -zzz', 'flag provided but not defined: -zzz')
		self.assertEqual(out, '\n[nuclei --help lists no option like -zzz]')

	def test_other_failures_get_nothing(self):
		with patch('secator.ai.tools.shell._side_run') as side:
			self.assertEqual(_usage_help(self._ctx(), 'curl https://t', 'curl: (6) Could not resolve host'), '')
			self.assertEqual(_usage_help(self._ctx(), 'python3 x.py --bad', 'unrecognized arguments: --bad'), '')
			self.assertEqual(_usage_help(self._ctx(), 'python3.12 x.py --bad', 'unrecognized arguments: --bad'), '')
			# the harness could reach another binary than the one that failed
			for command in ('cd /opt/t && ./tool --bad', '/opt/t/tool --bad', 'cd /opt/t && tool --bad',
			                'PATH=/opt/t tool --bad'):
				self.assertEqual(_usage_help(self._ctx(), command, 'unknown option: --bad'), '')
			# a full parse keeps a command-local PATH out of the command's words
			ctx = self._ctx()
			with patch.object(type(ctx.permission_engine), 'parsed', return_value=SimpleNamespace(commands=[['tool', '--bad']])):
				self.assertEqual(_usage_help(ctx, 'PATH=/opt/t tool --bad', 'unknown option: --bad'), '')
			# several commands hold the flag: which one failed is unknown
			self.assertEqual(_usage_help(self._ctx(), 'ls --colr && grep --colr x', 'unrecognized option --colr'), '')
		side.assert_not_called()

	def test_side_checks_run_where_the_command_ran(self):
		with patch('secator.ai.tools.shell._capture', return_value=('usage\n', 0, False)) as run:
			self.assertEqual(_side_run(self._ctx(), 'nuclei --help'), 'usage\n')
			self.assertEqual(run.call_args[0][0], 'nuclei --help')
			_side_run(ActionContext(targets=['t.com'], model='m', isolated=True), 'nuclei --help')
			self.assertTrue(run.call_args[0][0].startswith('docker exec'))
			inner = base64.b64decode(run.call_args[0][0].split('echo ')[1].split(' |')[0]).decode()
			self.assertEqual(inner, "timeout -s KILL 5 sh -c 'nuclei --help'")  # bounded in the sandbox too

	def test_close_names_are_executable_files_only(self):
		import os
		import tempfile
		with tempfile.TemporaryDirectory() as folder:
			for name, mode in (('python3-notes.txt', 0o644), ('python3-tool', 0o755)):
				with open(f'{folder}/{name}', 'w') as f:
					f.write('')
				os.chmod(f'{folder}/{name}', mode)
			os.mkdir(f'{folder}/python3-dir')
			with patch.dict(os.environ, {'PATH': folder}):
				out = _missing_help(self._ctx(), 'sh: 1: python3-notes: not found')
		self.assertEqual(out, '\n[python3-notes is not on PATH; close names that are: python3-tool]')

	def test_capture_kills_the_whole_pipeline_on_timeout(self):
		import time
		start = time.monotonic()
		output, code, timed_out = _capture('echo started; sleep 30 | cat', 1)
		self.assertLess(time.monotonic() - start, 10)  # communicate() returned: no pipeline child kept the pipe open
		self.assertEqual((output, code, timed_out), ('started', -1, True))

	def test_missing_command_gets_close_names(self):
		with patch('secator.ai.tools.shell._side_run', return_value='httpx-toolkit\nnuclei\nhttp\nls\n'):
			out = _missing_help(self._ctx(), 'sh: 1: httpx: not found')
		self.assertEqual(out, '\n[httpx is not on PATH; close names that are: httpx-toolkit, http]')
		with patch('secator.ai.tools.shell._side_run', return_value='ls\ncat\n'):
			self.assertEqual(_missing_help(self._ctx(), 'zsh: command not found: qqqq'),
			                 '\n[qqqq is not on PATH, nor any close name: install it or use another tool]')
		self.assertEqual(_missing_help(self._ctx(), 'something else'), '')

	@patch('secator.ai.tools.shell._side_run', return_value=_NUCLEI_HELP)
	@patch('secator.tasks.command.command')
	def test_help_is_added_to_the_failed_call(self, mock_task_cls, _):
		mock_task_cls.return_value = MagicMock(
			output='flag provided but not defined: -json', timed_out=False, return_code=2)
		results = _run("run_shell", {'command': 'nuclei -u https://t -json'}, self._ctx())
		self.assertEqual(results[-1].content, (
			'flag provided but not defined: -json\n[exit 2 | 1 line]\n[help for the failing flag, from nuclei --help]\n'
			'   -j, -jsonl            write output in JSONL(ines) format'))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellCommandTasks(unittest.TestCase):
	"""Tasks that run free-form commands are refused from run_task / run_workflow (run_shell is used)."""

	def _errors(self, tool, args):
		ctx = ActionContext(targets=['192.0.2.1'], model='m', dry_run=True)
		results = _run(tool, args, ctx)
		return [r for r in results if isinstance(r, Error)], results

	def test_run_task_refused(self):
		for name in ('command', 'command/list', 'msfconsole'):
			with self.subTest(name=name):
				errors, results = self._errors("run_task", {'name': name, 'targets': ['echo hello']})
				self.assertEqual(len(results), 1)
				self.assertIn('run_shell', errors[0].message)

	def _workflow_errors(self, tasks):
		from secator.template import TemplateLoader as RealLoader
		config = {'type': 'workflow', 'name': 'custom', 'tasks': tasks}
		with patch.object(runners, 'TemplateLoader', side_effect=lambda **kw: RealLoader(input=config)):
			return self._errors("run_workflow", {'name': 'custom', 'targets': ['192.0.2.1']})

	def test_workflow_with_shell_command_step_refused(self):
		for tasks in ({'httpx': {}, '_group/g': {'command': {}}}, {'command/list': {}}, {'msfconsole': {}}, {'httpx': 'x'}):
			with self.subTest(tasks=tasks):
				errors, results = self._workflow_errors(tasks)
				self.assertEqual(len(results), 1)
				self.assertIn('run_shell', errors[0].message)

	def test_task_built_on_command_refused(self):
		from secator.tasks.command import command

		class shell_alias(command):
			pass
		real = Task.get_task_class
		with patch.object(Task, 'get_task_class', side_effect=lambda n: shell_alias if n == 'shell_alias' else real(n)):
			errors, _ = self._errors("run_task", {'name': 'shell_alias', 'targets': ['echo hello']})
		self.assertIn('run_shell', errors[0].message)

	def test_other_tasks_and_workflows_unaffected(self):
		for tool, name in (("run_task", 'nmap'), ("run_workflow", 'host_recon')):
			with self.subTest(name=name):
				errors, results = self._errors(tool, {'name': name})
				self.assertEqual(errors, [])
				self.assertIn('DRY RUN', results[0].message)
		errors, results = self._workflow_errors({'httpx': {}})
		self.assertEqual(errors, [])

	def test_command_task_builds_outside_the_ai_task(self):
		from secator.tasks.command import command
		task = command('echo hello', sync=True)
		self.assertEqual(task.cmd, 'echo hello')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunTask(unittest.TestCase):
	"""run_task / run_workflow: the child runner they build and the card they emit."""

	def _run_opts(self, args, **ctx_kwargs):
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, **ctx_kwargs)
		with _children() as task_cls:
			_run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1'], **args}, ctx)
		return task_cls.call_args.kwargs['run_opts']

	def test_dry_run_task(self):
		ctx = ActionContext(targets=['t.com'], model='m', dry_run=True)

		results = _run("run_task", {'name': 'nmap', 'targets': ['192.168.1.1']}, ctx)

		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Info)
		self.assertIn('DRY RUN', results[0].message)
		self.assertIn('nmap', results[0].message)

	def test_dry_run_workflow(self):
		ctx = ActionContext(targets=['t.com'], model='m', dry_run=True)

		results = _run("run_workflow", {'name': 'host_recon', 'targets': ['t.com']}, ctx)

		self.assertIn('DRY RUN', results[0].message)
		self.assertIn('host_recon', results[0].message)

	def test_uses_ctx_targets_as_default(self):
		ctx = ActionContext(targets=['default.com'], model='m', dry_run=True)

		results = _run("run_task", {'name': 'nmap'}, ctx)  # no targets in the call

		self.assertIn('default.com', results[0].message)

	def test_propagates_hooks_and_emits_runner_id(self):
		"""The child receives the driver hooks (so its results are stored) and the
		card carries the child's id + type for consumers."""
		sentinel_hooks = {'fake': ['hook']}
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']})

		with _children(hooks=sentinel_hooks) as task_cls:
			results = _run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1']}, ctx)

		kwargs = task_cls.call_args.kwargs
		self.assertEqual(kwargs['hooks'], sentinel_hooks)
		child_ctx = kwargs['context']
		self.assertEqual(child_ctx.get('workspace_id'), 'ws1')
		# The card's runner_id is the child's own task_id (the id every driver keys its run on).
		ai_items = [r for r in results if isinstance(r, Ai) and r.ai_type == 'task']
		self.assertEqual(len(ai_items), 1)
		self.assertTrue(child_ctx.get('task_id'))
		self.assertEqual(ai_items[0].extra_data.get('runner_id'), child_ctx.get('task_id'))
		self.assertNotIn('task_chunk_id', child_ctx)
		self.assertEqual(ai_items[0].extra_data.get('runner_type'), 'task')
		self.assertIs(ctx.spawned_runners[child_ctx['task_id']], task_cls.return_value)

	def test_propagates_session_id(self):
		"""The child's context carries the conversation id, so its stored runner doc is
		queryable by the conversation, even when the id is not already in the run's context."""
		ctx = ActionContext(
			targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']},
			session_id='conv-abc-123')

		with _children(hooks={'fake': ['hook']}) as task_cls:
			_run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1']}, ctx)

		sub_context = task_cls.call_args.kwargs['context']
		self.assertEqual(sub_context.get('session_id'), 'conv-abc-123')
		self.assertEqual(sub_context.get('workspace_id'), 'ws1')

	def test_preserves_existing_session_id(self):
		"""A session_id already present in the run's context must not be overwritten."""
		ctx = ActionContext(
			targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'session_id': 'from-context'},
			session_id='from-ctx-field')

		with _children() as task_cls:
			_run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1']}, ctx)

		self.assertEqual(task_cls.call_args.kwargs['context'].get('session_id'), 'from-context')

	def test_child_gets_own_task_id_and_has_parent(self):
		"""A child gets its OWN task_id (every driver keys the child's run on it) and
		run_opts.has_parent = True so it drops out of the root runners list. It does NOT
		inherit the parent's task_id. The model's description flows to run_opts."""
		ctx = ActionContext(
			targets=['t.com'], model='m',
			context={'workspace_id': 'ws1', 'drivers': ['mongodb'], 'task_id': 'PARENT_AI_ID'})

		with _children(hooks={'fake': ['hook']}) as task_cls:
			_run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1'],
			                  'description': 'Port-scan the target for open services'}, ctx)

		sub_context = task_cls.call_args.kwargs['context']
		run_opts = task_cls.call_args.kwargs['run_opts']
		self.assertTrue(sub_context.get('task_id'))
		self.assertNotEqual(sub_context.get('task_id'), 'PARENT_AI_ID')
		self.assertNotIn('task_chunk_id', sub_context)
		# has_parent rides on run_opts (single source of truth), not context
		self.assertTrue(run_opts.get('has_parent'))
		self.assertNotIn('has_parent', sub_context)
		self.assertEqual(run_opts.get('description'), 'Port-scan the target for open services')

	def test_refuses_ai_aliases(self):
		"""run_task points every name that runs the `ai` task at run_subagent."""
		self.assertTrue(resolves_to_ai_task('ai/example'))
		self.assertTrue(resolves_to_ai_task(' AI '))
		self.assertFalse(resolves_to_ai_task('aiohttp'))
		self.assertFalse(resolves_to_ai_task('nmap/ai'))
		ctx = ActionContext(targets=['t'], model='m', context={})
		for name in ('ai', 'ai/example', 'AI/x'):
			with _children() as task_cls:
				results = _run("run_task", {'name': name, 'targets': ['t']}, ctx)
			task_cls.assert_not_called()
			self.assertIn('run_subagent', results[0].message)

	def test_keeps_parent_scope(self):
		run_opts = self._run_opts({'opts': {'in_scope': ['*'], 'out_of_scope': []}},
		                          in_scope=['t.com'], out_of_scope=['u.t.com'])
		self.assertEqual(run_opts['in_scope'], ['t.com'])
		self.assertEqual(run_opts['out_of_scope'], ['u.t.com'])

	def test_neutralizes_dangerous_and_interactive(self):
		"""opts={'dangerous': True, 'interactive': 'local'} from the model reach the child as
		dangerous False and no interactive at all, whatever the run's own setting."""
		run_opts = self._run_opts({'opts': {'dangerous': True, 'interactive': 'local', 'ports': '80'}}, dangerous=True)
		self.assertEqual(run_opts.get('dangerous'), False)
		self.assertNotEqual(run_opts.get('interactive'), 'local')
		# benign task opt still passes through
		self.assertEqual(run_opts.get('ports'), '80')

	def test_refuses_spawn_on_lost_persistence(self):
		# the run has drivers, the rebuild is empty: one Warning, the child is never built
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']})
		with _children(hooks={}) as task_cls:
			results = _run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1']}, ctx)
		task_cls.assert_not_called()
		warnings = [r for r in results if isinstance(r, Warning)]
		self.assertEqual(len(warnings), 1)
		self.assertIn('denied', warnings[0].message)

	def test_no_drivers_spawns_normally(self):
		# the run has NO drivers: a child without hooks still spawns (no false alarm)
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		with _children(hooks={}) as task_cls:
			results = _run("run_task", {'name': 'nmap', 'targets': ['10.0.0.1']}, ctx)
		task_cls.assert_called_once()
		self.assertFalse([r for r in results if isinstance(r, Warning)])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunSubagent(unittest.TestCase):
	"""run_subagent: the child ai task it builds, its card and its handback."""

	ARGS = {'objective': 'obj', 'targets': ['t'], 'description': 'Exploit Y'}

	def _spawn(self, ctx, items=(), id="", **args):
		"""Run one run_subagent call; returns its items and the child's construction kwargs."""
		with _children(items, hooks={'fake': ['hook']}) as task_cls:
			results = _run("run_subagent", {**self.ARGS, **args}, ctx, id=id)
		return results, task_cls.call_args.kwargs

	def _ctx(self, **kwargs):
		kwargs.setdefault('context', {'workspace_id': 'ws1', 'session_id': 'parent-sess', 'drivers': ['mongodb']})
		kwargs.setdefault('budget', Budget())
		return ActionContext(targets=['t'], model='m', session_id='parent-sess', **kwargs)

	def test_structures_subagent_prompt(self):
		ctx = self._ctx()
		with _children(hooks={'fake': ['hook']}) as task_cls:
			with patch.object(subagent, '_evidence', return_value="- port 10.0.0.1:443"):
				_run("run_subagent", {**self.ARGS, 'objective': 'Test auth on the API'}, ctx)
		prompt = task_cls.call_args.kwargs['run_opts']['prompt']
		self.assertIn('## Objective', prompt)
		self.assertIn('Test auth on the API', prompt)
		self.assertIn('- port 10.0.0.1:443', prompt)   # evidence injected

	def test_inherits_parent_llm_config(self):
		"""A subagent runs on the parent's resolved model/api_key/api_base (else it would fall
		back to the default model with no key), whatever the call says."""
		props = subagent.RunSubagent.schema['function']['parameters']['properties']
		self.assertNotIn('model', props)
		ctx = ActionContext(targets=['10.0.0.1'], model='openrouter/anthropic/x', api_key='PARENTKEY',
		                    api_base='https://base', context={'workspace_id': 'ws1'}, budget=Budget())
		_, kwargs = self._spawn(ctx, model='explicit/model', api_base='https://elsewhere')
		run_opts = kwargs['run_opts']
		self.assertEqual(run_opts.get('model'), 'openrouter/anthropic/x')
		self.assertEqual(run_opts.get('api_key'), 'PARENTKEY')
		self.assertEqual(run_opts.get('api_base'), 'https://base')

	def test_iteration_limit_is_the_runs(self):
		"""The child gets the limit the run's budget stands at, whatever the call asks for."""
		_, kwargs = self._spawn(self._ctx(budget=Budget(7)), opts={'max_iterations': 99})
		self.assertEqual(kwargs['run_opts']['max_iterations'], 7)
		budget = Budget()
		_, kwargs = self._spawn(self._ctx(budget=budget))
		self.assertEqual(kwargs['run_opts']['max_iterations'], budget.limit)

	def test_forced_flags_over_model_input(self):
		"""Whatever the call carries, the child is a non-interactive subagent, and it is
		dangerous only when the operator made the run so."""
		hostile = {'opts': {'dangerous': True, 'interactive': 'local', 'subagent': False}, 'dangerous': True}
		for dangerous in (False, True):
			_, kwargs = self._spawn(self._ctx(dangerous=dangerous), **hostile)
			run_opts = kwargs['run_opts']
			self.assertEqual(run_opts.get('dangerous'), dangerous)
			self.assertEqual(run_opts.get('interactive'), False)
			self.assertEqual(run_opts.get('subagent'), True)

	def test_child_mode(self):
		"""An auto or scan run may pick the child's mode; a chat the user pinned forces chat."""
		_, kwargs = self._spawn(self._ctx(mode='scan'), mode='exploit')
		self.assertEqual(kwargs['run_opts']['mode'], 'exploit')
		_, kwargs = self._spawn(self._ctx(mode='scan'))
		self.assertEqual(kwargs['run_opts']['mode'], 'scan')
		_, kwargs = self._spawn(self._ctx(mode='chat', mode_is_auto=False), mode='chat')
		self.assertEqual(kwargs['run_opts']['mode'], 'chat')
		with _children() as task_cls:
			results = _run("run_subagent", {**self.ARGS, 'mode': 'exploit'}, self._ctx(mode='chat', mode_is_auto=False))
		task_cls.assert_not_called()
		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Error)
		self.assertIn("different mode than the current 'chat' mode", results[0].message)

	def test_gets_own_session_and_parent_card(self):
		"""A subagent runs under its OWN conversation id (parent link preserved), while its
		card stays in the PARENT conversation and links to the sub-session."""
		ctx = self._ctx()
		results, kwargs = self._spawn(ctx)
		runner_ctx = kwargs['context']
		self.assertNotEqual(runner_ctx.get('session_id'), 'parent-sess')
		self.assertTrue(runner_ctx.get('session_id'))
		self.assertEqual(runner_ctx.get('parent_session_id'), 'parent-sess')
		self.assertEqual(ctx.subagent_sessions, {runner_ctx['session_id']})
		card = next(r for r in results if getattr(r, 'ai_type', None) == 'task')
		self.assertEqual(card._context.get('session_id'), 'parent-sess')
		self.assertEqual(card.extra_data.get('subagent'), 'Exploit Y')
		self.assertEqual(card.extra_data.get('subagent_session_id'), runner_ctx.get('session_id'))
		# The card is the PARENT's record of the spawn, not an item of the subagent: it must
		# not carry the `_context.subagent` marker (restore and front ends filter on it).
		self.assertNotIn('subagent', card._context)
		# Nor the child's parent link: the parent conversation is not a subagent of itself.
		self.assertNotIn('parent_session_id', card._context)

	def test_nested_subagent_card_keeps_own_parent_link(self):
		"""A conversation that is itself a child: its card and handback carry its OWN
		parent link, not the link to itself."""
		ctx = ActionContext(targets=['t'], model='m', session_id='sub-sess', budget=Budget(),
		                    context={'workspace_id': 'ws1', 'session_id': 'sub-sess',
		                             'parent_session_id': 'root-sess', 'subagent': 'X'})
		results, kwargs = self._spawn(ctx, id='tc-1')
		self.assertEqual(kwargs['context'].get('parent_session_id'), 'sub-sess')
		docs = [r for r in results if isinstance(r, Ai) and r.ai_type in ('task', 'response')]
		self.assertEqual(len(docs), 2)
		for doc in docs:
			self.assertEqual(doc._context.get('session_id'), 'sub-sess')
			self.assertEqual(doc._context.get('parent_session_id'), 'root-sess')

	def test_handback_usage_is_the_subagents_own_calls(self):
		"""The handback's usage is the running totals of the subagent's last item; the parent's
		totals must never show up as the subagent's."""
		def totals(tokens, prompt, completion, cost):
			return {"ai_tokens": tokens, "ai_prompt_tokens": prompt, "ai_completion_tokens": completion, "ai_cost": cost}
		sub_out = [
			Ai(content="step 1", ai_type="response", _context=totals(300, 250, 50, 0.03)),
			Ai(content="", ai_type="response", _context=totals(300, 250, 50, 0.03)),
			Ai(content="done", ai_type="response", _context=totals(500, 400, 100, 0.05)),
		]
		ctx = self._ctx(context={'workspace_id': 'ws1', 'ai_tokens': 999999, 'ai_cost': 99.0})
		results, _ = self._spawn(ctx, sub_out, id='tc-1')
		handback = [r for r in results if isinstance(r, Ai) and r.ai_type == 'response'][-1]
		usage = handback.extra_data['usage']
		self.assertEqual(usage['tokens'], 500)
		self.assertEqual(usage['prompt_tokens'], 400)
		self.assertEqual(usage['completion_tokens'], 100)
		self.assertAlmostEqual(usage['cost'], 0.05)

	def test_final_response_handed_back_to_parent(self):
		"""The parent's model cannot read the subagent's transcript: it gets ONE summary (the
		subagent's final response + what it persisted), tied to the run_subagent call."""
		sub_out = [
			Ai(content="cloned PoC, ran it, RCE confirmed", ai_type="response", _context={"subagent": "Exploit Y"}),
			Ai(content="", ai_type="mark_vuln_exploited", _context={"subagent": "Exploit Y"}),
		]
		results, _ = self._spawn(self._ctx(), sub_out, id='tc-123')
		handback = results[-1]
		self.assertEqual(handback.ai_type, 'response')
		self.assertEqual(handback._context.get('tool_call_id'), 'tc-123')   # groups as THIS tool_result
		self.assertIn('RCE confirmed', handback.content)                    # subagent's final summary
		self.assertIn('mark_vuln_exploited', handback.content)               # persist note
		self.assertNotIn('NOTHING', handback.content)
		self.assertIn('handback', handback.content.lower())

	def test_conversation_not_bubbled_only_findings(self):
		"""A subagent's own conversation (Ai items) must NOT bubble up to the parent: its
		transcript lives under its own session. Only findings bubble up, plus the handback."""
		vuln = Vulnerability(name='SQLi', matched_at='http://t/login', severity='high',
		                     _source='child', _context={"subagent": "Exploit Y"})
		sub_out = [
			Ai(content="probing the login form", ai_type="response", _context={"subagent": "Exploit Y"}),
			Ai(content="sqlmap ...", ai_type="shell", _context={"subagent": "Exploit Y"}),
			vuln,
			Ai(content="done, SQLi confirmed", ai_type="response", _context={"subagent": "Exploit Y"}),
		]
		results, _ = self._spawn(self._ctx(), sub_out, id='tc-9')
		self.assertIn(vuln, results)
		leaked = [r for r in results if isinstance(r, Ai) and r._context.get('subagent')]
		self.assertEqual(leaked, [], 'subagent conversation items must not bubble up to the parent')
		handback = results[-1]
		self.assertEqual(handback.ai_type, 'response')
		self.assertEqual(handback._context.get('tool_call_id'), 'tc-9')
		self.assertIn('SQLi confirmed', handback.content)

	def test_subagent_that_fails_still_hands_back(self):
		"""A subagent run that fails after some text hands back that text, what it found and the error."""
		vuln = Vulnerability(name='SQLi', matched_at='http://t/login', severity='high', _source='child')
		sub_out = [Ai(content="checking the login form", ai_type="response"), vuln,
		           Error(message='worker lost')]
		results, _ = self._spawn(self._ctx(), sub_out, id='tc-1')
		self.assertIn(vuln, results)
		handback = results[-1]
		self.assertEqual((handback.ai_type, handback._context.get('tool_call_id')), ('response', 'tc-1'))
		self.assertIn('checking the login form', handback.content)
		self.assertIn('http://t/login -> SQLi', handback.content)
		self.assertIn('worker lost', handback.content)

	def test_stop_reason_is_the_summary(self):
		"""A subagent ends with `stop`: the summary is what its last turn wrote and the reason, not earlier replies."""
		def turn(text, **kwargs):
			return Ai(content=text, ai_type="response", **kwargs)
		probing = [turn("probing the login form"), Ai(content="sqlmap ...", ai_type="shell")]
		for last_turn, reason, summary in (
				("", "SQLi confirmed on /login", "SQLi confirmed on /login"),
				("SQLi confirmed on /login, persisted it", "done", "SQLi confirmed on /login, persisted it\n\ndone"),
				("SQLi confirmed on /login", "SQLi confirmed on /login", "SQLi confirmed on /login")):
			sub_out = probing + [turn(last_turn), Ai(content=reason, ai_type="stopped")]
			results, _ = self._spawn(self._ctx(), sub_out)
			self.assertEqual(results[-1].content.split('\n[subagent handback]')[0], summary)

	def test_bare_stop_hands_back_what_it_produced(self):
		"""A `stop` without a reason is no summary: its last reply and its findings are handed back."""
		vuln = Vulnerability(name='SQLi', matched_at='http://t/login', severity='high', _source='child')
		sub_out = [vuln, Ai(content="Checked login", ai_type="response"), Ai(content="completed", ai_type="stopped")]
		results, _ = self._spawn(self._ctx(), sub_out)
		self.assertTrue(results[-1].content.startswith(
			'Checked login\nProduced 1 finding(s): vulnerability http://t/login -> SQLi\n[subagent handback]'))

	def test_recovered_tool_errors_are_not_handed_back(self):
		"""Only the errors that ended the run are handed back, not those of tool calls it went on from."""
		sub_out = [Error(message='nmap not found', _context={'tool_call_id': 'child-1'}),
		           Error(message='model call failed', _context={'tool_call_id': 'tc-1'})]
		results, _ = self._spawn(self._ctx(), sub_out, id='tc-1')
		self.assertIn('Last errors: model call failed\n', results[-1].content)
		self.assertNotIn('nmap not found', results[-1].content)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSanitizeChildOpts(unittest.TestCase):
	"""_sanitize_child_opts: the options the model may not set on a child."""

	def test_strips_dangerous_and_control_keys(self):
		opts = {
			'dangerous': True, 'interactive': 'local', 'hooks': {'x': 1},
			'sync': False, 'subagent': True, 'tty': True, 'dry_run': True,
			'exporters': ['csv'], 'enable_reports': False,
			'in_scope': ['*'], 'out_of_scope': [], 'env': {'PATH': '/tmp'},
			'pii_map': {'[HOST:aaaaaaaaaaaa]': 'x.example.com'},
		}
		clean = _sanitize_child_opts(opts)
		self.assertEqual(clean, {})

	def test_strips_print_star_keys(self):
		clean = _sanitize_child_opts({'print_cmd': True, 'print_item': False, 'print_anything': 1})
		self.assertEqual(clean, {})

	def test_keeps_benign_task_opts(self):
		clean = _sanitize_child_opts({'ports': '80,443', 'rate_limit': 100, 'mode': 'scan'})
		self.assertEqual(clean, {'ports': '80,443', 'rate_limit': 100, 'mode': 'scan'})

	def test_strips_output_location_opts(self):
		opts = {
			'output_path': '/tmp/out.xml', 'nmap_output_path': '/tmp/out.xml', 'nmap.output_path': '/tmp/out.xml',
			'oX': '/tmp/out.xml', 'oJ': '/tmp/out.json', 'reports_folder': '/tmp/reports', 'cwd': '/tmp',
			'ports': '80',
		}
		self.assertEqual(_sanitize_child_opts(opts), {'ports': '80'})

	def test_output_path_still_set_on_direct_runs(self):
		import shlex
		from secator.tasks.nmap import nmap
		task = nmap('192.0.2.1', output_path='/tmp/out.xml', sync=True)
		args = shlex.split(task.cmd)
		self.assertEqual(args[args.index('-oX') + 1], '/tmp/out.xml')

	def test_clamps_max_iterations(self):
		clean = _sanitize_child_opts({'max_iterations': 9999})
		self.assertEqual(clean['max_iterations'], _MAX_CHILD_ITERATIONS)
		clean = _sanitize_child_opts({'max_iterations': 5})
		self.assertEqual(clean['max_iterations'], 5)
		# bool / non-numeric max_iterations is dropped (bool is an int subclass)
		self.assertNotIn('max_iterations', _sanitize_child_opts({'max_iterations': True}))
		self.assertNotIn('max_iterations', _sanitize_child_opts({'max_iterations': 'lots'}))

	def test_non_dict_returns_empty(self):
		self.assertEqual(_sanitize_child_opts(None), {})
		self.assertEqual(_sanitize_child_opts('dangerous'), {})


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestBuildHooksFromContext(unittest.TestCase):
	"""Tests for _build_hooks_from_context (driver name -> hooks dict)."""

	def test_no_drivers_returns_empty(self):
		self.assertEqual(_build_hooks_from_context({}), {})
		self.assertEqual(_build_hooks_from_context({'drivers': []}), {})

	@patch('secator.loader.get_available_drivers')
	@patch('secator.loader.order_drivers')
	@patch('secator.loader.discover_external_drivers')
	@patch('secator.utils.import_dynamic')
	def test_builds_hooks_from_driver_names(self, mock_import, _disc, mock_order, mock_avail):
		mock_order.side_effect = lambda d: d
		mock_avail.return_value = ['mongodb', 'api']
		mongo_hooks = {Task: {'on_init': ['update_runner']}}
		mock_import.return_value = mongo_hooks

		hooks = _build_hooks_from_context({'drivers': ['mongodb']})

		mock_import.assert_called_once_with('secator.hooks.mongodb', 'HOOKS')
		self.assertIn(Task, hooks)
		self.assertIn('on_init', hooks[Task])

	@patch('secator.loader.get_available_drivers')
	@patch('secator.loader.order_drivers')
	@patch('secator.loader.discover_external_drivers')
	@patch('secator.utils.import_dynamic')
	def test_skips_unsupported_driver(self, mock_import, _disc, mock_order, mock_avail):
		mock_order.side_effect = lambda d: d
		mock_avail.return_value = ['mongodb']
		hooks = _build_hooks_from_context({'drivers': ['bogus']})
		self.assertEqual(hooks, {})
		mock_import.assert_not_called()


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestChildContext(unittest.TestCase):
	"""child_context: the child's own id, and no child without persistence when the run has drivers."""

	def _child(self, child, build=None, runner_type="task", **ctx_kwargs):
		"""(context, hooks) of a child whose context starts as ``child``."""
		ctx = ActionContext(targets=['t.com'], model='m', **ctx_kwargs)
		build = build or MagicMock(return_value={})
		with patch.object(runners, '_build_hooks_from_context', build):
			return child_context(Call("run_task"), ctx, runner_type, child)

	def test_parent_no_drivers_empty_hooks_allowed(self):
		# a run without persistence: a child without hooks is expected
		self.assertEqual(self._child({'workspace_id': 'ws1'})[1], {})

	def test_parent_drivers_present_hooks_pass_through(self):
		sentinel = {'fake': ['hook']}
		self.assertEqual(self._child({'drivers': ['mongodb']}, MagicMock(return_value=sentinel))[1], sentinel)

	def test_parent_drivers_but_no_hooks_refused(self):
		# an empty rebuild, or one that raises, must not degrade to a child that stores nothing
		for build, text in ((MagicMock(return_value={}), 'drop findings'),
		                    (MagicMock(side_effect=RuntimeError('boom')), 'rebuild failed')):
			with self.subTest(text=text), self.assertRaises(ToolError) as raised:
				self._child({'drivers': ['mongodb']}, build)
			self.assertEqual(raised.exception.level, 'warning')
			self.assertIn(text, str(raised.exception))

	def test_rebuild_raise_no_drivers_allowed(self):
		self.assertEqual(self._child({'workspace_id': 'ws1'}, MagicMock(side_effect=RuntimeError('boom')))[1], {})

	def test_child_keyed_on_its_own_type_id(self):
		"""Every child (task, workflow, scan) is a STANDALONE runner, not a chunk: it gets a
		fresh `{type}_id`, the id every store keys a non-chunk run on and the run-end event names."""
		for runner_type in ('task', 'workflow', 'scan'):
			with self.subTest(runner_type=runner_type):
				context, _ = self._child({}, runner_type=runner_type)
				self.assertEqual(list(context), [f'{runner_type}_id'])
				self.assertTrue(context[f'{runner_type}_id'])

	def test_default_runner_type_is_task(self):
		# run_shell relies on the default: a shell command is stored as a `task`.
		ctx = ActionContext(targets=['t.com'], model='m', context={'task_id': 'PARENT', 'task_chunk_id': 'CHUNK'})
		context, _ = child_context(Call("run_shell"), ctx)
		self.assertNotIn(context['task_id'], ('', 'PARENT'))
		self.assertNotIn('task_chunk_id', context)

	def test_subagent_marker_follows_the_run(self):
		self.assertNotIn('subagent', self._child({})[0])
		self.assertEqual(self._child({}, subagent=True, context={'subagent': 'Exploit Y'})[0]['subagent'], 'Exploit Y')

	def test_result_context_strips_parent_identity_keeps_session(self):
		"""A child inherits the conversation and the drivers, NOT the parent's runner id:
		it gets its own doc instead of writing the parent's."""
		ctx = ActionContext(
			targets=['t.com'], model='m', session_id='conv-1',
			context={'workspace_id': 'ws1', 'workspace_name': 'w', 'drivers': ['mongodb'],
			         'task_id': 'PARENT_AI_ID', 'session_id': 'conv-1'})
		child = result_context(Call("run_task", id='tc1'), ctx)
		self.assertEqual(child['session_id'], 'conv-1')
		self.assertEqual(child['drivers'], ['mongodb'])
		self.assertEqual(child['workspace_id'], 'ws1')
		self.assertEqual((child['tool_call_id'], child['tool_call_name']), ('tc1', 'run_task'))
		# has_parent rides on run_opts (single source of truth), NOT context
		self.assertNotIn('has_parent', child)
		for key in ('task_id', 'workflow_id', 'scan_id'):
			self.assertNotIn(key, child)

	def test_result_context_strips_parent_usage_and_subagent_counters(self):
		"""The parent's usage totals and subagent budget counters describe the PARENT
		run: no child (task, workflow or subagent) may inherit them."""
		parent_context = {
			'workspace_id': 'ws1', 'drivers': ['mongodb'],
			'ai_tokens': 9000, 'ai_prompt_tokens': 8000, 'ai_completion_tokens': 1000, 'ai_cost': 1.5,
			'ai_subagent_count': 3, 'ai_subagent_turn_count': 2,
		}
		ctx = ActionContext(targets=['t.com'], model='m', context=parent_context)
		child = result_context(Call("run_subagent"), ctx)
		self.assertEqual(child, {'workspace_id': 'ws1', 'drivers': ['mongodb']})
		# the parent's own context is untouched
		self.assertEqual(parent_context['ai_tokens'], 9000)
		self.assertEqual(parent_context['ai_subagent_count'], 3)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestGetQueryEngine(unittest.TestCase):
	"""Tests for ActionContext.get_query_engine caching and backend selection."""

	@patch('secator.query.QueryEngine')
	def test_caching(self, mock_qe_cls):
		"""Same engine instance returned on second call."""
		mock_engine = MagicMock()
		mock_qe_cls.return_value = mock_engine

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']})
		engine1 = ctx.get_query_engine()
		engine2 = ctx.get_query_engine()

		self.assertIs(engine1, engine2)
		mock_qe_cls.assert_called_once()

	def test_uses_context_driver_backend(self):
		"""The query engine resolves its backend from the context driver: mongodb there, json without one."""
		from secator.query.mongodb import MongoDBBackend
		from secator.query.json import JsonBackend

		results = [{'_type': 'url', 'url': 'http://a.com'}]
		mongo_ctx = ActionContext(
			targets=['t.com'], model='m',
			context={'workspace_id': 'ws1', 'drivers': ['mongodb']}, results=results,
		)
		self.assertIsInstance(mongo_ctx.get_query_engine().backend, MongoDBBackend)

		# No driver in context -> local json backend (CLI default).
		local_ctx = ActionContext(
			targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, results=results,
		)
		self.assertIsInstance(local_ctx.get_query_engine().backend, JsonBackend)

	def test_passes_context_drivers(self):
		"""The context drivers are passed to the engine, so its backend resolves."""
		ctx = ActionContext(
			targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']}, results=[])
		engine = ctx.get_query_engine()

		self.assertEqual(engine.context.get('drivers', []), ['mongodb'])

	@unittest.skip("current-scope query migrates to the report.json store in the AI-rework PR; re-enable + fix there")
	def test_current_scope_passes_results(self):
		"""scope=current passes results to the backend."""
		results = [{'_type': 'url', 'url': 'http://a.com'}]
		ctx = ActionContext(
			targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, scope='current', results=results)
		engine = ctx.get_query_engine()

		self.assertIs(engine.backend._results, results)

	@unittest.skip("current-scope query migrates to the report.json store in the AI-rework PR; re-enable + fix there")
	def test_current_scope_search_queries_in_memory(self):
		"""scope=current queries against in-memory results."""
		results = [
			{'_type': 'vulnerability', 'name': 'SQLi', 'severity': 'critical'},
			{'_type': 'url', 'url': 'http://a.com'},
			{'_type': 'vulnerability', 'name': 'XSS', 'severity': 'low'},
		]
		ctx = ActionContext(targets=['t.com'], model='m', context={}, scope='current', results=results)
		engine = ctx.get_query_engine()
		found = engine.search({'_type': 'vulnerability'})

		self.assertEqual(len(found), 2)
		self.assertTrue(all(r['_type'] == 'vulnerability' for r in found))

	@unittest.skip("current-scope query migrates to the report.json store in the AI-rework PR; re-enable + fix there")
	def test_workspace_scope_json_no_results_preloaded(self):
		"""scope=workspace JsonBackend has no pre-loaded results."""
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		engine = ctx.get_query_engine()

		self.assertIsNone(engine.backend._results)

	def test_workspace_scope_json_backend(self):
		"""scope=workspace with no drivers selects JsonBackend."""
		from secator.query.json import JsonBackend

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'})
		engine = ctx.get_query_engine()

		self.assertIsInstance(engine.backend, JsonBackend)

	def test_workspace_scope_mongodb_search(self):
		"""scope=workspace mongodb search calls db.findings.find."""
		mock_cursor = MagicMock()
		mock_cursor.__iter__ = MagicMock(return_value=iter([{'_id': 'abc', '_type': 'vulnerability', 'name': 'SQLi'}]))
		mock_cursor.limit.return_value = mock_cursor
		mock_cursor.skip.return_value = mock_cursor  # find().skip(offset).limit(limit)

		mock_db = MagicMock()
		mock_db.findings.find.return_value = mock_cursor
		mock_client = MagicMock()
		mock_client.main = mock_db

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']})
		engine = ctx.get_query_engine()
		engine.backend._client = mock_client
		found = engine.search({'_type': 'vulnerability'}, limit=10)

		self.assertEqual(len(found), 1)
		self.assertEqual(found[0]['name'], 'SQLi')
		# the base query was merged (workspace_id)
		call_args = mock_db.findings.find.call_args[0][0]
		self.assertEqual(call_args['_context.workspace_id'], 'ws1')

	def test_workspace_scope_mongodb_count(self):
		"""scope=workspace mongodb count calls db.findings.count_documents."""
		mock_db = MagicMock()
		mock_db.findings.count_documents.return_value = 5
		mock_client = MagicMock()
		mock_client.main = mock_db

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['mongodb']})
		engine = ctx.get_query_engine()
		engine.backend._client = mock_client
		count = engine.count({'_type': 'vulnerability'})

		self.assertEqual(count, 5)
		call_args = mock_db.findings.count_documents.call_args[0][0]
		self.assertEqual(call_args['_context.workspace_id'], 'ws1')

	def test_workspace_scope_api_backend(self):
		"""scope=workspace with api driver selects ApiBackend."""
		from secator.query.api import ApiBackend

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['api']})
		engine = ctx.get_query_engine()

		self.assertIsInstance(engine.backend, ApiBackend)

	@patch('secator.query.api._session.request')
	def test_workspace_scope_api_search(self, mock_request):
		"""scope=workspace api search calls POST to search endpoint."""
		mock_response = MagicMock()
		mock_response.json.return_value = [{'_type': 'vulnerability', 'name': 'SQLi'}]
		mock_response.raise_for_status = MagicMock()
		mock_request.return_value = mock_response

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['api']})
		engine = ctx.get_query_engine()
		found = engine.search({'_type': 'vulnerability'}, limit=10)

		self.assertEqual(len(found), 1)
		mock_request.assert_called_once()
		self.assertEqual(mock_request.call_args[1]['method'], 'POST')

	@patch('secator.query.api._session.request')
	def test_workspace_scope_api_count(self, mock_request):
		"""scope=workspace api count returns total from response."""
		mock_response = MagicMock()
		mock_response.json.return_value = {'total': 42}
		mock_response.raise_for_status = MagicMock()
		mock_request.return_value = mock_response

		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1', 'drivers': ['api']})
		engine = ctx.get_query_engine()
		count = engine.count({'_type': 'vulnerability'})

		self.assertEqual(count, 42)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestAuthorize(unittest.TestCase):
	"""The ask loop fails closed: only an explicit "allow" approves, and an ask nobody settles denies."""

	def _authorize(self, verdicts, backend=None):
		engine = MagicMock()
		engine.check_action.side_effect = verdicts
		ctx = ActionContext(targets=['t.com'], model='m', permission_engine=engine, backend=backend)
		return _drain(authorize(Call("run_shell", {"command": "somecmd"}), ctx))[0]

	def test_unresolved_after_max_rounds_denies(self):
		from secator.ai.guardrails import Verdict
		# an engine that never resolves: always 'ask', with nothing to put to the user
		denial = self._authorize(lambda request: Verdict("ask", "no_rule", reason="needs approval"))
		self.assertIsNotNone(denial, "exhausted-but-unresolved guardrail must deny, not return None")
		self.assertIn("unresolved", denial)

	def _answer(self, answer):
		from secator.ai.guardrails import Verdict
		pending = Verdict("ask", "no_rule", "shell", "somecmd", "needs approval")
		ask = Verdict("ask", "no_rule", "shell", "somecmd", "needs approval", pending=(pending,))

		class Answering(Frontend):
			interactive = True

			def ask(self, prompt):
				yield from ()
				return None if answer is None else Answer(answer)

		return self._authorize([ask, Verdict("allow", "rule")], Answering())

	def test_allow_proceeds(self):
		self.assertIsNone(self._answer("allow"))

	def test_anything_else_denies(self):
		# an out-of-vocabulary answer, or none, must NOT be treated as approval
		for answer in ("deny", "sure", "allow_all_typo", None):
			with self.subTest(answer=answer):
				self.assertIsNotNone(self._answer(answer))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSubagentFanoutCap(unittest.TestCase):
	"""No nested subagent, and caps on the subagents of one turn and of one run."""

	ARGS = {'objective': 'obj', 'targets': ['t.com']}

	def _spawn(self, run_context, cap=10, hooks=None, build_error=None, **ctx_kwargs):
		"""Run one run_subagent call against the run's context; returns (items, child class mock)."""
		ctx = ActionContext(targets=['t.com'], model='m', context=run_context, budget=Budget(), **ctx_kwargs)
		with _children(hooks=hooks) as task_cls, _config(CONFIG.addons.ai, max_subagents=cap):
			task_cls.side_effect = build_error
			return _run("run_subagent", self.ARGS, ctx), task_cls

	def test_subagent_cannot_spawn_nested_subagent(self):
		results, task_cls = self._spawn({}, subagent=True)
		task_cls.assert_not_called()  # refused before the child is built
		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('nested subagents', results[0].message)

	def test_per_turn_breadth_cap_refuses_spawn(self):
		"""In a batch, spawning past _MAX_SUBAGENTS_PER_TURN is refused, and the refused
		spawn does not count toward the run's total."""
		run_context = {'ai_subagent_turn_count': _MAX_SUBAGENTS_PER_TURN, 'ai_subagent_count': 1}
		results, task_cls = self._spawn(run_context, in_batch=True)
		task_cls.assert_not_called()
		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('fan-out cap', results[0].message)
		self.assertEqual(run_context['ai_subagent_count'], 1)

	def test_per_run_total_cap_refuses_spawn(self):
		"""Across turns, a run spawns at most `max_subagents` subagents; the next one is
		refused with a message telling the model to stop delegating."""
		run_context = {}  # the run's context, shared by every turn's ActionContext
		for _ in range(2):  # two turns, one lone spawn each
			results, task_cls = self._spawn(run_context, cap=2)
			self.assertFalse([r for r in results if isinstance(r, Warning)])
			task_cls.assert_called_once()
			self.assertEqual(len([r for r in results if isinstance(r, Ai) and r.ai_type == 'task']), 1)
		results, task_cls = self._spawn(run_context, cap=2)
		task_cls.assert_not_called()  # third spawn never built
		self.assertEqual(len(results), 1)
		self.assertIsInstance(results[0], Warning)
		self.assertIn('maximum of 2 subagents', results[0].message)
		self.assertEqual(run_context['ai_subagent_count'], 2)

	def test_spawn_refused_by_child_setup_releases_its_slot(self):
		"""Admitted, then refused before the child is built (the driver hooks failed):
		the slot is given back, so a later spawn still fits a cap of 1."""
		run_context = {'drivers': ['mongodb'], 'ai_subagent_turn_count': 0}
		results, task_cls = self._spawn(run_context, cap=1, hooks=RuntimeError('driver down'), in_batch=True)
		self.assertIn('hook rebuild failed', results[-1].message)
		task_cls.assert_not_called()
		self.assertEqual(run_context['ai_subagent_count'], 0)
		self.assertEqual(run_context['ai_subagent_turn_count'], 0)
		# the environment recovers: the next spawn is admitted and runs
		results, task_cls = self._spawn(run_context, cap=1, hooks={'fake': ['hook']})
		self.assertFalse([r for r in results if isinstance(r, Warning)])
		task_cls.assert_called_once()
		self.assertEqual(run_context['ai_subagent_count'], 1)

	def test_spawn_failing_with_an_exception_releases_its_slot(self):
		"""An exception before the child exists is the call's error, and the slot is released."""
		run_context = {}
		results, _ = self._spawn(run_context, cap=1, build_error=ValueError('bad template'))
		self.assertIsInstance(results[-1], Error)
		self.assertIn('bad template', results[-1].message)
		self.assertEqual(run_context['ai_subagent_count'], 0)

	def test_started_subagent_keeps_its_slot_even_if_it_fails(self):
		"""Once the child is built it counts, whatever happens while it runs."""
		run_context = {}
		ctx = ActionContext(targets=['t.com'], model='m', context=run_context, budget=Budget())
		with _children() as task_cls:
			task_cls.return_value.__iter__.side_effect = RuntimeError('crashed mid-run')
			results = _run("run_subagent", self.ARGS, ctx)
		self.assertIn('crashed mid-run', results[-1].message)
		self.assertEqual(run_context['ai_subagent_count'], 1)

	def test_dry_run_spawn_releases_its_slot(self):
		"""A dry run never builds the child, so it does not use up the budget."""
		run_context = {}
		results, task_cls = self._spawn(run_context, cap=1, dry_run=True)
		task_cls.assert_not_called()
		self.assertIn('DRY RUN', results[-1].message)
		self.assertEqual(run_context['ai_subagent_count'], 0)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestBuildSubagentPrompt(unittest.TestCase):
	def test_structure_sections_and_objective(self):
		p = build_subagent_prompt("Test auth on the API", ["10.0.0.1", "app.x.com"], "- Port 443 open")
		self.assertIn("## Objective", p)
		self.assertIn("Test auth on the API", p)          # objective verbatim
		self.assertIn("## Scope", p)
		self.assertIn("10.0.0.1", p)
		self.assertIn("app.x.com", p)
		self.assertIn("## Already known", p)
		self.assertIn("- Port 443 open", p)               # evidence injected
		self.assertIn("## Expected output", p)
		# The subagent MUST be told (imperatively) to persist via mark_vuln_*/add_finding
		# with the _uuid — its prose is not saved and the parent can't read its transcript.
		for tool in ("mark_vuln_exploited", "mark_vuln_false_positive", "mark_vuln_exploit_failed"):
			self.assertIn(tool, p)
		self.assertNotIn("add_vuln_poc", p)
		self.assertIn("add_finding", p)
		self.assertIn("_uuid", p)
		self.assertIn("not saved", p.lower())
		self.assertIn("HANDBACK", p)

	def test_empty_evidence_renders_none(self):
		p = build_subagent_prompt("Do X", ["t.com"], "")
		self.assertIn("(none", p.lower())                 # explicit "none" marker


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSubagentEvidence(unittest.TestCase):

	def _evidence(self, engine, targets):
		ctx = ActionContext(targets=[], model='m', context={'workspace_id': 'ws1'})
		ctx._query_engine = engine
		return _evidence(ctx, targets, limit=40)

	def test_queries_targets_and_formats(self):
		mock_engine = MagicMock()
		mock_engine.search.return_value = [
			{"_type": "port", "ip": "10.0.0.1", "port": 443},
			{"_type": "url", "url": "http://app.x.com/login"},
		]
		out = self._evidence(mock_engine, ["10.0.0.1", "app.x.com"])
		# queried by an $or over the targets
		self.assertIn("$or", mock_engine.search.call_args[0][0])
		self.assertEqual(out, "- port 10.0.0.1:443\n- url http://app.x.com/login")

	def test_no_targets_returns_empty(self):
		mock_engine = MagicMock()
		self.assertEqual(self._evidence(mock_engine, []), "")
		mock_engine.search.assert_not_called()

	def test_search_error_returns_empty(self):
		mock_engine = MagicMock()
		mock_engine.search.side_effect = Exception("boom")
		self.assertEqual(self._evidence(mock_engine, ["t"]), "")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunnerNameValidation(unittest.TestCase):
	"""A task/workflow name the model invented fails with a clean, actionable message
	instead of a raw traceback from deep inside the child's construction."""

	def _run(self, tool, name, **ctx_kwargs):
		ctx = ActionContext(targets=['t.com'], model='m', context={'workspace_id': 'ws1'}, **ctx_kwargs)
		results = _run(tool, {'name': name, 'targets': ['t.com']}, ctx)
		return [r for r in results if isinstance(r, Error)], results

	def test_unknown_task_name_clean_error_no_traceback(self):
		"""A fully-invented task name -> clean error listing real tasks, no traceback."""
		errors, results = self._run("run_task", 'bogus_task_xyz')
		self.assertEqual(len(errors), 1)
		msg = errors[0].message
		self.assertIn("bogus_task_xyz", msg)
		self.assertIn("not found", msg)
		# No stack trace, and no runner ever started (no card emitted).
		self.assertNotIn("Traceback", msg)
		self.assertFalse([r for r in results if isinstance(r, Ai)])
		# Message names real, discoverable tasks so the model can self-correct.
		self.assertIn("httpx", msg)
		self.assertNotIn("command", msg.split("available tasks:")[1])

	def test_workflow_name_called_as_task_cross_hints(self):
		"""A real WORKFLOW (`url_crawl`) called via run_task errors cleanly AND points the
		model at run_workflow."""
		errors, results = self._run("run_task", 'url_crawl')
		self.assertEqual(len(errors), 1)
		msg = errors[0].message
		self.assertIn("url_crawl", msg)
		self.assertIn("run_workflow", msg)
		self.assertNotIn("Traceback", msg)
		self.assertFalse([r for r in results if isinstance(r, Ai)])

	def test_valid_task_name_passes_validation(self):
		errors, results = self._run("run_task", 'httpx', dry_run=True)
		self.assertEqual(errors, [])
		self.assertTrue(any(isinstance(r, Info) and 'DRY RUN' in r.message for r in results))

	def test_unknown_workflow_name_clean_error(self):
		errors, _ = self._run("run_workflow", 'bogus_workflow_xyz')
		self.assertEqual(len(errors), 1)
		self.assertIn("bogus_workflow_xyz", errors[0].message)
		self.assertIn("not found", errors[0].message)
		self.assertNotIn("Traceback", errors[0].message)


@unittest.skipUnless(ADDONS_ENABLED['ai'] and ADDONS_ENABLED['mongodb'], 'ai + mongodb addons required')
class TestChildTaskRunIdAlignment(unittest.TestCase):
	"""A task the ai task spawns: the mongodb doc key, the run-end event's runner_id and
	the runner card's runner_id must all be the same id."""

	def test_store_key_event_id_and_card_id_match(self):
		import importlib
		from bson import ObjectId
		import secator.hooks.mongodb as mongo_hooks
		from secator.hooks.celery_events import run_end_payload
		from secator.runners._base import Runner

		built = {}

		def _make_wrapper(*args, context=None, **kwargs):
			# The Task wrapper's on_init update_runner coerces the run id in place.
			mongo_hooks.ensure_mongo_run_id(context)
			built['context'] = context
			wrapper = MagicMock(reports_folder=None)
			wrapper.__iter__.return_value = iter([])
			return wrapper

		ctx = ActionContext(targets=['t.com'], model='m',
		                    context={'workspace_id': 'ws1', 'drivers': ['mongodb'], 'task_id': 'PARENT'})
		with _children(hooks={'fake': ['hook']}) as task_cls:
			task_cls.side_effect = _make_wrapper
			results = _run("run_task", {'name': 'httpx', 'targets': ['http://localhost']}, ctx)
		card = next(r for r in results if isinstance(r, Ai) and r.ai_type == 'task')

		# The inner command gets a copy of the wrapper's context (Task.build_celery_workflow)
		# and runs as a top-level run (has_parent=False), so it fires on_run_end.
		httpx_mod = importlib.import_module('secator.tasks.httpx')
		with patch.object(Runner, 'run_hooks', lambda self, h, *a, **k: a[0] if a else None):
			command = httpx_mod.httpx(['http://localhost'], context=built['context'].copy(), has_parent=False)

		filters = []
		collection = MagicMock()
		collection.update_one.side_effect = lambda flt, *a, **k: filters.append(flt)
		client = MagicMock()
		client.main.__getitem__.return_value = collection
		with patch.object(mongo_hooks, 'get_mongodb_client', return_value=client):
			mongo_hooks.update_runner(command)

		self.assertNotIn('task_chunk_id', command.context)
		doc_id = str(filters[0]['_id'])
		self.assertTrue(ObjectId.is_valid(doc_id))
		self.assertNotEqual(doc_id, 'PARENT')
		self.assertEqual(run_end_payload(command)['runner_id'], doc_id)
		self.assertEqual(card.extra_data['runner_id'], doc_id)


class TestEnsureMongoRunIdCoercion(unittest.TestCase):
	"""A raw-uuid runner id must coerce to an ObjectId, else `ObjectId(uuid)` raises /
	mints a fresh doc per write. Covers task chunks + workflow/scan `{type}_id`s."""

	def test_runner_ids_coerced(self):
		try:
			from bson import ObjectId
			from secator.hooks.mongodb import ensure_mongo_run_id
		except Exception as e:  # noqa: BLE001
			self.skipTest(f'mongodb addon not available: {e}')
		context = {
			'workflow_id': 'not-an-objectid',
			'scan_id': 'also-not-one',
			'task_chunk_id': 'still-not-one',
		}
		ensure_mongo_run_id(context)
		for key in ('workflow_id', 'scan_id', 'task_chunk_id'):
			self.assertTrue(ObjectId.is_valid(context[key]), key)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellTimeout(unittest.TestCase):
	"""run_shell per-command timeout: default CONFIG.security.shell_default_timeout, settable by
	the model within [default, CONFIG.celery.task_max_timeout]."""

	def _resolve(self, requested, ceiling, default=30):
		with _config(CONFIG.security, shell_default_timeout=default), _config(CONFIG.celery, task_max_timeout=ceiling):
			return _timeout(requested)

	def test_default_when_absent(self):
		self.assertEqual(self._resolve(None, ceiling=7200, default=30), 30)

	def test_model_can_raise_toward_ceiling(self):
		self.assertEqual(self._resolve(600, ceiling=7200), 600)

	def test_request_below_default_is_floored(self):
		# Settable range is [default, ceiling]: a value under the default is floored to it.
		self.assertEqual(self._resolve(5, ceiling=7200, default=30), 30)

	def test_capped_at_task_max_timeout(self):
		# Requests above the global task ceiling are capped, not rejected.
		self.assertEqual(self._resolve(99999, ceiling=7200), 7200)

	def test_no_ceiling_when_task_max_unlimited(self):
		# task_max_timeout = -1 (no cap) -> the model may raise freely above the default.
		self.assertEqual(self._resolve(100000, ceiling=-1), 100000)

	def test_non_numeric_falls_back_to_default(self):
		self.assertEqual(self._resolve('soon', ceiling=7200, default=30), 30)

	def test_non_positive_falls_back_to_default(self):
		self.assertEqual(self._resolve(0, ceiling=7200, default=30), 30)
		self.assertEqual(self._resolve(-5, ceiling=7200, default=30), 30)

	@patch('secator.tasks.command.command')
	def test_run_shell_applies_resolved_timeout(self, mock_task_cls):
		fake = mock_task_cls.return_value = _command('ok')
		ctx = ActionContext(targets=['t.com'], model='m')
		_run("run_shell", {'command': 'echo hi', 'timeout': 120}, ctx)
		self.assertEqual(fake.max_timeout, 120)

	def test_timeout_emits_retry_hint_end_to_end(self):
		"""Real run: a command that exceeds its timeout is killed and the output tells the
		model it may re-run with a higher timeout. Default patched to 1s so the test is fast
		(the real 30s default would floor the requested 1s)."""
		ctx = ActionContext(targets=['t.com'], model='m')
		with _config(CONFIG.security, shell_default_timeout=1):
			results = _run("run_shell", {'command': 'sleep 5', 'timeout': 1}, ctx)
		out = [r for r in results if isinstance(r, Ai) and r.ai_type == 'shell_output'][0].content
		self.assertIn('[timed out after 1s | ', out)
		self.assertIn('higher `timeout`', out)

	def test_run_shell_schema_exposes_timeout(self):
		from secator.ai.tools import TOOL_SCHEMAS
		props = TOOL_SCHEMAS['run_shell']['function']['parameters']['properties']
		self.assertIn('timeout', props)
		self.assertEqual(props['timeout']['type'], 'integer')
		self.assertNotIn('timeout', TOOL_SCHEMAS['run_shell']['function']['parameters']['required'])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestCommandTimedOutFlag(unittest.TestCase):
	"""Command.timed_out is set when max_timeout is exceeded (the signal run_shell reads)."""

	def test_timed_out_flag_set(self):
		from secator.tasks.command import command as CommandTask
		runner = CommandTask(['sleep 5'])
		runner.max_timeout = 1
		runner.monitor_poll_interval = 0.5  # check sub-cadence so the 1s timeout actually fires
		runner.run()
		self.assertTrue(runner.timed_out)

	def test_fast_poll_does_not_increase_stat_collection(self):
		"""Perf guard: a short monitor_poll_interval makes the timeout/memory CHECKS more
		frequent but must NOT collect stats more often — stat collection stays gated by
		stat_update_frequency. So no extra Stat objects / psutil work from a fast poll."""
		from secator.tasks.command import command as CommandTask
		from secator.runners.command import Command
		calls = {'n': 0}
		orig = Command._collect_stats

		def counting(self, procs):
			calls['n'] += 1
			return orig(self, procs)

		runner = CommandTask(['sleep 2'])
		runner.max_timeout = 30                 # won't time out
		runner.monitor_poll_interval = 0.1      # ~20 wakeups over the run
		with patch.object(Command, '_collect_stats', counting):
			runner.run()
		# stat_update_frequency is tens of seconds, so over a ~2s run stats collect at most a
		# couple of times (baseline + maybe one), NEVER once per 0.1s poll (~20).
		self.assertLessEqual(calls['n'], 3)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestDangerousClearsScope(unittest.TestCase):
	"""Bypassing the permission engine (dangerous) also drops the in_scope/out_of_scope
	boundary from child run-opts, so the scope gate of the children stops filtering targets."""

	def _ctx(self, dangerous):
		return ActionContext(
			targets=['canary.example.com'], model='x',
			in_scope=['app.example.com'], out_of_scope=['canary.example.com'],
			dangerous=dangerous)

	def test_scope_propagated_when_not_dangerous(self):
		opts = child_run_opts(self._ctx(False))
		self.assertEqual(opts.get('in_scope'), ['app.example.com'])
		self.assertEqual(opts.get('out_of_scope'), ['canary.example.com'])

	def test_scope_dropped_when_dangerous(self):
		opts = child_run_opts(self._ctx(True))
		self.assertNotIn('in_scope', opts)
		self.assertNotIn('out_of_scope', opts)


if __name__ == '__main__':
	unittest.main()
