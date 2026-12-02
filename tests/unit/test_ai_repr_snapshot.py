"""The console rendering of every `Ai` item type, compared with a recorded snapshot.

Record again with `SECATOR_RECORD_AI_REPR=1` after an intended display change.
"""
import copy
import json
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from rich.style import Style

from secator.output_types import Ai

SNAPSHOT = Path(__file__).parent.parent / 'fixtures' / 'ai_repr_snapshot.json'

AI_TYPES = [
	'prompt', 'response', 'tool_result', 'token_usage', 'stopped', 'permission', 'task', 'workflow', 'scan',
	'pii_map', 'turn_completed', 'mode_changed', 'chat_compacted', 'note', 'plan', 'shell', 'shell_output', 'query',
	'add_finding', 'update_finding', 'mark_vuln_exploited', 'mark_vuln_false_positive', 'mark_vuln_exploit_failed',
	'mark_vuln_fixed', 'add_note', 'list_runners', 'web_search', 'fetch_url', 'steer', 'title', 'error',
	'follow_up', 'add_vuln_poc', 'some_plugin_tool', 'usage',
]

USAGE = {'iteration': 2, 'max_iterations': 10, 'tokens': 1234, 'cost': 0.0123, 'context_window': 200000,
	'by_role': {'system': 800, 'user': 100, 'assistant': 200, 'tool': 134}, 'prompt_tokens': 1200,
	'completion_tokens': 34, 'cached_tokens': 900, 'cache_write_tokens': 100, 'provider_cost': 0.0123}
MARKDOWN = '## Findings\n\n- **open** port `22`\n- see [docs](https://example.com)\n\n\n\n1. first\n2. second'
LONG_OUTPUT = '\n'.join(['line %d ' % i + 'x' * (30 * i) for i in range(6)])

# name -> extra keyword arguments, applied to every ai_type
VARIANTS = {
	'plain': dict(content='nmap [bold]scan[/] of example.com'),
	'multiline': dict(content='first line\nsecond line'),
	'markdown': dict(content=MARKDOWN),
	'empty': dict(content=''),
	'usage': dict(content='Done scanning.', extra_data=dict(USAGE)),
	'iteration_only': dict(content='Working', extra_data={'iteration': 3, 'tokens': 0}),
	'tokens_only': dict(content='Working', extra_data={'tokens': 512, 'context_window': 8192}),
	'cost_only': dict(content='Working', extra_data={'cost': 1.5, 'by_role': {'user': 5}}),
	'session': dict(content='Working', _context={'session_name': 'recon [1]', 'subagent': 'helper'}),
	'subagent': dict(content='Working', _context={'subagent': 'helper'}),
	'subagent_flag': dict(content='Working', _context={'subagent': True, 'name': ''}),
	'runner': dict(content='nmap', extra_data={
		'targets': ['example.com'], 'opts': {'ports': '80,443', 'rate_limit': 10}, 'runner_id': 'r1'}),
	'targets': dict(content='httpx', extra_data={'targets': ['a.com', 'b.com'], 'opts': {}}),
	'results': dict(content='{"_type": "port"}', extra_data={'results': 12, 'limit': 100}),
	'zero_results': dict(content='{}', extra_data={'results': 0}),
	'finding': dict(content='Updated finding abc (status).', extra_data={'finding': {'name': 'SQL [injection]'}}),
	'finding_unnamed': dict(content='Updated finding abc.', extra_data={'finding': {'name': ''}, 'attempt': 'x'}),
	'extra': dict(content='Blocked', extra_data={'error': True, 'tool_name': 'run_shell', 'reason': 'no [rule]'}),
	'long_output': dict(content=LONG_OUTPUT),
}


def forget_rendered_styles():
	"""rich keeps the escape codes of a style from its first render, whatever the terminal was then."""
	Style.parse.cache_clear()
	Style._add.cache_clear()


def render():
	"""repr() of every ai_type x variant, with a fixed terminal."""
	env = {k: v for k, v in os.environ.items() if k not in ('NO_COLOR', 'COLORTERM', 'FORCE_COLOR')}
	env.update(TERM='xterm-256color', COLUMNS='100', LINES='24')
	size = os.terminal_size((100, 24))
	forget_rendered_styles()
	try:
		with mock.patch.dict(os.environ, env, clear=True), mock.patch('shutil.get_terminal_size', return_value=size):
			return {
				# rich gives each terminal hyperlink a random id
				f'{ai_type}:{name}': re.sub(
					r'\x1b]8;id=\d+;', '\x1b]8;id=0;', repr(Ai(ai_type=ai_type, **copy.deepcopy(kw))))
				for ai_type in AI_TYPES for name, kw in VARIANTS.items()
			}
	finally:
		forget_rendered_styles()


class TestAiReprSnapshot(unittest.TestCase):

	def test_repr_matches_the_snapshot(self):
		rendered = render()
		if os.environ.get('SECATOR_RECORD_AI_REPR'):
			SNAPSHOT.write_text(json.dumps(rendered, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
		expected = json.loads(SNAPSHOT.read_text())
		self.assertEqual(set(rendered), set(expected))
		for key, value in expected.items():
			with self.subTest(case=key):
				self.assertEqual(rendered[key], value)
