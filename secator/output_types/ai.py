"""AI output type for displaying prompts, responses, summaries, and suggestions."""
import re
import shutil
import time

from collections import defaultdict
from dataclasses import dataclass, field
from io import StringIO
from rich.panel import Panel
from rich.text import Text
from rich.console import Console
from secator.rich import CustomMarkdown as Markdown

from secator.output_types import OutputType
from secator.utils import rich_to_ansi, rich_escape as _s, format_token_count, format_object


_MARKDOWN_PATTERNS = (
	r'^#{1,6}\s+',          # Headers: # Header
	r'\*\*[^*]+\*\*',       # Bold: **text**
	r'^\s*[-*+]\s+',        # Unordered lists: - item
	r'^\s*\d+\.\s+',        # Ordered lists: 1. item
	r'^\s*>\s+',            # Blockquotes: > quote
	r'`[^`]+`',             # Inline code: `code`
	r'```',                 # Code blocks: ```
	r'\[.+\]\(.+\)',        # Links: [text](url)
)


def is_markdown(text: str) -> bool:
	"""Detect if text contains Markdown formatting."""
	return len(text) >= 10 and any(re.search(pattern, text, re.MULTILINE) for pattern in _MARKDOWN_PATTERNS)


def render_markdown_for_rich(text: str, title: str) -> str:
	"""Markdown text rendered in a titled panel, with runs of blank lines collapsed before and after rendering."""
	text = re.sub(r'\n{3,}', '\n\n', text)
	console = Console(file=StringIO(), force_terminal=True, width=shutil.get_terminal_size().columns)
	console.print(Panel(Markdown(text), title=title, title_align="left", border_style="dim", padding=(0, 1)))
	return re.sub(r'(\n\s*){3,}', '\n\n', console.file.getvalue())


def _card(label, action, **kwargs):
	"""Table entry of a type rendered as a one-line card: ``<label><action>(<content> ...)``."""
	return {'label': label, 'color': 'magenta', 'action': action, **kwargs}


# ai_type -> how it renders. `action` makes it a one-line card; `finding` shows the finding's name
# instead of the content, `field` that extra_data value; `style` colors the content; `opts=False` hides
# the options; `result` is the summary after the card, formatted with extra_data; `extra=False` hides the
# extra_data fields of a type that is not a card. Unknown types render
# as `TYPE content`.
AI_TYPES = {
	'prompt': {'label': '❯', 'color': 'red'},
	'response': {'label': '🧠', 'color': 'white'},
	'chat_compacted': {'label': '📦', 'color': 'orange3'},
	'task': _card('🟢', 'Task', style='bold gold3'),
	'workflow': _card('🟢', 'Workflow', style='bold dark_orange3'),
	'scan': _card('🟢', 'Scan'),
	'shell': _card('🟢', 'Shell'),
	'add_finding': _card('🟢', 'Add finding'),
	'mark_vuln_exploited': _card('💥', 'Marked exploited', finding=True),
	'mark_vuln_false_positive': _card('🟡', 'Marked false positive', finding=True),
	'mark_vuln_exploit_failed': _card('🛡️', 'Marked exploit-failed', finding=True),
	'mark_vuln_exploit_in_progress': _card('⚔️', 'Exploiting', finding=True),
	'mark_vuln_fixed': _card('✅', 'Marked fixed', finding=True),
	'update_finding': _card('✏️', 'Updated finding', finding=True),
	'add_note': _card('📝', 'Note'),
	'plan': _card('📋', 'Plan', result='{done}/{total} done'),
	'list_runners': _card('📋', 'Runners', result='{count} found'),
	'web_search': _card('🔎', 'Search', result='{count} results via {engine}'),
	'fetch_url': _card('🌐', 'Fetch', field='url', result='{status} {title}'),
	'permission': _card('🔐', 'Ask'),
	'mode_changed': _card('↻', 'Mode'),
	'model_changed': _card('↻', 'Model', result='from {from} ({reason})'),
	'message_blocked': {'label': '⛔', 'color': 'orange3'},
	'note': {'label': 'ℹ', 'color': 'gray42'},
	'wake': {'label': '⏰ Woken:', 'color': 'gray42', 'extra': False},
	'add_vuln_poc': _card('💥', 'Add vuln poc'),  # only in older transcripts
	'shell_output': {'label': '◀', 'color': 'dim white'},
	'query': _card('🟢', 'Query'),
	'stopped': {'label': '🛑', 'color': 'orange3', 'action': 'Done'},
	'follow_up': {'label': '[FOLLOW UP]', 'color': 'orange3'},  # only in older transcripts
	'steer': {'label': '[STEER]', 'color': 'cyan'},
	'background_job': _card('⏳', 'Background', field='description', result='{job_id} {status}'),
	'subagent': _card('🤖', 'Subagent', field='subagent', opts=False),  # the card of a task with a `subagent`
}

# Types with no console rendering.
HIDDEN_TYPES = ('token_usage', 'tool_result', 'usage', 'pii_map', 'turn_completed', 'model_note')

# extra_data keys shown in the header of a prompt or response, not as extra fields.
USAGE_KEYS = ('iteration', 'max_iterations', 'tokens', 'cost', 'context_window', 'by_role', 'prompt_tokens',
              'completion_tokens', 'cached_tokens', 'cache_write_tokens', 'provider_cost')


@dataclass
class Ai(OutputType):
	"""Output type for AI-generated content with markdown support."""
	content: str
	ai_type: str = field(default='response')
	mode: str = field(default='', compare=False)
	model: str = field(default='', compare=False)
	extra_data: dict = field(default_factory=dict, compare=False)
	summary: bool = field(default=False, compare=False)
	status: str = field(default='', compare=False)
	answer: str = field(default='', compare=False)
	choices: list = field(default_factory=list, compare=False)
	# For a stopped pause: whether the user may pick several of `choices` or exactly one.
	multiple: bool = field(default=False, compare=False)
	message: dict = field(default_factory=dict, compare=False)
	_source: str = field(default='', repr=True, compare=False)
	_type: str = field(default='ai', repr=True)
	_timestamp: int = field(default_factory=lambda: time.time(), compare=False)
	_uuid: str = field(default='', repr=True, compare=False)
	_context: dict = field(default_factory=dict, repr=True, compare=False)
	_duplicate: bool = field(default=False, repr=True, compare=False)
	_related: list = field(default_factory=list, compare=False)

	_table_fields = ['ai_type', 'mode', 'content']
	_sort_by = ('_timestamp',)

	def _compare_key(self):
		"""A ``response`` or ``usage`` item records one model call: two are never duplicates, whatever their content."""
		key = super()._compare_key()
		return key + (self._uuid, self._timestamp) if self.ai_type in ('response', 'usage') else key

	def __repr__(self) -> str:
		if self.ai_type in HIDDEN_TYPES:
			return ' '
		kind = 'subagent' if self.extra_data.get('subagent') else self.ai_type
		cfg = AI_TYPES.get(kind, {'label': self.ai_type.upper(), 'color': 'white'})
		is_turn = self.ai_type in ('response', 'prompt')
		header = self._header(cfg, is_turn)
		if 'action' in cfg:
			return rich_to_ansi(self._card_line(header, cfg))
		if self.ai_type == 'shell_output':
			return self._output_panel(header)
		suffix = ''
		usage = self._usage() if is_turn else ''
		if usage:
			suffix += f' [gray42]{usage}[/]'
		extra = [f'[bold yellow]{_s(k)}[/]: [yellow]{_s(v)}[/]' for k, v in self.extra_data.items()
		         if k not in USAGE_KEYS and cfg.get('extra', True)]
		if extra:
			suffix += f'  {", ".join(extra)}'
		if self.ai_type == 'response' or is_markdown(self.content):
			return '\n' + render_markdown_for_rich(self.content, title=header + suffix).rstrip()
		body = _s(self.content.replace('\n', '\n    '))
		line = f'[on gray19] {header} {body} [/]' if self.ai_type == 'prompt' else f'{header} {body}'
		return '\n' + rich_to_ansi(line + suffix)

	def _header(self, cfg, is_turn):
		"""The colored label; a prompt or response adds its iteration and its session or subagent name."""
		label = cfg['label']
		if is_turn and 'iteration' in self.extra_data:
			iteration, max_iter = self.extra_data['iteration'], self.extra_data.get('max_iterations', '')
			label += f' [gray42]({iteration}/{max_iter})[/]' if max_iter else f' [gray42]({iteration})[/]'
		header = rf'[bold {cfg["color"]}]{label}[/]'
		subagent = self._context.get('subagent')
		session_name = self._context.get('session_name') or self._context.get('name')
		if is_turn and (session_name or subagent):
			name = _s(session_name or (subagent if isinstance(subagent, str) else 'subagent'))
			header += f' [bold orange4]{name}[/]'
		return header

	def _usage(self):
		"""Tokens (out of the context window, per role) and cost of a prompt or response."""
		extra = self.extra_data
		tokens, cost, by_role = extra.get('tokens'), extra.get('cost'), extra.get('by_role') or {}
		if not (tokens or cost):
			return ''
		parts = []
		if tokens:
			icon = 'arrow_down' if self.ai_type == 'response' else 'arrow_up'
			part = format_token_count(tokens, icon=icon, compact=True)
			if extra.get('context_window'):
				part += f'/[dim red]{format_token_count(extra["context_window"], compact=True)}[/]'
			parts.append(f' • {part}')
		roles = [
			f'[orange4]{role}[/]:{format_token_count(by_role[role], compact=True)}'
			for role in ('system', 'user', 'assistant', 'tool') if role in by_role]
		if roles:
			parts.append(f'({" | ".join(roles)})')
		if cost:
			parts.append(f'- ${cost:.4f}')
		return ' '.join(parts)

	def _card_line(self, header, cfg):
		"""One-line card of a tool call: what ran, on which targets, with which options and results."""
		extra = self.extra_data
		content = _s(self.content)
		finding = extra.get('finding')
		if cfg.get('finding') and isinstance(finding, dict) and finding.get('name'):
			content = _s(finding['name'])
		elif extra.get(cfg.get('field')):
			content = _s(str(extra[cfg['field']]))
		if 'style' in cfg:
			content = f'[{cfg["style"]}]{content}[/]'
		targets = extra.get('targets')
		if targets:
			content += f' on [cyan]{targets[0]}[/]' if len(targets) == 1 else f' on {format_object(targets, "cyan")}'
		if extra.get('opts') and cfg.get('opts', True):
			content += f' with opts{format_object(extra["opts"], "yellow")}'
		line = f'{header}[bold blue]{cfg["action"]}[/]({content})'
		if 'result' in cfg:
			summary = cfg['result'].format_map(defaultdict(str, extra)).strip()
			line += f' -> [yellow]{_s(summary)}[/]' if summary else ''
		elif extra.get('results') is not None:
			line += f' -> [yellow]{_s(extra["results"])} results[/]'
		if extra.get('limit') is not None:
			line += f' ([dim yellow]limit: {_s(extra["limit"])}[/])'
		return line

	def _output_panel(self, header, max_lines=3):
		"""Shell output as a dim panel: the first lines, each capped to the terminal width."""
		width = shutil.get_terminal_size().columns
		max_width = width - 6  # panel borders and padding
		lines = self.content.split('\n')
		shown = [line[:max_width - 5] + '[...]' if len(line) > max_width else line for line in lines[:max_lines]]
		if len(lines) > max_lines:
			shown.append(f'… +{len(lines) - max_lines} lines')
		console = Console(file=StringIO(), force_terminal=True, width=width)
		console.print(Panel(
			Text('\n'.join(shown), style='gray42'), title=header, title_align='left', border_style='gray42',
			padding=(0, 1)))
		return console.file.getvalue().rstrip()
