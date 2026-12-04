"""Panels of the `litellm` debug: each model request and response."""
import json

from rich.console import Group
from rich.panel import Panel
from rich.pretty import Pretty
from rich.text import Text

from secator.ai.llm import _merge_choices
from secator.config import CONFIG
from secator.rich import CustomMarkdown as Markdown, console

_DEBUG_MAX_CHARS = 2000


def _debug_clip(text):
	if "litellm.raw" in CONFIG.debug or len(text) <= _DEBUG_MAX_CHARS:
		return text
	return text[:_DEBUG_MAX_CHARS] + f"\n\n... ({len(text) - _DEBUG_MAX_CHARS} chars truncated)"


def _debug_message_panel(msg, count, total):
	"""One request message as a panel."""
	role = msg.get("role", "")
	style = {"system": "blue", "user": "green", "assistant": "red", "tool": "yellow"}.get(role, "white")
	content = msg.get("content") or ""
	content = _debug_clip(content.strip() if isinstance(content, str) else str(content))
	renderable, title_extra = Text(content), ""
	if role == "assistant":
		calls = [
			f"**tool_call**: `{tc.get('function', {}).get('name', '')}({tc.get('function', {}).get('arguments', '')})`"
			for tc in msg.get("tool_calls") or []]
		renderable = Markdown("\n\n".join(([content] if content else []) + calls))
	elif role == "tool":
		title_extra = f" [dim]{msg.get('name', msg.get('tool_call_id', ''))}[/]"
		try:
			renderable = Pretty(json.loads(content))
		except (ValueError, TypeError):
			pass
	title = f"[bold {style}]{msg.get('role', 'unknown').upper()}[/]{title_extra} [dim]({count}/{total})[/]"
	return Panel(renderable, title=title, border_style=style)


def _debug_callbacks():
	"""LiteLLM callbacks printing each request (its new messages only) and each response."""
	from litellm.integrations.custom_logger import CustomLogger

	class LLMCallbackHandler(CustomLogger):
		_last_message_count = 0

		def log_pre_api_call(self, model, messages, kwargs):
			total = len(messages)
			# A list that did not grow is another conversation (intent detection, compaction): show it all.
			hidden = self._last_message_count if total > self._last_message_count else 0
			if total > self._last_message_count:
				self._last_message_count = total
			panels = [Text(f"... {hidden} previous message(s) hidden ...", style="dim")] if hidden else []
			panels += [_debug_message_panel(msg, i, total) for i, msg in enumerate(messages, 1) if i > hidden]
			console.print(Panel(
				Group(*panels), title=f"[bold white]LLM REQUEST[/] [dim]({total} messages)[/]", border_style="white"))

		def log_success_event(self, kwargs, response_obj, start_time, end_time):
			if not response_obj.choices:
				return
			content, tool_calls, _ = _merge_choices(response_obj.choices)
			parts = ([content] if content else []) + [
				f"**tool_call**: `{tc.function.name}({tc.function.arguments})`" for tc in tool_calls]
			text = _debug_clip("\n\n".join(parts) or "(empty response)")
			console.print(Panel(Markdown(text), title="[bold red]LLM RESPONSE[/]", border_style="red"))

	return [LLMCallbackHandler()]
