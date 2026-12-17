"""Slash commands every front end of the ai task understands, typed where the user writes a message.

A front end adds its own (the TUI's ``/find``); these are the ones that act on the run, so the terminal
menus and the TUI behave the same.
"""
import io
import json
import re
from pathlib import Path

from secator.ai.encryption import SensitiveDataEncryptor

COMMANDS = {
	"/compact": "Summarize the conversation so far to free context",
	"/fallback": "Re-run the last turn on the fallback model",
	"/export": "Save the conversation as Markdown, or HTML with '/export html' (secrets masked)",
	"/name": "Rename this session: /name <new name>",
	"/iterations": "Start a fresh batch of iterations: /iterations reset",
	"/help": "List the commands",
}
ALIASES = {"/retry-fallback": "/fallback"}
RESULT_CHARS = 4000   # characters of a tool result an export keeps
# credentials passed on a command line (`curl -u user:pass`, `--password pass`):
# their value is masked in an export, the host and the user stay
_USER_FLAG = r"(?:^|\s)(?:-u|--user|--proxy-user|-U)\s+"
_PASS_FLAG = r"(?:^|\s)--pass(?:word)?[=\s]+"
_CLI_SECRET = re.compile(
	rf"(?P<k1>{_USER_FLAG}(?P<q1>[\"'])[^:\"']*:)[^\"']*(?P=q1)?"   # -u "user:pass with spaces"
	rf"|(?P<k2>{_USER_FLAG}[^:\s\"']+:)\S+"                   # -u user:pass
	rf"|(?P<k3>{_PASS_FLAG}(?P<q3>[\"']))[^\"']*(?P=q3)?"      # --password "pass with spaces"
	rf"|(?P<k4>{_PASS_FLAG})[^\s\"']\S*")                     # --password pass


def _mask_cli_secret(match):
	quote = match.group("q1") or match.group("q3") or ""
	return next(match.group(key) for key in ("k1", "k2", "k3", "k4") if match.group(key)) + "[SECRET]" + quote


def parse(text):
	"""``(command, argument)`` for a message that is a command, else None."""
	head, _, arg = (text or "").strip().partition(" ")
	command = ALIASES.get(head.lower(), head.lower())
	return (command, arg.strip()) if command in COMMANDS else None


def help_text():
	width = max(len(name) for name in COMMANDS)
	return "\n".join(f"{name.ljust(width)}  {about}" for name, about in COMMANDS.items())


def export(run, fmt="md"):
	"""Write the conversation of ``run`` to its reports folder: real values back, credentials masked.

	Returns the path written. ``fmt`` is ``md`` or ``html``.
	"""
	masker = SensitiveDataEncryptor()

	def show(text):
		text = masker.encrypt_secrets(run.encryptor.decrypt(str(text or "")))
		return _CLI_SECRET.sub(_mask_cli_secret, text)

	lines = [f"# {show(run.context.get('session_name') or 'AI session')}", ""]
	for message in run.history.messages:
		role, content = message.get("role"), message.get("content")
		if isinstance(content, list):   # parts of a multimodal message: the text ones
			content = "\n".join(part.get("text", "") for part in content if isinstance(part, dict))
		if role == "user":
			lines += ["## You", "", show(content), ""]
		elif role == "assistant":
			lines += ["## Assistant", ""] + ([show(content), ""] if content else [])
			for call in message.get("tool_calls") or []:
				fn = call.get("function") or {}
				args = fn.get("arguments") or ""
				if not isinstance(args, str):
					args = json.dumps(args)
				lines += [f"**Tool call** `{fn.get('name', 'tool')}`", "", "```json", show(args), "```", ""]
		elif role == "tool":
			text = show(content)
			if len(text) > RESULT_CHARS:
				text = text[:RESULT_CHARS] + f"\n… ({len(text) - RESULT_CHARS} more characters)"
			lines += ["**Result**", "", "```", text, "```", ""]
	markdown = "\n".join(lines)
	path = Path(run.workspace) / f"session.{'html' if fmt == 'html' else 'md'}"
	if fmt == "html":
		from rich.console import Console
		from rich.markdown import Markdown
		console = Console(record=True, width=110, file=io.StringIO())   # recorded, not printed
		console.print(Markdown(markdown))
		path.write_text(console.export_html(inline_styles=True))
	else:
		path.write_text(markdown)
	return path
