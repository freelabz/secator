"""Slash commands every front end of the ai task understands, typed where the user writes a message.

A front end adds its own (the TUI's ``/find``); these are the ones that act on the run, so the terminal
menus and the TUI behave the same.
"""
import io
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from secator.ai.encryption import SensitiveDataEncryptor


class Action(Enum):
	"""What an ``Answer`` asks the agent for instead of answering the prompt."""
	COMPACT = "compact"     # compact the history, then ask again
	FALLBACK = "fallback"   # re-run the last turn on the fallback model
	RESET = "reset"         # a fresh batch of iterations, and go on
	WAKE = "wake"           # background jobs ended: the model reports them (the prompt is withdrawn)
	STEERS = "steers"       # the user sent messages instead of answering (``Answer.steers``)


@dataclass(frozen=True)
class Command:
	"""One slash command: how it is typed, its help, and what it does."""
	summary: str              # one line, listed by the help
	details: str = ""         # the longer help of the command
	args: str = ""            # argument synopsis ("" when it takes none)
	keyword: str = ""         # the one word it must be typed with, if any
	action: Optional[Action] = None   # asked of the agent, as the answer to the end-of-turn prompt
	aliases: tuple = ()

	@property
	def synopsis(self):
		return self.keyword or self.args


RESULT_CHARS = 4000   # characters of a tool result an export keeps
EXPORT_FORMATS = ("md", "html")
COMMANDS = {
	"/compact": Command(
		"summarize the conversation so far to free context",
		"Replaces the older turns with a summary the model writes (one billed model call); the latest turns stay "
		"as they are. At the end of a turn it runs at once; while the agent works, at its next step. Offered when "
		"the context passes 50% and 75% of the window.",
		action=Action.COMPACT),
	"/fallback": Command(
		"re-run the last turn on the fallback model",
		"Sends the last turn again, with the whole conversation, to the fallback model (--fallback-model / "
		"addons.ai.fallback_model), without the reply the model declined it with. The fallback stays on for the "
		"rest of this turn; your next message goes back to your model. Most refusals, content blocks and outages "
		"already fail over on their own: this is the manual way for the ones that do not.",
		action=Action.FALLBACK, aliases=("/retry-fallback",)),
	"/export": Command(
		"save the conversation as Markdown (default) or HTML, secrets masked",
		"Writes session.md or session.html to the session's reports folder: every message, tool call and tool "
		f"result (long results cut at {RESULT_CHARS} characters), hosts shown as they are, keys, tokens and "
		"passwords masked.",
		args=f"[{'|'.join(EXPORT_FORMATS)}]"),
	"/name": Command("rename the conversation", "Shown on the input box's top rule and saved with the session.",
	                 args="<name>"),
	"/iterations": Command(
		"grant a fresh batch of iterations and continue",
		"At the end-of-turn prompt after the run reached its iteration cap, `/iterations reset` grants a fresh "
		"batch (the mode's cap) and continues with no message. Sending any message continues too; this is the "
		"no-message way to let the run keep going.",
		keyword="reset", action=Action.RESET),
	"/help": Command(
		"list the commands and keys, or show one command's details",
		"Without an argument: every slash command and the keyboard shortcuts. With one (e.g. /help name): that "
		"command's usage and details.",
		args="[command]"),
}
ALIASES = {alias: name for name, command in COMMANDS.items() for alias in command.aliases}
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
	"""``(command, argument)`` for a message that is a command, aliases resolved; else None."""
	head, _, arg = (text or "").strip().partition(" ")
	command = ALIASES.get(head.lower(), head.lower())
	return (command, arg.strip()) if command in COMMANDS else None


def usage(name):
	"""How ``name`` is typed."""
	synopsis = COMMANDS[name].synopsis
	return f"Usage: {name} {synopsis}" if synopsis else f"Usage: {name}"


def misuse(name, arg):
	"""The usage of ``name`` when ``arg`` is not what it must be typed with, else ''."""
	keyword = COMMANDS[name].keyword
	return usage(name) if keyword and arg.lower() != keyword else ""


def help_text():
	listed = {f"{name} {command.synopsis}".strip(): command.summary for name, command in COMMANDS.items()}
	width = max(len(typed) for typed in listed)
	return "\n".join(f"{typed.ljust(width)}  {summary}" for typed, summary in listed.items())


def export(run, fmt="md"):
	"""Write the conversation of ``run`` to its reports folder: real values back, credentials masked.

	Returns the path written. ``fmt`` is one of ``EXPORT_FORMATS``, else ``ValueError``.
	"""
	if fmt not in EXPORT_FORMATS:
		raise ValueError(usage("/export"))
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
