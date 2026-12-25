"""Which mode a user message asks for, and which tools a mode offers to the model."""
import fnmatch
import re

from secator.ai.prompts import MODES, mode_excludes_tool, mode_tool_patterns, normalize_mode, tool_matches_mode
from secator.config import CONFIG
from secator.output_types import Warning
from secator.rich import console

# Cues of the deterministic pass. Only a message with cues for one of scan / chat and none about
# exploitation is settled here: anything else goes to the intent model.
_SCAN_CUES = (
	"scan", "pentest", "pen test", "enumerate", "enumeration", "recon",
	"brute", "bruteforce", "fuzz", "attack", "nmap", "nuclei", "subdomain", "hack",
)
_CHAT_CUES = (
	"summarize", "summary", "explain", "what is", "what are", "what's",
	"how do", "how does", "tell me", "describe", "list the", "show me", "?",
)
_EXPLOIT_CUES = ("exploit", "poc", "proof of concept", "cve-", "vulnerabilit")
# Finding, ranking or listing vulnerabilities is a question, even about "exploitable" ones.
_DISCOVERY_CUES = ("top ", "find ", "which ", "identify", "rank", "how many", "list", "search for", "look for")
# Exploiting as a verb: "exploitable" and "compromised" do not match.
_ACTIVE_EXPLOIT_RE = re.compile(r'\b(?:exploit|pwn|compromise|weaponize)\b')
# Modes that act on targets: a conversation that reached one is not sent back to read-only chat by a question.
_ACTION_MODES = ("scan", "exploit")
_warned = set()   # warnings already printed; forgotten when a tool is registered


def fast_detect_mode(prompt):
	"""``scan`` or ``chat`` for a message that is plainly one of them, else None."""
	text = (prompt or "").strip().lower()
	if not text:
		return "chat"
	has_scan = any(cue in text for cue in _SCAN_CUES)
	has_chat = any(cue in text for cue in _CHAT_CUES)
	if any(cue in text for cue in _EXPLOIT_CUES):
		discovery = has_chat or any(cue in text for cue in _DISCOVERY_CUES)
		return "chat" if discovery and not (has_scan or _ACTIVE_EXPLOIT_RE.search(text)) else None
	if has_scan != has_chat:
		return "scan" if has_scan else "chat"
	return None


def detect_mode(prompt, current, classify):
	"""``(mode, notice)`` for a user message; ``classify(prompt)`` asks the intent model and returns its ``Reply``."""
	mode = fast_detect_mode(prompt)
	notice = f"Detected intent: {mode} (fast-path)"
	if not mode:
		reply = classify(prompt)
		mode = normalize_mode(reply.content)
		notice = f"Detected intent: {mode}"
		if reply.stop != "end":
			mode, notice = "chat", 'Could not detect mode using LLM. Falling back to "chat" mode.'
		elif mode not in MODES:
			mode, notice = current or "chat", ""
	if mode == "chat" and current in _ACTION_MODES:
		return current, f"Keeping {current} mode (auto won't de-escalate to chat)"
	return mode, notice


def _warn_once(key, message):
	if key not in _warned:
		_warned.add(key)
		console.print(Warning(message=message))


def _names(value):
	"""An ``extra_tools`` value (list or comma-separated string) as a list of names and globs."""
	value = value.split(",") if isinstance(value, str) else value or []
	return [str(v).strip() for v in value if v and str(v).strip()]


def resolve_extra_tools(extra_tools=None):
	"""Tool names added on top of the mode: config and run option; a glob only matches external tools."""
	from secator.ai.tools.base import TOOLS_BY_NAME
	names, unknown = [], []
	for entry in dict.fromkeys(_names(CONFIG.addons.ai.extra_tools) + _names(extra_tools)):
		external = [n for n, t in TOOLS_BY_NAME.items() if t.external]
		if entry in TOOLS_BY_NAME:
			matched = [entry]
		elif any(c in entry for c in "*?["):
			matched = [n for n in external if fnmatch.fnmatchcase(n, entry)]
			if not matched:
				_warn_once(("glob", entry), (
					f"extra_tools pattern {entry!r} matches no loaded external AI tool; it adds nothing. "
					f"Loaded external tools: {sorted(external) or 'none'}. Globs match external tools only (templates "
					f"dir / SECATOR_AI_TOOLS_DIRS); add a built-in tool by its exact name."))
		else:
			unknown.append(entry)
			matched = []
		names += [n for n in matched if n not in names]
	if unknown:
		raise ValueError(
			f"extra_tools refers to unknown AI tool(s): {unknown}. Known tools: "
			f"{sorted(TOOLS_BY_NAME)}. Check CONFIG.addons.ai.extra_tools / the run's "
			f"extra_tools (exact names or globs such as 'prefix_*'), and that the tool dir / "
			f"bundle is loaded.")
	return names


def build_tool_schemas(mode, is_subagent=False, backend=None, mode_is_auto=True, extra_tools=None):
	"""Schemas offered to the model in a mode: the mode's tools plus extras, minus what the run withholds."""
	from secator.ai.tools.base import TOOLS
	try:
		from secator.loader import discover_ai_tools
		discover_ai_tools()
	except Exception:  # a broken external tool file must not take the built-in tools down
		pass
	norm = normalize_mode(mode)
	lookup = norm if norm in MODES else "chat"
	patterns = mode_tool_patterns(lookup)
	for pattern in patterns:
		if not str(pattern).startswith("!") and not any(fnmatch.fnmatchcase(t.name, str(pattern)) for t in TOOLS):
			_warn_once((lookup, pattern), f"AI mode {lookup!r}: tools pattern {pattern!r} matches no known tool.")
	extras = set(resolve_extra_tools(extra_tools))
	excluded = set()
	if is_subagent:  # spawns nothing, and keeps the mode it was given unless its parent's follows the work
		excluded |= {"run_subagent", "message_subagent"} | (set() if mode_is_auto else {"change_mode"})
	if not mode_is_auto and mode == "chat":  # a chat the user pinned stays read-only
		excluded.add("change_mode")
	schemas = [
		t.schema for t in TOOLS
		if not t.injected and t.name not in excluded and (
			tool_matches_mode(t.name, patterns, external=t.external)
			or (t.name in extras and not mode_excludes_tool(t.name, patterns)))]
	return schemas + backend.extra_tools()


def print_modes(name=""):
	"""`secator ai --modes [name]`: the modes with what each is for, or one mode with its tools."""
	from types import SimpleNamespace
	from rich.markup import escape
	from rich.table import Table
	from secator.ai.prompts import MODE_ALIASES, MODE_HELP

	def tool_names(mode):  # what the model gets when the mode is pinned with --mode, as in the usage below
		schemas = build_tool_schemas(mode, mode_is_auto=False, backend=SimpleNamespace(extra_tools=list))
		return [schema["function"]["name"] for schema in schemas]
	modes = {"auto": {}, **MODES}
	if name:
		mode = normalize_mode(name)
		if mode not in modes:
			raise ValueError(f"Unknown mode {escape(name)!r}. Available modes: {', '.join(modes)}.")
		modes = {mode: modes[mode]}
	table = Table(show_lines=True)
	table.add_column("Mode", style="bold gold3")
	table.add_column("Description", overflow="fold")
	if name:
		table.add_column("Tools", overflow="fold")
	aliases = {mode: alias for alias, mode in MODE_ALIASES.items()}
	for mode, cfg in modes.items():
		label = mode + (" [dim](default)[/]" if mode == "auto" else "")
		label += f" [dim](alias: {aliases[mode]})[/]" if mode in aliases else ""
		row = [label, MODE_HELP.get(mode) or cfg.get("description", "")]
		if name:
			row.append(", ".join(tool_names(mode)) if mode != "auto" else "those of the mode it picks")
		table.add_row(*row)
	console.print(table)
	mode = next(iter(modes)) if name else "exploit"
	prompt = '"Prove the SQL injection on /login"' if mode == "exploit" else '"<your request>"'
	console.print(
		"\n[bold]Usage[/] [dim](the default is auto; --mode pins one, -p / --prompt gives the first message)[/]\n"
		f"  secator ai example.com --mode {mode} -p {prompt}\n"
		f"  secator x ai example.com --mode {mode} --prompt prompt.md    [dim]# a prompt can be a file[/]")
	if not name:
		console.print('  secator ai --mode chat -p "Summarize the critical findings"')
