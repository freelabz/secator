"""System prompt assembly and the mode registry.

Prompt files are Markdown with a YAML frontmatter header, stripped before rendering:

* ``name``: the file stem.
* ``type``: ``mode`` (a system prompt), ``partial`` (pulled in by a ``${name}`` include),
  ``injected`` (appended at build time, e.g. ``stop``) or ``utility`` (standalone).
* ``description``: one line; for a mode, what the mode does (shown in its banner).

``type: mode`` files also define the mode itself:

* ``modes``: the mode(s) the prompt serves.
* ``tools``: fnmatch globs over built-in tool names (``!pat`` excludes); default all.
* ``max_iterations``: optional floor for the iteration budget.
* ``order``: position of the mode in listings.
"""
# flake8: noqa: E501
import fnmatch
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple
from string import Template

import yaml

PROMPTS_DIR = Path(__file__).parent / "prompts"
SECATOR_DIR = Path(__file__).parent.parent
TASKS_PATH = SECATOR_DIR / "tasks"
WORKFLOWS_PATH = SECATOR_DIR / "configs" / "workflows"
PROFILES_PATH = SECATOR_DIR / "configs" / "profiles"

# Items the model gets in one page, from a tool result or a workspace query (the query
# backends' default page size). A result at this cap is incomplete and says how to get the rest.
AI_MAX_RESULTS = 100

OPTION_FORMATS = """header|key1:value1;;key2:value2|Multiple headers separated by ;;
cookie|name1=val1;name2=val2|Standard cookie format
proxy|http://host:port|HTTP/SOCKS proxy URL
wordlist|name_or_path|Use predefined name or file path
ports|1-1000,8080,8443|Comma-separated ports or ranges"""


PROMPT_TYPES = ("mode", "partial", "injected", "utility")

_FRONTMATTER = re.compile(r'^---\s*\n(.*?)\n---\s*\n?', re.DOTALL)


def split_frontmatter(text: str) -> Tuple[Dict[str, Any], str]:
	"""``(frontmatter, body)`` of a prompt file; the body is returned verbatim."""
	match = _FRONTMATTER.match(text)
	if not match:
		return {}, text
	meta = yaml.safe_load(match.group(1)) or {}
	if not isinstance(meta, dict):
		meta = {}
	return meta, text[match.end():]


def load_prompt_meta(path: str) -> Dict[str, Any]:
	"""The frontmatter of a prompt file (``{}`` when it has none)."""
	meta, _ = split_frontmatter((PROMPTS_DIR / path).read_text())
	return meta


def load_prompt(path: str) -> str:
	"""The body of a prompt file, each ``${name}`` replaced by the body of ``constraints/<name>.md``."""
	_, content = split_frontmatter((PROMPTS_DIR / path).read_text())

	common_dir = PROMPTS_DIR / "constraints"
	available = {f.stem for f in common_dir.glob("*.md")}

	def _resolve(match):
		name = match.group(1)
		if name in available:
			_, body = split_frontmatter((common_dir / f"{name}.md").read_text())
			return body.rstrip()
		return match.group(0)  # a Template variable, substituted later

	return re.sub(r'\$\{(\w+)\}', _resolve, content)


def _load_modes() -> Dict[str, dict]:
	"""The mode registry: one entry per ``modes/*.md`` prompt whose frontmatter says ``type: mode``."""
	modes = []
	for path in (PROMPTS_DIR / "modes").glob("*.md"):
		rel = f"modes/{path.name}"
		meta = load_prompt_meta(rel)
		if meta.get("type") != "mode":
			continue
		cfg = {
			"system_prompt": Template(load_prompt(rel)),
			"description": meta["description"],
			"tools": list(meta.get("tools") or ["*"]),
		}
		if "max_iterations" in meta:
			cfg["max_iterations"] = meta["max_iterations"]
		modes.append((meta["order"], meta["name"], cfg))
	return {name: cfg for _, name, cfg in sorted(modes)}


MODES = _load_modes()


def mode_tool_patterns(mode: str) -> List[str]:
	"""The ``tools`` patterns of a mode (default: all tools)."""
	return MODES.get(normalize_mode(mode), {}).get("tools", ["*"])


def mode_excludes_tool(tool_name: str, patterns: List[str]) -> bool:
	"""Whether a ``!pattern`` of a mode excludes the tool, built-in or not."""
	for pat in patterns:
		p = str(pat)
		if p.startswith("!") and fnmatch.fnmatchcase(tool_name, p[1:]):
			return True
	return False


def tool_matches_mode(tool_name: str, patterns: List[str], external: bool = False) -> bool:
	"""Whether a built-in tool is exposed by a mode's patterns. External tools never are: they are opted in by name."""
	if external:
		return False
	includes = [str(p) for p in patterns if not str(p).startswith("!")]
	if not any(fnmatch.fnmatchcase(tool_name, p) for p in includes):
		return False
	return not mode_excludes_tool(tool_name, patterns)


def build_mode_banner(mode: str, mode_config: dict = None) -> str:
	"""The ``<current_mode>`` block that opens the system prompt."""
	cfg = mode_config or MODES.get(mode, {})
	desc = cfg.get("description")
	line = f"You are operating in {mode.upper()} mode"
	line += f": {desc}." if desc else "."
	if tool_matches_mode("change_mode", cfg.get("tools", [])):
		line += (" You are ALREADY in this mode — do NOT call change_mode to re-enter it; "
		         "change_mode only moves UP to a more capable mode and cannot de-escalate.")
	return f"<current_mode>\n{line}\n</current_mode>"


# Former mode names, still found in stored sessions and passed by older callers.
MODE_ALIASES = {"attack": "scan"}


def normalize_mode(mode):
	"""The current name of a mode (``attack`` is ``scan``)."""
	mode = (mode or "").strip().lower() if isinstance(mode, str) else mode
	return MODE_ALIASES.get(mode, mode)


def get_mode_config(mode: str) -> dict:
	"""The registry entry of a mode (aliases resolved), or chat's for an unknown one."""
	return MODES.get(normalize_mode(mode), MODES["chat"])


def _format_opt_type(opt_config: dict) -> str:
	"""The type of an option, as shown in the library reference."""
	opt_type = opt_config.get('type', 'flag' if opt_config.get('is_flag') else 'unknown')
	if isinstance(opt_type, type):
		opt_type = opt_type.__name__
	return str(opt_type)


def _build_runner_reference(config_type: str) -> str:
	"""One line per task or workflow: ``name|description|[tags]|options|meta:names``."""
	from secator.loader import get_configs_by_type
	from secator.template import get_config_options

	lines = []
	runner_refs = get_configs_by_type(config_type)
	for r in sorted(runner_refs, key=lambda x: x.name):
		desc = getattr(r, 'long_description', '') or getattr(r, 'description', '') or ''
		desc = desc.strip().split('\n')[0][:50]
		tags = getattr(r, 'tags', []) or []
		tags_str = f"[{','.join(tags)}]" if tags else ""
		opts = get_config_options(r)
		non_meta = []
		meta_names = []
		for opt_name, opt_config in opts.items():
			opt_name = opt_name.replace('-', '_')
			if opt_config.get('prefix') == 'Meta':
				meta_names.append(opt_name)
			else:
				non_meta.append(f"{opt_name}({_format_opt_type(opt_config)})")
		line = f"{r.name}|{desc}|{tags_str}|{','.join(non_meta)}"
		if meta_names:
			line += f"|meta:{','.join(meta_names)}"
		lines.append(line)

	return "\n\n".join(lines)


def build_meta_options_reference() -> str:
	"""``name(type)`` of every meta option of the tasks and workflows."""
	from secator.loader import get_configs_by_type
	from secator.template import get_config_options

	meta_opts = {}
	for config_type in ('task', 'workflow'):
		for r in get_configs_by_type(config_type):
			opts = get_config_options(r)
			for k, v in opts.items():
				k = k.replace('-', '_')
				if v.get('prefix') == 'Meta' and k not in meta_opts:
					meta_opts[k] = _format_opt_type(v)

	return ",".join(f"{k}({v})" for k, v in sorted(meta_opts.items()))


def build_tasks_reference() -> str:
	"""The library reference lines of the tasks."""
	return _build_runner_reference('task')


def build_workflows_reference() -> str:
	"""The library reference lines of the workflows."""
	return _build_runner_reference('workflow')


def build_profiles_reference() -> str:
	"""One ``name|description`` line per profile."""
	from secator.loader import get_configs_by_type
	profiles = get_configs_by_type('profile')
	lines = []
	for p in sorted(profiles, key=lambda x: x.name):
		desc = getattr(p, 'description', '') or ''
		lines.append(f"{p.name}|{desc}")
	return "\n".join(lines)


def build_wordlists_reference() -> str:
	"""The configured wordlist names, and a note on remote wordlists."""
	from secator.config import CONFIG
	lines = []
	if CONFIG.wordlists.templates:
		for name in sorted(CONFIG.wordlists.templates.keys()):
			lines.append(name)
	lines.append("")
	lines.append("You can also use any remote wordlist URL directly (e.g. from GitHub raw URLs).")
	lines.append("Pick or find wordlists appropriate for the task: LFI, XSS, SQLi, directory brute-force, etc.")
	return "\n".join(lines)


def _type_name(tp) -> str:
	"""The name of a dataclass field type."""
	type_names = {str: 'str', int: 'int', float: 'float', dict: 'dict', list: 'list', bool: 'bool'}
	if tp in type_names:
		return type_names[tp]
	origin = getattr(tp, '__origin__', None)
	if origin in type_names:
		return type_names[origin]
	return getattr(tp, '__name__', str(tp))


def build_output_types_reference() -> str:
	"""One ``name|field(type),...`` line per finding type."""
	from secator.output_types import FINDING_TYPES
	lines = []
	for cls in FINDING_TYPES:
		name = cls.get_name()
		if hasattr(cls, '__dataclass_fields__'):
			fields = ",".join(
				f"{f.name}({_type_name(f.type)})"
				for f in cls.__dataclass_fields__.values()
				if not f.name.startswith('_')
			)
		else:
			fields = ""
		lines.append(f"{name}|{fields}")
	return "\n".join(lines)


def build_query_types() -> str:
	"""The ``_type`` values a workspace query can filter on."""
	from secator.output_types import FINDING_TYPES
	return ", ".join(cls.get_name() for cls in FINDING_TYPES)


def build_scope_section(in_scope=None, out_of_scope=None) -> str:
	"""The ``<scope>`` block listing in-scope and out-of-scope targets, or ``''`` without a scope."""
	from secator.scope import as_scope_list
	in_scope = as_scope_list(in_scope)
	out_of_scope = as_scope_list(out_of_scope)
	if not in_scope and not out_of_scope:
		return ""
	lines = ["<scope>"]
	if in_scope:
		lines.append("In-scope targets — stay within these. When a host is in scope by name, use the hostname, not its resolved IP, unless that exact IP is also listed:")
		lines.extend(f"- {t}" for t in in_scope)
	if out_of_scope:
		lines.append("Out-of-scope targets — never touch these:")
		lines.extend(f"- {t}" for t in out_of_scope)
	lines.append("</scope>")
	return "\n".join(lines)


# Host facts (OS, package manager, sudo) do not change within a process: probed once.
_SHELL_ENV_CACHE: Dict[bool, List[str]] = {}


def _sudo_status_lines() -> List[str]:
	"""What the model may do with sudo on this host, found without ever prompting."""
	import os
	import shutil
	import subprocess
	if hasattr(os, "geteuid") and os.geteuid() == 0:
		return ["Privileges: running as root — no sudo needed."]
	try:
		from secator.config import CONFIG
		if CONFIG.security.sudo_password:
			return ["Privileges: non-root; sudo available via a configured password (security.sudo_password)."]
	except Exception:
		pass
	if shutil.which("sudo") is None:
		return ["Privileges: non-root and sudo is NOT installed — do not use sudo; run only commands that work unprivileged."]
	try:
		# `sudo -n` fails instead of prompting.
		rc = subprocess.run(
			["sudo", "-n", "true"],
			stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
		).returncode
		if rc == 0:
			return ["Privileges: non-root; passwordless sudo IS available."]
	except Exception:
		pass
	return [
		"Privileges: non-root; sudo requires a password and none is configured. Do NOT run sudo "
		"commands — they fail fast in this non-interactive session (no password prompt). Prefer an "
		"unprivileged alternative, or ask the user to enable passwordless sudo or set "
		"SECATOR_SECURITY_SUDO_PASSWORD.",
	]


def _host_shell_env_lines() -> List[str]:
	"""The host's OS, package manager and sudo status."""
	lines = ["Shell environment: this host — run_shell commands execute directly on it."]
	try:
		from secator.installer import get_distro_config
		d = get_distro_config()
		system = getattr(d, "system", "") or ""
		name = getattr(d, "name", "") or ""
		pm_name = getattr(d, "pm_name", "") or ""
		pm_installer = getattr(d, "pm_installer", "") or ""
		os_line = f"Operating system: {system}" + (f" ({name})" if name else "")
		lines.append(os_line + ".")
		if pm_installer:
			lines.append(f"Package manager: {pm_name} — install packages with `{pm_installer} <pkg>`.")
		elif pm_name:
			lines.append(f"Package manager: {pm_name}.")
		else:
			lines.append("Package manager: unknown — detect it before installing anything.")
	except Exception:
		lines.append("Package manager: unknown — detect it before installing anything.")
	lines.extend(_sudo_status_lines())
	return lines


def build_session_context(isolated: bool = False) -> str:
	"""The ``<session_context>`` block: today's date and where run_shell runs.

	The date has no time of day: the block is part of the cached prompt prefix.
	"""
	from datetime import datetime, timezone
	lines = [
		"<session_context>",
		f"Current date (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d')}. "
		"Run `date` for the exact current time.",
	]
	if isolated:
		lines += [
			"Shell environment: this run's sandbox container — run_shell runs there, not on the host "
			"(image, package manager and install commands: see <shell_environment>).",
		]
	else:
		if isolated not in _SHELL_ENV_CACHE:
			_SHELL_ENV_CACHE[isolated] = _host_shell_env_lines()
		lines += _SHELL_ENV_CACHE[isolated]
	lines.append("</session_context>")
	return "\n".join(lines)


# The default sandbox image (`-lite`, Alpine) runs unprivileged with sudo for `apk add` only. Any
# other image is unknown when the prompt is built: the model is told to detect its OS once.
_DEFAULT_SANDBOX_REPO = "freelabz/secator"


def build_sandbox_packages(image: str) -> str:
	"""How to install packages in the sandbox image."""
	java_run = 'run_shell(command="java -jar $runner_dir/.outputs/<tool>/<tool>.jar")'
	repo, _, tag = image.split("@", 1)[0].partition(":")
	if repo == _DEFAULT_SANDBOX_REPO and tag.endswith("-lite"):
		return (
			'- System packages / runtimes (Alpine, unprivileged user: apk via sudo):   '
			'run_shell(command="sudo apk add --no-cache go rust cargo nmap-scripts")\n'
			'- Java tools:   run_shell(command="sudo apk add --no-cache openjdk17-jre-headless"), then ' + java_run
		)
	return (
		"- System packages / runtimes: this image's package manager is not known in advance: run "
		"`cat /etc/os-release; id -u` once, then use its manager (`apk add --no-cache`, "
		"`apt-get install -y`, `dnf install -y`), prefixed with `sudo` when you are not root.\n"
		"- Java tools: install a headless JRE with that manager (e.g. openjdk17-jre-headless, "
		"default-jre-headless or java-17-openjdk-headless), then " + java_run
	)


def build_sandbox_loopback() -> str:
	"""The loopback rule of the sandbox, as the permission engine enforces it."""
	from secator.ai.guardrails.targets import sandbox_has_private_loopback
	if sandbox_has_private_loopback():
		return (
			"The sandbox has its own network namespace, so its loopback (127.0.0.1, ::1, localhost) is\n"
			"its own: a lab or PoC service you start there can be reached on loopback from run_shell\n"
			"without an approval prompt, unless a deny rule or out_of_scope entry covers it."
		)
	return (
		"The sandbox shares another network namespace (host or container networking), so loopback\n"
		"(127.0.0.1, ::1, localhost) is scoped like any other target."
	)


def build_shell_environment(isolated: bool) -> str:
	"""The ``<shell_environment>`` block for where run_shell runs: the sandbox container or the host."""
	if not isolated:
		return load_prompt("constraints/shell_host.md")
	from secator.ai.tools._sandbox import _sandbox_image
	image = _sandbox_image()
	return Template(load_prompt("constraints/shell_sandbox.md")).safe_substitute(
		sandbox_image=image, sandbox_packages=build_sandbox_packages(image),
		sandbox_loopback=build_sandbox_loopback())


def build_subagent_permissions(engine, isolated: bool = False, max_unapproved: int = 0) -> str:
	"""The ``<subagent_permissions>`` block: what a subagent may do under ``engine``, so it does not try the rest."""
	env = engine.envelope()

	def _fmt(rule_type, category="allow"):
		values = env[category].get(rule_type) or []
		return "any" if "*" in values else (", ".join(values) or "none")

	denied = "; ".join(f"{rt}: {', '.join(values)}" for rt, values in env["deny"].items() if values) or "none"
	sandbox = "any (run_shell runs in a sandbox container)"
	stop_rule = (
		f" After {max_unapproved} actions in a row are denied for lack of approval, you are stopped and what "
		f"was blocked is handed back to the parent agent." if max_unapproved > 0 else "")
	return Template(load_prompt("constraints/subagent_permissions.md")).safe_substitute(
		shell=sandbox if isolated else _fmt("shell"),
		targets=_fmt("target"),
		read=sandbox if isolated else _fmt("read"),
		write=sandbox if isolated else _fmt("write"),
		tasks=_fmt("task"),
		workflows=_fmt("workflow"),
		denied=denied,
		stop_rule=stop_rule,
	).strip()


def build_contribute_deliverable(backend=None) -> str:
	"""The ``<deliverable>`` block of contribute mode: open a change request from a local run, else paste the files."""
	name = backend.__class__.__name__ if backend is not None else "CLIBackend"
	interactive = getattr(backend, "interactive", True) if backend is not None else True
	is_local = interactive and name in ("CLIBackend", "TUIBackend")
	inline = (
		"Paste EVERY file you produced inline in your final message, each as a fenced code block "
		"headed by a comment with its intended path RELATIVE TO THE SECATOR REPO — e.g.\n"
		"```python\n# secator/tasks/manspider.py\n<file contents>\n```\n"
		"```json\n# tests/fixtures/manspider_output.json\n<anonymized fixture>\n```\n"
		"Cover the task/config file, the fixtures, and the test wiring (tests/integration/inputs.py "
		"+ outputs.py). The user copies these into their own clone and opens the PR."
	)
	if is_local:
		return (
			"<deliverable>\n"
			"You are on the user's OWN machine. Write the finished files into their Secator checkout, "
			"then — if they want to contribute — OFFER to fork `freelabz/secator`, apply the files on a "
			"branch, and open the PR for them (use `gh`; if not authenticated, ask the user to run "
			"`gh auth login` / provide GitHub credentials). If they decline the PR, fall back to pasting "
			"the files inline:\n" + inline + "\n</deliverable>"
		)
	return (
		"<deliverable>\n"
		"You are running on the hosted platform in a DISPOSABLE sandbox — you CANNOT open a PR from here "
		"and must not try. " + inline + "\n</deliverable>"
	)


def get_system_prompt(mode: str, workspace_path: str = "", backend=None, in_scope=None, out_of_scope=None,
                      isolated=None, is_subagent: bool = False, workspace_name=None, workspace_id=None,
                      context_includes=None, subagent_permissions: str = "") -> str:
	"""The system prompt of a mode.

	``isolated`` picks the shell environment block (None: the configured default, and no session
	context block, for a prompt that does not depend on the day or the host).
	"""
	mode = normalize_mode(mode)
	if mode not in MODES:
		from secator.rich import console
		from secator.output_types import Warning
		console.print(Warning(message=f"Unknown mode {mode!r}, falling back to 'chat'. Valid modes: {list(MODES.keys())}"))
		mode = "chat"

	mode_config = MODES[mode]
	system_prompt = mode_config["system_prompt"]
	ws = workspace_path or "<workspace>"

	subst = dict(query_types=build_query_types(), output_types_reference=build_output_types_reference())
	if mode in ("scan", "exploit", "contribute", "monitor", "research"):
		path_vars = dict(tasks_path=str(TASKS_PATH), workflows_path=str(WORKFLOWS_PATH), profiles_path=str(PROFILES_PATH))
		subst.update(library_reference=build_library_reference(), **path_vars)
	if mode == "contribute":
		subst["deliverable"] = build_contribute_deliverable(backend)
	if mode in ("scan", "exploit", "contribute", "monitor", "research"):
		if isolated is None:
			from secator.config import CONFIG
			shell_isolated = bool(CONFIG.security.shell_isolated)
		else:
			shell_isolated = bool(isolated)
		subst["shell_environment"] = build_shell_environment(shell_isolated)
	result = system_prompt.safe_substitute(**subst)

	result = build_mode_banner(mode, mode_config) + "\n\n" + result

	# A subagent cannot delegate: drop the blocks telling it to.
	if is_subagent:
		# Tags are anchored to line starts: prompts also mention them inline.
		result = re.sub(r'\n*^<subagents>$.*?^</subagents>$\n*', '\n\n', result, flags=re.DOTALL | re.MULTILINE)
		result = re.sub(r'\n*^<vulnerability_handling>$.*?^</vulnerability_handling>$\n*', '\n\n', result, flags=re.DOTALL | re.MULTILINE)
		# Scan's role line refers to that block.
		result = re.sub(r'; and hand [^;.]*?\(see <vulnerability_handling>\)[^;.]*', '', result)
		result += "\n\n" + load_prompt("constraints/subagent.md")
		if subagent_permissions:
			result += "\n\n" + subagent_permissions

	# Drop the rules about a tool the mode does not expose.
	for tag, needed in (("query_running_runner", "get_runner"), ("stop_runner_rule", "stop_runner")):
		if not tool_matches_mode(needed, mode_config["tools"]):
			result = re.sub(rf'\n*^<{tag}>$.*?^</{tag}>$\n*', '\n', result, flags=re.DOTALL | re.MULTILINE)

	# The `stop` rules offer choices only when someone can answer. They go before
	# <operating_rules>, which must stay last.
	interactive = getattr(backend, "interactive", True) if backend is not None else True
	stop_rules = load_prompt("constraints/stop.md" if interactive else "constraints/stop_autonomous.md")
	marker = "<operating_rules>"
	if marker in result:
		result = result.replace(marker, stop_rules + "\n\n" + marker, 1)
	else:
		result += "\n" + stop_rules

	scope_section = build_scope_section(in_scope, out_of_scope)
	if scope_section:
		result += "\n\n" + scope_section

	if isolated is not None:
		result += "\n\n" + build_session_context(isolated=bool(isolated))

	# Before the user context is appended: its text is never substituted.
	result = result.replace("$runner_dir", ws)

	from secator.ai.context import load_context_blocks
	blocks = load_context_blocks(
		mode, workspace_name=workspace_name, workspace_id=workspace_id, includes=context_includes)
	if blocks:
		result += "\n\n" + "\n\n".join(blocks)

	return result


def format_tool_result(name: str, status: str, count: int, results: Any, max_items: int = AI_MAX_RESULTS) -> str:
	"""A tool result as compact JSON, cut to ``max_items`` results with a hint on how to get the rest."""
	truncated = False
	if isinstance(results, list) and len(results) > max_items:
		results = results[:max_items]
		truncated = True
	data = {
		"task": name,
		"status": status,
		"count": count,
		"results": results,
	}
	if truncated:
		data["truncated"] = True
		data["total_count"] = count
		data["hint"] = (
			f'Only the first {max_items} of {count} results are shown. Narrow the scope '
			'to see the rest: add/tighten a filter, target a single runner or item, or '
			'page through results with an offset once supported.')
		from secator.rich import console
		from secator.output_types import Warning
		console.print(Warning(
			message=f'Output truncated to {max_items} items.'
			' Increase max_items to get more (but watch your context explode !)'
		))
	return json.dumps(data, separators=(',', ':'), default=str)


def format_continue(iteration: int, max_iterations: int, instruction="continue") -> str:
	"""The control message added after each tool round, as compact JSON."""
	return json.dumps({
		"iteration": iteration,
		"max": max_iterations,
		"instruction": instruction
	}, separators=(',', ':'))


REFERENCE_FORMAT = """\
Format: name|description|[tags]|options|meta:shared_options
- Options: name(type) where type is str, int, float, flag, list, dict, or Choice([...])
- Meta options are shared across tools and defined in <meta_options>. Each task/workflow lists which ones it supports.
- Profiles can be applied to any task/workflow via opts: {"profiles": ["profile_name"]}"""


def build_library_reference() -> str:
	"""The library reference: tasks, workflows, profiles, wordlists, output types and option formats."""
	sections = [
		REFERENCE_FORMAT,
		f"<meta_options>\n{build_meta_options_reference()}\n</meta_options>",
		f"<tasks>\n{build_tasks_reference()}\n</tasks>",
		f"<workflows>\n{build_workflows_reference()}\n</workflows>",
		f"<profiles>\n{build_profiles_reference()}\n</profiles>",
		f"<wordlists>\n{build_wordlists_reference()}\n</wordlists>",
		f"<output_types>\n{build_output_types_reference()}\n</output_types>",
		f"<option_formats>\n{OPTION_FORMATS}\n</option_formats>",
	]
	return "\n\n".join(sections)
