"""System prompt assembly and the mode registry.

Prompt files are Markdown with a YAML frontmatter header (stripped before rendering): ``name``
(the file stem), ``type`` (see PROMPT_TYPES) and ``description``. A ``type: mode`` file also
defines its mode: ``tools`` (fnmatch globs over built-in tool names, ``!pat`` excludes, default
all), ``max_iterations`` (optional floor of the iteration budget) and ``order`` (in listings).
"""
# flake8: noqa: E501
import fnmatch
import functools
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from string import Template
from typing import Any, Dict, List, Tuple

import yaml

from secator.config import CONFIG
from secator.output_types import FINDING_TYPES, Warning
from secator.rich import console
from secator.scope import as_scope_list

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

REFERENCE_FORMAT = """\
Format: name|description|[tags]|options|meta:shared_options
- Options: name(type) where type is str, int, float, flag, list, dict, or Choice([...])
- Meta options are shared across tools and defined in <meta_options>. Each task/workflow lists which ones it supports.
- Profiles can be applied to any task/workflow via opts: {"profiles": ["profile_name"]}"""

# mode: a system prompt; partial: pulled in by a ``${name}`` include; injected: appended at
# build time (e.g. ``stop``); utility: standalone.
PROMPT_TYPES = ("mode", "partial", "injected", "utility")

_FRONTMATTER = re.compile(r'^---\s*\n(.*?)\n---\s*\n?', re.DOTALL)


def split_frontmatter(text: str) -> Tuple[Dict[str, Any], str]:
	"""``(frontmatter, body)`` of a prompt file; the body is returned verbatim."""
	match = _FRONTMATTER.match(text)
	if not match:
		return {}, text
	return yaml.safe_load(match.group(1)) or {}, text[match.end():]


def load_prompt_meta(path: str) -> Dict[str, Any]:
	"""The frontmatter of a prompt file (``{}`` when it has none)."""
	return split_frontmatter((PROMPTS_DIR / path).read_text())[0]


def load_prompt(path: str) -> str:
	"""The body of a prompt file, each ``${name}`` replaced by the body of ``constraints/<name>.md``."""
	def include(match):
		partial = PROMPTS_DIR / "constraints" / f"{match.group(1)}.md"
		if not partial.exists():
			return match.group(0)  # a Template variable, substituted later
		return split_frontmatter(partial.read_text())[1].rstrip()

	return re.sub(r'\$\{(\w+)\}', include, split_frontmatter((PROMPTS_DIR / path).read_text())[1])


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

# Former mode names, still found in stored sessions and passed by older callers.
MODE_ALIASES = {"attack": "scan"}

# What each mode is for, shown to users by `secator ai --modes` (the frontmatter description is written for
# the model). Kept out of the prompt files so the prompts stay unchanged; a mode missing here shows its
# frontmatter description. "auto", the default, is no registered mode: it picks one per message.
MODE_HELP = {
	"auto": "Picks the mode from each message (scan, chat or exploit) and switches as the conversation moves on.",
	"scan": "Active testing: runs secator tasks, workflows and shell commands against the targets, and records "
	        "and curates findings. Use it for recon and scanning, and to exploit what it finds.",
	"chat": "Read-only Q&A over the workspace: queries the stored findings (and the web) and explains them. It "
	        "never scans or changes findings (in auto mode it switches to scan when asked to act).",
	"exploit": "Proves one known vulnerability by actually exploiting it, and records the proof of concept on the "
	           "finding. Use it once a vulnerability is identified.",
	"contribute": "Writes new secator tasks, workflows or scans (or framework code) and proves them with real, "
	              "reproducible tests. Use it to extend secator itself.",
	"monitor": "Re-checks the existing findings against their targets and records what changed. It never scans "
	           "for or adds new findings.",
	"research": "Researches a vulnerability (a CVE or a 0-day): finds or builds a working PoC in a sandbox lab with "
	            "adversarial subagents, then records it.",
}


def normalize_mode(mode):
	"""The current name of a mode (``attack`` is ``scan``)."""
	mode = (mode or "").strip().lower() if isinstance(mode, str) else mode
	return MODE_ALIASES.get(mode, mode)


def get_mode_config(mode: str) -> dict:
	"""The registry entry of a mode (aliases resolved), or chat's for an unknown one."""
	return MODES.get(normalize_mode(mode), MODES["chat"])


def mode_tool_patterns(mode: str) -> List[str]:
	"""The ``tools`` patterns of a mode (default: all tools)."""
	return MODES.get(normalize_mode(mode), {}).get("tools", ["*"])


def mode_excludes_tool(tool_name: str, patterns: List[str]) -> bool:
	"""Whether a ``!pattern`` of a mode excludes the tool, built-in or not."""
	return any(str(p).startswith("!") and fnmatch.fnmatchcase(tool_name, str(p)[1:]) for p in patterns)


def tool_matches_mode(tool_name: str, patterns: List[str], external: bool = False) -> bool:
	"""Whether a built-in tool is exposed by a mode's patterns. External tools never are: they are opted in by name."""
	if external or mode_excludes_tool(tool_name, patterns):
		return False
	return any(fnmatch.fnmatchcase(tool_name, str(p)) for p in patterns if not str(p).startswith("!"))


def build_mode_banner(mode: str, mode_config: dict = None) -> str:
	"""The ``<current_mode>`` block that opens the system prompt."""
	cfg = mode_config or MODES.get(mode, {})
	desc = cfg.get("description")
	line = f"You are operating in {mode.upper()} mode" + (f": {desc}." if desc else ".")
	if tool_matches_mode("change_mode", cfg.get("tools", [])):
		line += (" You are ALREADY in this mode — do NOT call change_mode to re-enter it; "
		         "change_mode only moves UP to a more capable mode and cannot de-escalate.")
	return f"<current_mode>\n{line}\n</current_mode>"


def _options(config):
	"""``(name, type, is_meta)`` of each option of a task or workflow."""
	from secator.template import get_config_options
	for name, opt in get_config_options(config).items():
		opt_type = opt.get('type', 'flag' if opt.get('is_flag') else 'unknown')
		opt_type = opt_type.__name__ if isinstance(opt_type, type) else str(opt_type)
		yield name.replace('-', '_'), opt_type, opt.get('prefix') == 'Meta'


def _configs(config_type):
	"""The configs of a type, without the ones disabled by config."""
	from secator.loader import get_configs_by_type
	from secator.runners._helpers import is_disabled
	configs = get_configs_by_type(config_type)
	if config_type in ('task', 'workflow'):
		configs = [c for c in configs if not is_disabled(c.name, config_type)]
	return sorted(configs, key=lambda c: c.name)


def build_runner_reference(config_type: str) -> str:
	"""One line per task or workflow: ``name|description|[tags]|options|meta:names``."""
	lines = []
	for r in _configs(config_type):
		desc = (r.long_description or r.description or '').strip().split('\n')[0][:50]
		tags = f"[{','.join(r.tags)}]" if r.tags else ""
		opts = list(_options(r))
		line = f"{r.name}|{desc}|{tags}|{','.join(f'{name}({opt_type})' for name, opt_type, meta in opts if not meta)}"
		meta_names = [name for name, _, meta in opts if meta]
		lines.append(line + (f"|meta:{','.join(meta_names)}" if meta_names else ""))
	return "\n\n".join(lines)


def build_meta_options_reference() -> str:
	"""``name(type)`` of every meta option of the tasks and workflows."""
	meta_opts = {}
	for r in _configs('task') + _configs('workflow'):
		for name, opt_type, meta in _options(r):
			if meta:
				meta_opts.setdefault(name, opt_type)
	return ",".join(f"{k}({v})" for k, v in sorted(meta_opts.items()))


def build_profiles_reference() -> str:
	"""One ``name|description`` line per profile."""
	return "\n".join(f"{p.name}|{p.description or ''}" for p in _configs('profile'))


def build_wordlists_reference() -> str:
	"""The configured wordlist names, and a note on remote wordlists."""
	return "\n".join([
		*sorted(CONFIG.wordlists.templates),
		"",
		"You can also use any remote wordlist URL directly (e.g. from GitHub raw URLs).",
		"Pick or find wordlists appropriate for the task: LFI, XSS, SQLi, directory brute-force, etc.",
	])


def _type_name(tp) -> str:
	"""The name of a dataclass field type (``List[str]`` is ``list``)."""
	origin = getattr(tp, '__origin__', None)
	if origin in (str, int, float, dict, list, bool):
		return origin.__name__
	return getattr(tp, '__name__', str(tp))


def build_output_types_reference() -> str:
	"""One ``name|field(type),...`` line per finding type."""
	return "\n".join(
		f"{cls.get_name()}|" + ",".join(
			f"{f.name}({_type_name(f.type)})" for f in cls.__dataclass_fields__.values() if not f.name.startswith('_'))
		for cls in FINDING_TYPES)


def build_query_types() -> str:
	"""The ``_type`` values a workspace query can filter on."""
	return ", ".join(cls.get_name() for cls in FINDING_TYPES)


def build_library_reference() -> str:
	"""The library reference: tasks, workflows, profiles, wordlists, output types and option formats."""
	sections = {
		"meta_options": build_meta_options_reference(),
		"tasks": build_runner_reference('task'),
		"workflows": build_runner_reference('workflow'),
		"profiles": build_profiles_reference(),
		"wordlists": build_wordlists_reference(),
		"output_types": build_output_types_reference(),
		"option_formats": OPTION_FORMATS,
	}
	return "\n\n".join([REFERENCE_FORMAT, *(f"<{tag}>\n{body}\n</{tag}>" for tag, body in sections.items())])


def build_disabled_section() -> str:
	"""One line naming the tasks, workflows and scans config disables (``<type>s.overrides.<name>.disabled``),
	or ``''`` when none is."""
	from secator.loader import discover_tasks
	from secator.runners._helpers import disabled_reason, is_disabled
	names = []
	for cls in discover_tasks():
		if is_disabled(cls.__name__):
			binary = (getattr(cls, 'cmd', None) or '').split(' ')[0]
			kind = 'task and binary' if binary == cls.__name__ else f'task, binary {binary}' if binary else 'task'
			names.append((cls.__name__, kind, disabled_reason(cls.__name__)))
	for kind in ('workflow', 'scan'):
		names += [
			(name, kind, disabled_reason(name, kind))
			for name in getattr(CONFIG, f'{kind}s').overrides if is_disabled(name, kind)]
	if not names:
		return ""
	items = '; '.join(f'{name} ({kind})' + (f': {reason}' if reason else '') for name, kind, reason in names)
	return (f"<disabled>\nDisabled on this system (for security or license reasons unless stated): {items}. Do not "
	        "call them or run them through run_shell, and do not retry them; pick an enabled tool instead.\n</disabled>")


def build_scope_section(in_scope=None, out_of_scope=None) -> str:
	"""The ``<scope>`` block listing in-scope and out-of-scope targets, or ``''`` without a scope."""
	in_scope, out_of_scope = as_scope_list(in_scope), as_scope_list(out_of_scope)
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


def _sudo_status() -> str:
	"""What the model may do with sudo on this host, found without ever prompting."""
	if hasattr(os, "geteuid") and os.geteuid() == 0:
		return "Privileges: running as root — no sudo needed."
	if CONFIG.security.sudo_password:
		return "Privileges: non-root; sudo available via a configured password (security.sudo_password)."
	if shutil.which("sudo") is None:
		return "Privileges: non-root and sudo is NOT installed — do not use sudo; run only commands that work unprivileged."
	try:
		# `sudo -n` fails instead of prompting.
		passwordless = subprocess.run(
			["sudo", "-n", "true"],
			stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
		).returncode == 0
	except Exception:
		passwordless = False
	if passwordless:
		return "Privileges: non-root; passwordless sudo IS available."
	return (
		"Privileges: non-root; sudo requires a password and none is configured. Do NOT run sudo "
		"commands — they fail fast in this non-interactive session (no password prompt). Prefer an "
		"unprivileged alternative, or ask the user to enable passwordless sudo or set "
		"SECATOR_SECURITY_SUDO_PASSWORD.")


@functools.lru_cache(maxsize=None)  # host facts do not change within a process
def _host_shell_env() -> str:
	"""The host's OS, package manager and sudo status."""
	from secator.installer import get_distro_config
	d = get_distro_config()
	if d.pm_installer:
		package_manager = f"{d.pm_name} — install packages with `{d.pm_installer} <pkg>`."
	elif d.pm_name:
		package_manager = f"{d.pm_name}."
	else:
		package_manager = "unknown — detect it before installing anything."
	return "\n".join([
		"Shell environment: this host — run_shell commands execute directly on it.",
		f"Operating system: {d.system}" + (f" ({d.name})" if d.name else "") + ".",
		f"Package manager: {package_manager}",
		_sudo_status(),
	])


def build_session_context(isolated: bool = False) -> str:
	"""The ``<session_context>`` block: today's date (no time of day: the block is cached) and where run_shell runs."""
	shell = (
		"Shell environment: this run's sandbox container — run_shell runs there, not on the host "
		"(image, package manager and install commands: see <shell_environment>)." if isolated else _host_shell_env())
	return "\n".join([
		"<session_context>",
		f"Current date (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d')}. Run `date` for the exact current time.",
		shell,
		"</session_context>",
	])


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
			'run_shell(command="sudo apk add -q --no-cache go rust cargo nmap-scripts")\n'
			'- Java tools:   run_shell(command="sudo apk add -q --no-cache openjdk17-jre-headless"), then ' + java_run
		)
	return (
		"- System packages / runtimes: this image's package manager is not known in advance: run "
		"`cat /etc/os-release; id -u` once, then use its manager (`apk add -q --no-cache`, "
		"`apt-get install -y -qq`, `dnf install -y -q`), prefixed with `sudo` when you are not root.\n"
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


def _shell_proxy_prefix(proxy_url: str) -> str:
	"""Env-var prefix that routes a child process's EXTERNAL fetches through ``proxy_url``, or ''
	when the scheme is not one secator supports (parity with ``web.check_proxy_url``, so a
	mis-set proxy skips the guidance instead of handing the model a broken prefix).

	Userinfo (``user:pass@``) is stripped: this prefix is rendered into the system prompt, which
	is sent to the model provider, so a proxy password must never travel in it (host:port only is
	also shell-safe, no metacharacters to quote). An authenticated proxy therefore needs its
	credentials supplied to run_shell out of band, not through this guidance.

	socks proxies get ``ALL_PROXY`` (git/curl honour it for socks natively — no PySocks, unlike
	the requests path); http/https proxies get the standard HTTP proxy vars. Both the lower- and
	UPPER-case names are set (wget/Go/others differ, and Go prefers the upper-case ones), so an
	inherited conflicting value cannot win. Each prefix also clears ``no_proxy``/``NO_PROXY`` for
	that one command: egress is proxy-only, so an inherited exclusion would make the fetch connect
	directly and fail with no DNS."""
	from urllib.parse import urlparse, urlunparse
	from secator.ai.tools.web import _PROXY_SCHEMES
	try:
		parts = urlparse(proxy_url)
		scheme = parts.scheme.lower()
		port = parts.port
	except ValueError:
		return ''
	if scheme not in _PROXY_SCHEMES:
		return ''
	host = parts.hostname or ''
	if not host:  # scheme-only URL (e.g. "http://"): no usable proxy, skip the guidance
		return ''
	if ':' in host:  # IPv6 literal: parts.hostname drops the brackets the authority needs back
		host = f'[{host}]'
	netloc = f'{host}:{port}' if port else host
	safe_url = urlunparse((parts.scheme, netloc, parts.path, parts.params, parts.query, parts.fragment))
	assignments = ['no_proxy=', 'NO_PROXY=']  # clear inherited exclusions for this command only
	if scheme.startswith('socks'):
		assignments.append(f'ALL_PROXY={safe_url}')
	# set lower- AND upper-case so an inherited conflicting var can't take precedence (Go reads
	# the upper-case names first); explicit assignment is safe — the HTTP_PROXY CGI-hijack risk is
	# about TRUSTING an inherited value, not about setting our own.
	for name in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY'):
		assignments.append(f'{name}={safe_url}')
	return ' '.join(assignments)


def build_shell_proxy_guidance() -> str:
	"""run_shell proxy guidance, rendered into ``<shell_environment>`` ONLY when a usable web proxy
	is configured (``addons.ai.web_proxy_url`` with a supported scheme); empty otherwise, so the
	common no-proxy prompt is unchanged. Tells the model to route run_shell's EXTERNAL/INTERNET
	fetches through the proxy — NOT its traffic to in-scope scan targets."""
	from secator.ai.tools.web import web_proxy
	prefix = _shell_proxy_prefix(web_proxy())
	if not prefix:
		return ''
	return (
		"Outbound internet egress for run_shell is available ONLY through a configured web proxy. "
		"Commands that FETCH EXTERNAL/INTERNET resources (git clone, curl, wget, pip install, "
		"go install, package/tool downloads, …) have no direct DNS or egress and fail with "
		'"could not resolve host" unless you prefix them with the proxy env, e.g.:\n'
		f"    {prefix} git clone https://example.com/org/repo\n"
		"Use this ONLY for fetching external resources — do NOT route traffic aimed at in-scope "
		"scan targets through this proxy (those are reached directly, through the permission "
		"engine).\n\n"
	)


def build_shell_environment(isolated: bool) -> str:
	"""The ``<shell_environment>`` block for where run_shell runs: the sandbox container or the host."""
	proxy = build_shell_proxy_guidance()
	if not isolated:
		return Template(load_prompt("constraints/shell_host.md")).safe_substitute(shell_proxy=proxy)
	from secator.ai.tools.shell import _sandbox_image
	image = _sandbox_image()
	tools = CONFIG.addons.ai.isolated_container_notes.strip() or Template(
		load_prompt("constraints/shell_sandbox_tools.md").rstrip()).safe_substitute(
		sandbox_packages=build_sandbox_packages(image))
	return Template(load_prompt("constraints/shell_sandbox.md")).safe_substitute(
		sandbox_image=image, sandbox_tools=tools, sandbox_loopback=build_sandbox_loopback(), shell_proxy=proxy)


def build_subagent_permissions(engine, isolated: bool = False, max_unapproved: int = 0) -> str:
	"""The ``<subagent_permissions>`` block: what a subagent may do under ``engine``, so it does not try the rest."""
	env = engine.envelope()

	def allowed(rule_type):
		if isolated and rule_type in ("shell", "read", "write"):
			return "any (run_shell runs in a sandbox container)"
		values = env["allow"].get(rule_type) or []
		return "any" if "*" in values else (", ".join(values) or "none")

	stop_rule = (
		f" After {max_unapproved} actions in a row are denied for lack of approval, you are stopped and what "
		f"was blocked is handed back to the parent agent." if max_unapproved > 0 else "")
	return Template(load_prompt("constraints/subagent_permissions.md")).safe_substitute(
		shell=allowed("shell"),
		targets=allowed("target"),
		read=allowed("read"),
		write=allowed("write"),
		tasks=allowed("task"),
		workflows=allowed("workflow"),
		denied="; ".join(f"{rt}: {', '.join(values)}" for rt, values in env["deny"].items() if values) or "none",
		stop_rule=stop_rule,
	).strip()


def build_contribute_deliverable(backend=None) -> str:
	"""The ``<deliverable>`` block of contribute mode: open a change request from a local run, else paste the files."""
	inline = (
		"Paste EVERY file you produced inline in your final message, each as a fenced code block "
		"headed by a comment with its intended path RELATIVE TO THE SECATOR REPO — e.g.\n"
		"```python\n# secator/tasks/manspider.py\n<file contents>\n```\n"
		"```json\n# tests/fixtures/manspider_output.json\n<anonymized fixture>\n```\n"
		"Cover the task/config file, the fixtures, and the test wiring (tests/integration/inputs.py "
		"+ outputs.py). The user copies these into their own clone and opens the PR."
	)
	if backend is None or backend.local:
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


def _drop_block(text: str, tag: str, joiner: str) -> str:
	"""``text`` without its ``<tag>`` block. Tags are matched at line starts only: prompts also mention them inline."""
	return re.sub(rf'\n*^<{tag}>$.*?^</{tag}>$\n*', joiner, text, flags=re.DOTALL | re.MULTILINE)


def get_system_prompt(mode: str, workspace_path: str = "", backend=None, in_scope=None, out_of_scope=None,
                      isolated=None, is_subagent: bool = False, workspace_name=None, workspace_id=None,
                      context_includes=None, subagent_permissions: str = "") -> str:
	"""The system prompt of a mode. ``isolated`` None: the configured shell default, and no session context block."""
	from secator.ai.context import load_context_blocks
	mode = normalize_mode(mode)
	if mode not in MODES:
		console.print(Warning(message=f"Unknown mode {mode!r}, falling back to 'chat'. Valid modes: {list(MODES.keys())}"))
		mode = "chat"
	mode_config = MODES[mode]
	template = mode_config["system_prompt"]

	shell_isolated = bool(CONFIG.security.shell_isolated if isolated is None else isolated)
	builders = {
		"query_types": build_query_types,
		"output_types_reference": build_output_types_reference,
		"library_reference": build_library_reference,
		"deliverable": lambda: build_contribute_deliverable(backend),
		"shell_environment": lambda: build_shell_environment(shell_isolated),
	}
	wanted = set(re.findall(r'\$\{?(\w+)', template.template))
	result = template.safe_substitute(
		tasks_path=str(TASKS_PATH), workflows_path=str(WORKFLOWS_PATH), profiles_path=str(PROFILES_PATH),
		**{name: build() for name, build in builders.items() if name in wanted})
	result = build_mode_banner(mode, mode_config) + "\n\n" + result

	# A subagent cannot delegate: drop the blocks telling it to.
	if is_subagent:
		result = _drop_block(_drop_block(result, "subagents", "\n\n"), "vulnerability_handling", "\n\n")
		# Scan's role line refers to that block.
		result = re.sub(r'; and hand [^;.]*?\(see <vulnerability_handling>\)[^;.]*', '', result)
		result += "\n\n" + load_prompt("constraints/subagent.md")
		if subagent_permissions:
			result += "\n\n" + subagent_permissions

	# Drop the rules about a tool the mode does not expose.
	for tag, tool in (("query_running_runner", "get_runner"), ("stop_runner_rule", "stop_runner")):
		if not tool_matches_mode(tool, mode_config["tools"]):
			result = _drop_block(result, tag, "\n")

	# The `stop` rules offer choices only when someone can answer. They go before
	# <operating_rules>, which must stay last.
	interactive = backend is None or backend.interactive
	stop_rules = load_prompt("constraints/stop.md" if interactive else "constraints/stop_autonomous.md")
	marker = "<operating_rules>"
	if marker in result:
		result = result.replace(marker, stop_rules + "\n\n" + marker, 1)
	else:
		result += "\n" + stop_rules

	for section in (build_scope_section(in_scope, out_of_scope), build_disabled_section()):
		if section:
			result += "\n\n" + section
	if isolated is not None:
		result += "\n\n" + build_session_context(isolated=bool(isolated))

	# Before the user context is appended: its text is never substituted.
	result = result.replace("$runner_dir", workspace_path or "<workspace>")
	blocks = load_context_blocks(mode, workspace_name=workspace_name, workspace_id=workspace_id, includes=context_includes)
	return "\n\n".join([result, *blocks])


def format_tool_result(name: str, status: str, count: int, results: Any, max_items: int = AI_MAX_RESULTS) -> str:
	"""A tool result as compact JSON, cut to ``max_items`` results with a hint on how to get the rest."""
	data = {"task": name, "status": status, "count": count, "results": results}
	if isinstance(results, list) and len(results) > max_items:
		data.update(results=results[:max_items], truncated=True, total_count=count, hint=(
			f'Only the first {max_items} of {count} results are shown. Narrow the scope '
			'to see the rest: add/tighten a filter, target a single runner or item, or '
			'page through results with an offset once supported.'))
		console.print(Warning(
			message=f'Output truncated to {max_items} items.'
			' Increase max_items to get more (but watch your context explode !)'))
	return json.dumps(data, separators=(',', ':'), default=str)


def system_prompt(ctx, mode):
	"""The system prompt of ``mode`` for a run."""
	permissions = ""
	if ctx.subagent and not ctx.dangerous:  # nobody can approve anything for a subagent: it is told what is allowed
		permissions = build_subagent_permissions(
			ctx.permission_engine, isolated=ctx.isolated, max_unapproved=CONFIG.addons.ai.subagent_max_unapproved)
	return get_system_prompt(
		mode, workspace_path=ctx.workspace, backend=ctx.backend, in_scope=ctx.in_scope, out_of_scope=ctx.out_of_scope,
		isolated=ctx.isolated, is_subagent=ctx.subagent, workspace_name=ctx.workspace_name,
		workspace_id=ctx.context.get("workspace_id"), context_includes=ctx.context_includes,
		subagent_permissions=permissions)


def first_message(prompt, targets=None) -> str:
	"""The first user message of a run: its prompt, then the targets it does not name yet. The targets are
	otherwise only defaults of the tool calls, so the model would not know what to work on."""
	# A whole mention only: target 10.0.0.1 is not named by "10.0.0.15", nor example.com by "notexample.com".
	missing = [str(t) for t in targets or [] if t and not re.search(
		rf'(?<![\w.-]){re.escape(str(t))}(?![\w/-]|\.\w)', prompt or "")]
	if not missing:
		return prompt
	block = "Targets:\n" + "\n".join(f"- {t}" for t in missing)
	return f"{prompt}\n\n{block}" if prompt else block


def format_continue(iteration: int, max_iterations: int, instruction="continue") -> str:
	"""The control message added after each tool round, as compact JSON."""
	return json.dumps({"iteration": iteration, "max": max_iterations, "instruction": instruction}, separators=(',', ':'))
