"""run_shell: one command as a child `command` task, on the host or in the run's sandbox container."""
import base64
import difflib
import json
import os
import re
import shlex
import signal
import subprocess
import threading
from pathlib import Path

from secator.ai.guardrails.shell import secret_read
from secator.ai.tools.base import BaseTool, ToolError, _BACKGROUND_SCHEMA, _DESCRIPTION_SCHEMA, clip, result_context
from secator.ai.tools.runners import Task, child_context, child_run_opts
from secator.config import CONFIG
from secator.definitions import VERSION
from secator.output_types import Ai, Info, Warning
from secator.runners._helpers import disabled_reason, is_disabled
from secator.rich import console, maybe_status
from secator.utils import debug, strip_ansi

_MAX_OUTPUT_CHARS = 4000
_HEAD_LINES, _TAIL_LINES = 60, 20   # lines of a long output the model reads; all of it is saved to a file
# Characters of an output kept on the command's runner record (its first and last half), which get_runner re-reads
# when the file is gone: a run resumed in a new process or on another host.
_STORED_CHARS = 1_000_000
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")   # terminal hyperlinks and titles, which strip_ansi leaves
_SHELL_TIMEOUT = 30
SENSITIVE_ENV_PREFIXES = (
	"SECATOR_", "ANTHROPIC_", "OPENAI_", "GOOGLE_", "AZURE_", "AWS_", "GCP_", "GITHUB_TOKEN", "GITLAB_TOKEN",
	"SLACK_TOKEN", "DISCORD_TOKEN", "SECRET_", "TOKEN_", "API_KEY", "PRIVATE_KEY",
)
_CREDS_URL_RE = re.compile(r"[a-zA-Z][\w+.\-]*://[^\s:/@]+:[^\s@/]+@[^\s'\"]*")

# Probes: read-only checks the model marks `probe`, run without a chat item when their shape is one of these.
_PROBE_FLAGS = ("-h", "--help", "-help", "--version", "-version", "-V")
_PROBE_WORDS = ("help", "version")   # `<bin> help`: never for an interpreter, which would run a file of that name
_NEVER_PROBES = ("shutdown", "halt", "poweroff", "reboot", "init", "telinit", "systemctl", "kill", "killall", "pkill")
_INTERPRETER_RE = re.compile(r"(?:sh|bash|zsh|dash|python|node|perl|ruby|php|java)[\d.]*")   # python3.12 too
_NAME_RE = re.compile(r"[A-Za-z0-9_][\w.+-]*")
_ASSIGN_RE = re.compile(r"[A-Za-z_]\w*=")
# Failure help: the usage errors whose option is looked up in the tool's help, and the missing command errors.
_USAGE_ERROR_RE = re.compile(
	r"unknown (?:shorthand )?(?:option|flag)|unrecognized (?:option|arguments?)|flag provided but not defined|"
	r"invalid option|no such option|unexpected argument", re.IGNORECASE)
_FLAG_RE = re.compile(r"(?<![\w-])--?[A-Za-z][\w-]*")
_GETOPT_RE = re.compile(r"invalid option -- '?(\w)")
_NOT_FOUND_RES = (re.compile(r"command not found: ([\w.+-]+)"), re.compile(r"([\w.+-]+): (?:command )?not found"))
_HELP_LINES = 10

# Sandbox: one container per run. Shells of a run share it, so its creation is serialized.
_SANDBOX_CREATE_LOCK = threading.Lock()
_SANDBOX_MEMORY = os.environ.get("SECATOR_AI_SANDBOX_MEMORY", "1g")
_SANDBOX_PIDS = os.environ.get("SECATOR_AI_SANDBOX_PIDS", "256")
# Empty: the container runtime's default bridge. `host` trades isolation for network throughput.
_SANDBOX_NETWORK = os.environ.get("SECATOR_AI_SANDBOX_NETWORK", "")
# Installed when the container is created, in case the image is bare; empty disables it.
_SANDBOX_PACKAGES = os.environ.get("SECATOR_AI_SANDBOX_PACKAGES", "git curl wget python3 python3-pip ca-certificates")
_SANDBOX_DEFAULT_IMAGE = "freelabz/secator:{version}-lite"
# Probed in this order. apt ignores gai.conf, so it is told to use IPv4 itself (see the bootstrap).
_PKG_INSTALL_CMDS = {
	"apk": "apk add --no-cache -q {pkgs}",
	"apt-get": ("export DEBIAN_FRONTEND=noninteractive && apt-get -o Acquire::ForceIPv4=true update -qq && "
	            "apt-get -o Acquire::ForceIPv4=true install -y -qq --no-install-recommends {pkgs}"),
	"dnf": "dnf install -y -q {pkgs}",
	"yum": "yum install -y -q {pkgs}",
}
_PKG_NAME_MAP = {"apk": {"python3-pip": "py3-pip"}}


def _sanitized_env():
	"""The process environment without the variables that look like credentials."""
	def sensitive(name):
		return name.startswith(SENSITIVE_ENV_PREFIXES) or any(s in name for s in ("KEY", "SECRET", "TOKEN", "PASSWORD"))
	return {k: v for k, v in os.environ.items() if not sensitive(k.upper())}


def _disabled_env():
	"""The variables that disable, in a child process or the sandbox, the runners config disables here
	(``_sanitized_env`` drops every ``SECATOR_*`` variable, and the sandbox has its own config)."""
	env = {}
	for kind in ("task", "workflow", "scan"):
		for name in getattr(CONFIG, f"{kind}s").overrides:
			if is_disabled(name, kind):
				prefix = f"SECATOR_{kind.upper()}S_OVERRIDES_{name.upper()}_DISABLED"
				env[prefix] = "1"
				if disabled_reason(name, kind):
					env[f"{prefix}_REASON"] = disabled_reason(name, kind)
	return env


def _scrub_secrets(text):
	"""``text`` without the secret values of the environment and without credentials in URLs."""
	for name, value in os.environ.items():
		named = any(s in name.upper() for s in ("KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE"))
		if len(value) >= 8 and (named or re.search(r"://[^\s:/@]+:[^\s@/]+@", value)):
			text = text.replace(value, "[REDACTED]")
	return _CREDS_URL_RE.sub("[REDACTED]", text)


def _plain(text):
	"""Output as a terminal leaves it: no escape codes, and a line redrawn with carriage returns at its last state."""
	text = strip_ansi(_OSC_RE.sub("", text or ""))
	return "\n".join(line.rstrip("\r").rsplit("\r", 1)[-1] for line in text.split("\n"))


def _save_output(ctx, text):
	"""Write a command's full output to ``<reports folder>/.outputs/shell/<n>.log``; returns its path, or ''.

	The reports folder is mounted at its own path in the sandbox, so the model can read the file from there too.
	"""
	workspace = getattr(ctx, "workspace", "")
	if not workspace or workspace == "None":
		return ""
	folder = Path(workspace) / ".outputs" / "shell"
	try:
		folder.mkdir(parents=True, exist_ok=True)
		index = len(os.listdir(folder))
		while True:  # the calls of a turn run in parallel: an exclusive creation gives each its own number
			index += 1
			try:
				with open(folder / f"{index}.log", "x", encoding="utf-8") as f:
					f.write(text)
				return str(folder / f"{index}.log")
			except FileExistsError:
				continue
	except OSError as e:
		debug(f"could not save the shell output: {e}", sub="ai.shell")
		return ""


def _stored(text):
	"""The output kept on the runner record: all of it, or its first and last ``_STORED_CHARS / 2`` characters."""
	if len(text) <= _STORED_CHARS:
		return text
	half = _STORED_CHARS // 2
	cut = text[half:-half]
	return (f"{text[:half]}\n...({len(cut):,} characters, {cut.count(chr(10)):,} line breaks omitted: only the "
	        f"first and last {half:,} characters are kept)...\n{text[-half:]}")


def _view(text, end, save=lambda: "", runner_id=""):
	"""What the model reads of a command's output: all of it then a status line when short, else a status line
	naming where the full output is, then its head and tail. That line comes first: a result cut to the token
	budget keeps it.

	``end`` is how the command ended (``exit 0``); ``save`` writes the full output when it is cut and returns where;
	``runner_id`` is the command's runner, whose record keeps the output for get_runner.
	"""
	if not text.strip():
		return f"(no output, {end})"
	text = text.rstrip("\n")  # a final line break ends the last line, it starts no other
	lines = text.split("\n")
	status = f"{end} | {len(lines):,} line{'' if len(lines) == 1 else 's'}"
	if len(lines) <= _HEAD_LINES + _TAIL_LINES and len(text) <= _MAX_OUTPUT_CHARS:
		return f"{text}\n[{status}]"
	size = len(text.encode())
	size = f"{size:,} B" if size < 1024 else f"{size / 1024:,.0f} KB" if size < 1024**2 else f"{size / 1024**2:,.1f} MB"
	path = save()
	again = f"get_runner(runner_id='{runner_id}', output_grep='...')" if runner_id else ""
	if path:
		where = f"full output: {path} (grep it) or {again} if the file is gone" if again else f"full output: {path}, grep it"
	else:
		where = f"full output: {again}" if again else "full output not saved"
	if len(lines) > _HEAD_LINES + _TAIL_LINES:
		omitted = f"...({len(lines) - _HEAD_LINES - _TAIL_LINES:,} lines omitted)..."
		text = "\n".join(lines[:_HEAD_LINES] + [omitted] + lines[-_TAIL_LINES:])
	return f"[{status} | {size} | {where}]\n{clip(text, _MAX_OUTPUT_CHARS)}"


def _segments(command):
	"""Token lists of the parts of a pipeline, or None when the command chains, substitutes or redirects anything."""
	segments, current, quote = [], "", ""
	for char in command.replace("2>&1", " "):
		if quote:
			if char == quote:
				quote = ""
			elif quote == '"' and char in "$`\\":
				return None
		elif char in "'\"":
			quote = char
		elif char == "|":
			segments, current = segments + [current], ""
			continue
		elif char in ";&<>$`\\(){}\n*?[~":  # glob and tilde words would expand to file names
			return None
		current += char
	try:
		return None if quote else [shlex.split(segment) for segment in segments + [current]]
	except ValueError:
		return None


def _probe_shape(tokens):
	"""Whether a command only prints help, a version, where a tool is, or checks a script's syntax."""
	name, args = tokens[0], tokens[1:]
	if not _NAME_RE.fullmatch(name) or name in _NEVER_PROBES:  # `-h` is not help everywhere (`shutdown -h`)
		return False
	if name in ("command", "type", "which"):
		names = args[1:] if name == "command" else args
		return (name != "command" or args[:1] == ["-v"]) and bool(names) and all(map(_NAME_RE.fullmatch, names))
	if name == "man":
		return len(args) == 3 and args[:2] == ["-P", "cat"] and bool(_NAME_RE.fullmatch(args[2]))
	files = args[2:] if name in ("python", "python3") and args[:2] == ["-m", "py_compile"] else \
		args[1:] if name in ("sh", "bash") and args[:1] == ["-n"] else None
	if files is not None:
		return bool(files) and not any(arg.startswith("-") for arg in files)
	interpreter = bool(_INTERPRETER_RE.fullmatch(name))
	flags = _PROBE_FLAGS if interpreter else _PROBE_FLAGS + _PROBE_WORDS
	subcommands = [] if interpreter else args[:-1]
	return 1 <= len(args) <= 3 and args[-1] in flags and len(subcommands) == len(args) - 1 and \
		all(_NAME_RE.fullmatch(arg) and not arg.startswith("-") for arg in subcommands)


def _filter_shape(tokens):
	"""Whether a pipeline part only filters what it reads: grep with its patterns, head or tail, and no file."""
	name, args = tokens[0], tokens[1:]
	if name not in ("grep", "egrep", "head", "tail"):
		return False
	grep = name in ("grep", "egrep")
	# options whose value is the next word (or the rest of their cluster); a value given with `=` is in the word
	takes = "eABCm" if grep else "nc"
	long_takes = ("--regexp", "--max-count", "--after-context", "--before-context", "--context") if grep else \
		("--lines", "--bytes")
	# GNU tools accept any unambiguous prefix of a long option (`--reg=` is `--regexp=`): only these exact ones pass
	long_flags = ("--ignore-case", "--invert-match", "--count", "--line-number", "--fixed-strings", "--extended-regexp",
	              "--perl-regexp", "--word-regexp", "--line-regexp", "--only-matching", "--quiet", "--silent",
	              "--no-messages", "--color", "--colour") if grep else ("--quiet", "--silent", "--verbose")
	patterns, operands, index = 0, [], 0
	while index < len(args):
		arg = args[index]
		index += 1
		if arg == "--":
			operands += args[index:]
			break
		if arg.startswith("--"):
			key = arg.split("=")[0]
			if key not in long_takes + long_flags:
				return False
			if key in long_takes and "=" not in arg:
				index += 1
			patterns += key == "--regexp"
		elif arg.startswith("-") and len(arg) > 1:
			if grep and set(arg[1:]) & set("rRfd"):
				return False
			taker = next((i for i, char in enumerate(arg[1:], 1) if char in takes), None)
			if taker is not None:
				patterns += arg[taker] == "e"
				index += taker == len(arg) - 1  # its value is the next word
		else:
			operands.append(arg)
	if not grep:  # head/tail: a word that is not an option value is a file
		return not operands
	return len(operands) == (0 if patterns else 1)


def is_probe(command):
	"""Whether a command may run as a probe: one probe shape, then only filters (``tool -h 2>&1 | grep -i json``)."""
	segments = _segments(command) if isinstance(command, str) else None
	return bool(segments) and all(segments) and _probe_shape(segments[0]) and all(map(_filter_shape, segments[1:]))


def ran_as_probe(args, result=""):
	"""Whether a saved run_shell call ran as a probe: a replay of the history hides it, as the live view did. A call
	refused, or whose sandbox did not start, was shown."""
	def true(value):  # as admission coerces a boolean argument given as a string
		try:
			return value is True or json.loads(value) is True
		except (TypeError, ValueError):
			return False
	result = str(result or "")
	# the item run_shell answers with when it refused the call or could not start the sandbox, not the output
	marks = ('"content":"[denied] ', '"content":"[sandbox error]')
	refused = result.startswith('{"error"') or any(mark in result for mark in marks)
	return isinstance(args, dict) and not refused and true(args.get("probe")) and not true(args.get("background")) and \
		is_probe(args.get("command"))


def _capture(command, timeout):
	"""Output, exit code and whether it timed out, of a command run on the host without a runner."""
	try:
		proc = subprocess.Popen(command, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		                        stderr=subprocess.STDOUT, env={**_sanitized_env(), **_disabled_env()},
		                        start_new_session=True)
	except OSError as e:
		return str(e), 126, False
	try:
		output, _ = proc.communicate(timeout=timeout if timeout > 0 else None)
		return output.decode(errors="replace").rstrip(), proc.returncode, False
	except subprocess.TimeoutExpired:
		os.killpg(proc.pid, signal.SIGKILL)  # the whole pipeline, not only its shell
		output, _ = proc.communicate()
		return output.decode(errors="replace").rstrip(), -1, True


def _side_run(ctx, command, timeout=5):
	"""Output of a short check the harness runs where the model's commands run (host or sandbox)."""
	if ctx.isolated:  # bounded inside the sandbox too: killing the host-side docker exec would leave it running
		command = _wrap_docker_exec(
			_sandbox_container_name(ctx), f"timeout -s KILL {timeout} sh -c {shlex.quote(command)}")
	output, code, timed_out = _capture(command, timeout)
	return "" if timed_out else _scrub_secrets(_plain(output))


def _has_flag(tokens, flag):
	return flag is not None and any(token == flag or token.startswith(f"{flag}=") for token in tokens)


def _usage_help(ctx, command, text):
	"""The help lines of the option a command was refused, from the tool's own help; '' for any other failure."""
	match = next(filter(None, map(_USAGE_ERROR_RE.search, text.split("\n"))), None)
	if not match:
		return ""
	getopt = _GETOPT_RE.search(match.string)
	flags = [f"-{getopt.group(1)}"] if getopt else _FLAG_RE.findall(match.string[match.end():])
	commands = ctx.permission_engine.parsed(command).commands
	flag = next((flag for flag in flags if any(_has_flag(tokens, flag) for tokens in commands)), None)
	having = [tokens for tokens in commands if _has_flag(tokens, flag)]
	# a wrapper (`timeout 5 tool ...`) is listed with the command it runs: keep the command
	having = [t for t in having if not any(len(o) < len(t) and t[-len(o):] == o for o in having)]
	if len(having) != 1:  # none, or several: which of them failed is unknown
		return ""
	tokens = having[0]
	binary = next((token for token in tokens if not _ASSIGN_RE.match(token)), "")
	# The check runs from the harness: a binary named by a path, after a `cd`, or under a command-local PATH may be
	# another one there.
	moved = any(tokens[0] in ("cd", "pushd") for tokens in commands) or re.search(r"(?:^|[\s;&|(])PATH=", command)
	if moved or not _NAME_RE.fullmatch(binary) or _INTERPRETER_RE.fullmatch(binary):
		return ""
	for option in ("--help", "-h"):
		help_command = f"{shlex.quote(binary)} {option}"
		# Run only what the permission rules allow without asking: nobody approves a check the harness makes.
		if not ctx.dangerous and ctx.permission_engine.check_action(
				{"action": "shell", "command": help_command}).decision != "allow":
			continue
		help_text = _side_run(ctx, help_command)
		if help_text.count("\n") >= 3:
			break
	else:
		return ""
	lines, options = help_text.split("\n"), {}
	for index, line in enumerate(lines):
		if line.lstrip().startswith("-"):
			for name in _FLAG_RE.findall(line):
				options.setdefault(name, index)
	stem = flag.lstrip("-").lower()  # a short stem would be in most option names: only the same name counts
	near = [name for name in options if (stem in name.lstrip("-").lower() if len(stem) > 2 else name == flag)]
	near += difflib.get_close_matches(flag, list(options), n=3, cutoff=0.75)
	picked = sorted(list(dict.fromkeys(options[name] for name in near))[:_HELP_LINES // 2])
	if not picked:
		return f"\n[{binary} {option} lists no option like {flag}]"
	shown = []
	for index in picked:  # an option, and the line its description wraps to: indented deeper, not an option
		line, after = lines[index], lines[index + 1] if index + 1 < len(lines) else ""
		wraps = after.strip() and not after.lstrip().startswith("-") and \
			len(after) - len(after.lstrip()) > len(line) - len(line.lstrip())
		shown += [line, after] if wraps else [line]
	return f"\n[help for the failing flag, from {binary} {option}]\n" + "\n".join(shown)


def _missing_help(ctx, text):
	"""Names close to a command that was not found, among the commands on PATH; '' when it is not that failure."""
	match = next(filter(None, (regex.search(text) for regex in _NOT_FOUND_RES)), None)  # zsh's form first
	if not match:
		return ""
	name = match.group(1)
	listed = _side_run(ctx, 'IFS=:; for d in $PATH; do for f in "$d"/*; do [ -f "$f" ] && [ -x "$f" ] && '
	                        'echo "${f##*/}"; done; done 2>/dev/null').split()
	close = [found for found in dict.fromkeys(listed) if found.startswith(name) and found != name]
	close = list(dict.fromkeys(close + difflib.get_close_matches(name, set(listed), n=5, cutoff=0.7)))[:5]
	if close:
		return f"\n[{name} is not on PATH; close names that are: {', '.join(close)}]"
	return f"\n[{name} is not on PATH, nor any close name: install it or use another tool]"


def _docker(*args, timeout=None):
	return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _sandbox_image():
	"""The sandbox image: config, else the environment override, else the release image."""
	image = CONFIG.addons.ai.isolated_container_image or _SANDBOX_DEFAULT_IMAGE
	if image == _SANDBOX_DEFAULT_IMAGE:
		image = os.environ.get("SECATOR_AI_SANDBOX_IMAGE", image)
	return image.replace("{version}", VERSION)


def _sandbox_container_name(ctx):
	key = str(ctx.context.get("run_id") or ctx.session_id or "adhoc")
	return "sbx-" + re.sub(r"[^A-Za-z0-9_.-]", "-", key)[:48]


def _sandbox_is_running(name):
	state = _docker("inspect", "-f", "{{.State.Running}}", name)
	return state.returncode == 0 and state.stdout.strip() == "true"


def _install_base_packages(name):
	"""Install the base packages in a new sandbox; a failure is a warning, the model can install on demand."""
	try:
		probe = "for pm in " + " ".join(_PKG_INSTALL_CMDS) + "; do command -v $pm >/dev/null 2>&1 && echo $pm && exit 0; done"
		found = _docker("exec", "-u", "0", name, "sh", "-c", probe, timeout=30)
		manager = found.stdout.strip()
		if manager not in _PKG_INSTALL_CMDS:
			raise RuntimeError((found.stderr.strip().splitlines() or [
				"no supported package manager (apk/apt-get/dnf/yum) in the image"])[-1])
		packages = " ".join(_PKG_NAME_MAP.get(manager, {}).get(pkg, pkg) for pkg in _SANDBOX_PACKAGES.split())
		done = _docker("exec", "-u", "0", name, "sh", "-c", _PKG_INSTALL_CMDS[manager].format(pkgs=packages), timeout=300)
		if done.returncode != 0:
			error = (done.stderr or done.stdout or "").strip().splitlines()
			raise RuntimeError(f"{manager} exited {done.returncode}" + (f": {error[-1]}" if error else ""))
	except Exception as e:
		console.print(Warning(message=f"Sandbox {name}: could not install base packages ({_SANDBOX_PACKAGES}): {e}"))


def _ensure_sandbox_container(ctx):
	"""Name of the run's sandbox container, created on first use."""
	name = _sandbox_container_name(ctx)
	if _sandbox_is_running(name):
		return name
	reports, image = str(CONFIG.dirs.reports), _sandbox_image()
	with _SANDBOX_CREATE_LOCK:  # covers the creation only: the slow package install runs outside it
		if _sandbox_is_running(name):
			return name
		_docker("rm", "-f", name)
		pulling = _docker("image", "inspect", image).returncode != 0
		status = "Starting the isolated container…"
		if pulling:
			status = f"Pulling image {image} (first run, this can take a minute)…"
		with maybe_status(f"[bold orange3]{status}[/]", spinner="dots"):
			# The reports folder is mounted at its own path, so the paths the model knows exist in the
			# container. The image's entrypoint is replaced: it would not keep the container alive.
			run = _docker(
				"run", "-d", "--name", name, "--memory", _SANDBOX_MEMORY, "--pids-limit", _SANDBOX_PIDS,
				*(["--network", _SANDBOX_NETWORK] if _SANDBOX_NETWORK else []),
				*[arg for var, value in _disabled_env().items() for arg in ("-e", f"{var}={value}")],
				"-v", f"{name}:/work", "-v", f"{reports}:{reports}", "-w", "/work",
				"--entrypoint", "sleep", image, "infinity")
		if run.returncode != 0:
			if _sandbox_is_running(name):  # another process created it meanwhile
				return name
			raise RuntimeError((run.stderr or run.stdout or "").strip() or f"docker run exited {run.returncode}")
		if not _sandbox_is_running(name):
			logs = _docker("logs", "--tail", "5", name, timeout=30)
			out = (logs.stderr or logs.stdout or "").strip()
			raise RuntimeError(f"sandbox container exited right after start{': ' + out if out else ''}")
	try:
		# /work is a fresh volume owned by root and the image's user must write to it. Name resolution
		# prefers IPv4: on an IPv4-only sandbox network every lookup would first hang on IPv6.
		_docker("exec", "-u", "0", name, "sh", "-c",
		        'chmod 1777 /work; printf "precedence ::ffff:0:0/96 100\\n" > /etc/gai.conf', timeout=30)
	except Exception:  # the bootstrap is a convenience: the shell must still run
		pass
	if _SANDBOX_PACKAGES.strip():
		with maybe_status("[bold orange3]Setting up the isolated container…[/]", spinner="dots"):
			_install_base_packages(name)
	console.print(Info(message=f"Isolated container {name} ready ({image})"))
	return name


def _teardown_sandbox_container(ctx):
	"""Remove the run's sandbox container and its volume."""
	_docker("rm", "-f", "-v", _sandbox_container_name(ctx))


def _wrap_docker_exec(name, command):
	"""The command to run on the host so that ``command`` runs in the sandbox, whatever its quoting."""
	encoded = base64.b64encode(command.encode()).decode()
	# The current disabled runners, also in a sandbox created before they were disabled
	env = "".join(f" -e {shlex.quote(f'{var}={value}')}" for var, value in _disabled_env().items())
	return f"docker exec{env} {name} sh -lc 'echo {encoded} | base64 -d | sh'"


def _timeout(requested, background=False):
	"""Seconds a command may run: the model's value, at least the default, at most the task ceiling.

	A background command without a value (a server, a listener) runs up to the ceiling; -1 when there is none.
	"""
	ceiling = CONFIG.celery.task_max_timeout
	if background and requested is None:
		return ceiling if ceiling is not None and ceiling > 0 else -1
	default = CONFIG.security.shell_default_timeout or _SHELL_TIMEOUT
	try:
		wanted = max(int(requested), default)
	except (TypeError, ValueError):
		wanted = default
	return min(wanted, ceiling) if ceiling is not None and ceiling > 0 else wanted


class RunShell(BaseTool):
	name = "run_shell"
	action = "shell"
	runner_type = "task"
	untrusted = True
	background = False
	truncation_hint = ('\nToo much output. When the output was long, the status line at the start of this result names '
	                   'the file holding all of it: grep that file rather than re-running the command.')
	schema = {"type": "function", "function": {
		"name": "run_shell",
		"description": "Run an arbitrary shell command for exploration, exploitation, or data analysis. "
		               "Commands default to a 30s timeout; if one times out and just needs longer (a slow "
		               "install, a long scan), re-run it with a higher `timeout`. The result has a status line (exit code, "
		               "line count). A long output shows only its first and last lines, and its status line, first, "
		               "names the file holding all of it — grep that file instead of re-running the command. "
		               "When a command fails on an unknown option, the help lines of that option are added to "
		               "the result. "
		               "Example (good): run_shell(command='curl -sk https://10.0.0.1/ | head -50', description='Grab the HTTP banner'). "  # noqa: E501
		               "Bad: run_shell() — no command.",
		"parameters": {
			"type": "object",
			"properties": {
				"command": {"type": "string", "description": "The shell command to execute."},
				"timeout": {
					"type": "integer",
					"description": "Optional max run time in seconds for THIS command (default 30). Raise it for a "
					               "slow command (install, long scan) and re-run after a timeout. Capped at the "
					               "server's configured maximum task timeout; values below the default are floored. "
					               "A background command without `timeout` runs up to that maximum."
				},
				"description": _DESCRIPTION_SCHEMA,
				"background": _BACKGROUND_SCHEMA,
				"probe": {
					"type": "boolean",
					"description": "Mark a read-only check you run for yourself, not shown to the user: a tool's help "
					               "or version (`tool -h 2>&1 | grep -i json`, `tool --version`), whether a tool "
					               "exists (`command -v tool`, `which tool`), or a syntax check (`sh -n x.sh`, "
					               "`bash -n x.sh`, `python3 -m py_compile x.py`). Only these shapes, optionally "
					               "piped into grep/head/tail, run as probes; any other command runs as a normal one."
				}
			},
			"required": ["command", "description"]
		}
	}}

	def display(self, call):
		return call.get("command", "")

	def label(self, call):
		return f"shell: {call.get('command', '')[:40]}"

	def preflight(self, call, ctx):
		"""Refuse to read the installation's secrets, or to run the tool of a disabled task: no rule, approval or
		bypass lifts this on the host (a disabled task's tool is refused in the sandbox too)."""
		command, engine = call.get("command", ""), ctx.permission_engine
		# The permission check has read the command: its parsed form is the one checked here.
		parsed = engine.parsed(command)
		denial = None if ctx.isolated else secret_read(parsed)
		disabled = next((v.reason for v in map(engine.check_command, parsed.commands) if v.kind == "disabled"), None)
		denial = denial or disabled
		if not denial:
			return None
		call.failed = True
		if disabled and denial == disabled:
			yield Warning(message=disabled)
		yield Ai(content=command, ai_type="shell")
		yield Ai(content=f"[denied] {denial}", ai_type="shell_output")
		return True

	def run(self, call, ctx):
		from secator.tasks.command import command as CommandTask
		command = exec_command = call.get("command", "")
		if ctx.dry_run:
			where = f" (in sandbox {_sandbox_container_name(ctx)})" if ctx.isolated else ""
			yield Info(message=f"[DRY RUN]{where} Would run: {command}")
			return
		if ctx.isolated:
			try:
				exec_command = _wrap_docker_exec(_ensure_sandbox_container(ctx), command)
			except Exception as e:
				call.failed = True
				yield Ai(content=command, ai_type="shell")
				yield Ai(content=f"[sandbox error] could not start isolation container: {e}", ai_type="shell_output")
				return
			if call.background and ctx.jobs.cancelled(call):
				return  # cancelled while the sandbox started, maybe after the cancel stopped waiting
		timeout = _timeout(call.get("timeout"), call.background)
		full = {}
		# A probe runs without a runner, so nothing stores it: the model reads it and it stays in the history,
		# but no chat item is made.
		if call.get("probe") is True and not call.background and is_probe(command):
			context = {**result_context(call, ctx), "ai_query_result": True}
			timeout = timeout if timeout > 0 else _SHELL_TIMEOUT  # a probe is always bounded
			if ctx.isolated:  # killing the host-side docker exec would leave the probe running in the sandbox
				exec_command = _wrap_docker_exec(
					_sandbox_container_name(ctx), f"timeout -s KILL {timeout} sh -c {shlex.quote(command)}")
			output, code, timed_out = _capture(exec_command, timeout)
			debug(f"probe {command!r}: exit {code}", sub="ai.probe")
		else:
			context, hooks = child_context(call, ctx)
			hooks = {**hooks.get(Task, {})}

			def keep_output(runner):
				# Before the drivers store the runner on its end: they keep this output, never the raw one.
				full["text"] = _scrub_secrets(_plain(runner.output))
				runner.output = _stored(full["text"])

			hooks["on_end"] = [keep_output, *hooks.get("on_end", [])]
			try:
				# The command task is built directly, so its output is kept: its hooks are the ones of a
				# task. No tty: a command that prompts (sudo) fails at once instead of hanging the run.
				runner = CommandTask(
					[exec_command], hooks=hooks, context=context,
					**{**child_run_opts(ctx), "print_cmd": False, "dangerous": False,
					   "env": {**_sanitized_env(), **_disabled_env()}, "tty": False, "description": call.description})
				ctx.record_runner(runner, context["task_id"])
				runner.max_timeout = timeout
				runner.monitor_poll_interval = min(1.0, timeout) if timeout > 0 else 1.0  # the default would miss a short one
				yield Ai(content=command, ai_type="shell", _context=context, extra_data={
					"runner_id": context["task_id"], "runner_type": "task", "description": call.description})
				runner.run()
			except Exception as e:
				raise ToolError(f"Shell command failed: {e}")
			output, code, timed_out = runner.output, runner.return_code, runner.timed_out
		# Secrets are removed before the output is saved or cut.
		call.failed = code != 0 or timed_out
		text = full.get("text", _scrub_secrets(_plain(output)))
		end = f"timed out after {timeout}s" if timed_out else f"exit {code}"
		output = _view(text, end, lambda: _save_output(ctx, text), context.get("task_id", ""))
		if timed_out:
			ceiling = CONFIG.celery.task_max_timeout
			cap = f" (max {ceiling}s)" if ceiling is not None and ceiling > 0 else ""
			output += (f"\nIf this command just needs longer, re-run it with a higher `timeout`{cap}. A server or a "
			           "listener never returns: run it with `background: true`, bound to an address the target can reach "
			           "(not 127.0.0.1). Otherwise change the approach.")
		elif code == 127:
			output += _missing_help(ctx, text)
		elif call.failed:
			output += _usage_help(ctx, command, text)
		runner_id = {"runner_id": context["task_id"]} if "task_id" in context else {}  # a probe has no runner
		yield Ai(content=output, ai_type="shell_output", extra_data=runner_id, _context=context)
