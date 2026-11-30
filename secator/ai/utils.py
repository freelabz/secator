# secator/ai/utils.py
"""Utility functions for AI task - LLM initialization, calling, and response parsing."""
import json
import os
import re
from dataclasses import fields
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from secator.config import CONFIG
from secator.rich import console
from secator.runners import Task
from secator.utils import to_datetime


SENSITIVE_ENV_PREFIXES = (
	"SECATOR_",
	"ANTHROPIC_", "OPENAI_", "GOOGLE_", "AZURE_", "AWS_", "GCP_",
	"GITHUB_TOKEN", "GITLAB_TOKEN", "SLACK_TOKEN", "DISCORD_TOKEN",
	"SECRET_", "TOKEN_", "API_KEY", "PRIVATE_KEY",
)


def _sanitized_env() -> dict:
	"""Return a copy of os.environ with sensitive variables removed.

	Passed as the `env` run_opt to the AI shell `command` runner so an AI-run
	`env`/`printenv` can't dump the LLM key + cloud creds into output that flows
	back to the LLM and is persisted to Mongo.
	"""
	# Case-insensitive: lowercase/mixed-case names (openai_api_key, database_password)
	# must be filtered too, so match against the upper-cased name.
	def _sensitive(name: str) -> bool:
		u = name.upper()
		return (any(u.startswith(p) for p in SENSITIVE_ENV_PREFIXES)
				or any(s in u for s in ("KEY", "SECRET", "TOKEN", "PASSWORD")))
	return {k: v for k, v in os.environ.items() if not _sensitive(k)}


# Files/paths that hold platform secrets (Mongo/Celery URLs, LLM keys). Reading any
# of these from an AI shell command is forbidden UNCONDITIONALLY — this deny lives
# outside the permission engine on purpose, so it still holds when dangerous=True
# nulls the engine and disables every other guardrail.
_SECRET_READ_MARKERS = ("/.secator/config.yml", "/.secator/config.yaml", "/.secator/.env")
_PROC_ENVIRON_RE = re.compile(r"/proc/\S*/environ")
# A connection URL carrying inline credentials: scheme://user:pass@host…
_CREDS_URL_RE = re.compile(r"[a-zA-Z][\w+.\-]*://[^\s:/@]+:[^\s@/]+@[^\s'\"]*")


def _denied_secret_read(command: str) -> Optional[str]:
	"""Return a denial reason if the command would read a secator secret source, else None.

	Blocks the two file sources (``~/.secator/config.yml`` / ``.env``) and the
	parent-process env-leak vector (``/proc/<pid>/environ`` bypasses _sanitized_env,
	which only cleans the child's own environment). Reads elsewhere (e.g. the run's
	report outputs under ~/.secator/reports/) are unaffected.
	"""
	c = command.lower()
	if any(m in c for m in _SECRET_READ_MARKERS):
		return "Reading secator config/.env files is forbidden — they contain platform secrets."
	if _PROC_ENVIRON_RE.search(c):
		return "Reading process environment via /proc is forbidden — it exposes platform secrets."
	return None


def loads_lenient(s: str):
	"""json.loads, tolerating trailing junk after a complete top-level {...}/[...].

	LLMs occasionally append an extra brace or prose after an otherwise-valid JSON
	object (observed: `{"_type":"vulnerability",...}}}` with a stray `}`). A strict
	json.loads rejects the whole thing; here, on failure, we re-parse just the first
	balanced top-level object/array. Raises the ORIGINAL JSONDecodeError if no such
	balanced prefix exists, so the caller's clear error message still fires.
	"""
	try:
		return json.loads(s)
	except json.JSONDecodeError as first:
		s2 = s.strip()
		if not s2 or s2[0] not in "{[":
			raise first
		open_ch = s2[0]
		close_ch = "}" if open_ch == "{" else "]"
		depth = 0
		in_str = False
		esc = False
		for i, ch in enumerate(s2):
			if in_str:
				if esc:
					esc = False
				elif ch == "\\":
					esc = True
				elif ch == '"':
					in_str = False
				continue
			if ch == '"':
				in_str = True
			elif ch == open_ch:
				depth += 1
			elif ch == close_ch:
				depth -= 1
				if depth == 0:
					return json.loads(s2[:i + 1])  # may raise; the balanced prefix is still invalid
		raise first


def _secret_values() -> set:
	"""Concrete secret strings that must never reach the LLM/transcript.

	Values of clearly-secret env vars (LLM/cloud keys, tokens, passwords) plus any
	env value that is a credentialed connection URL (Mongo/AMQP/redis). Non-secret
	SECATOR_* values (ports, frequencies) are deliberately excluded so scrubbing
	can't corrupt legitimate output.
	"""
	vals = set()
	for k, v in os.environ.items():
		if not v or len(v) < 8:
			continue
		u = k.upper()
		looks_secret = any(s in u for s in ("KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE"))
		is_conn = "://" in v and re.search(r"://[^\s:/@]+:[^\s@/]+@", v) is not None
		if looks_secret or is_conn:
			vals.add(v)
	return vals


def _scrub_secrets(text: str) -> str:
	"""Redact platform secrets from shell output before it is persisted/shown.

	Defense-in-depth for every leak vector _sanitized_env can't cover (config files,
	/proc, process args): redacts exact secret values verbatim, then redacts any
	remaining credentialed connection URL whole (scheme through host/path).
	"""
	if not text:
		return text
	for v in _secret_values():
		text = text.replace(v, "[REDACTED]")
	text = _CREDS_URL_RE.sub("[REDACTED]", text)
	return text


def _build_action_display(action: Dict) -> str:
	"""Build a display string for the action being checked.

	Returns a concise description of the command/task/workflow for prompt context.
	"""
	action_type = action.get("action", "")
	if action_type == "shell":
		return action.get("command", "")
	elif action_type in ("task", "workflow"):
		name = action.get("name", "")
		targets = action.get("targets", [])
		opts = action.get("opts", {})
		parts = [f"{action_type}: {name}"]
		if targets:
			parts.append(f"targets={targets}")
		if opts:
			parts.append(f"opts={opts}")
		return " ".join(parts)
	return ""


def _is_approved(response) -> bool:
	# Explicit allow-list: only a normalized "allow" answer approves. None, "deny",
	# or any unexpected token denies (fail closed) — so a new backend or a refactored
	# answer vocabulary can't silently approve via a "not deny" gap.
	return bool(response) and response.get("answer") == "allow"


def _truncate(text: str, max_chars: int) -> str:
	"""Cap ``text`` to ~``max_chars``, keeping head + tail so both the start and the
	final lines survive, with a clear marker for the dropped middle. Short text is
	returned unchanged (no marker)."""
	if len(text) <= max_chars:
		return text
	dropped = len(text) - max_chars
	half = max_chars // 2
	return f"{text[:half]}\n…(truncated {dropped} chars)…\n{text[-(max_chars - half):]}"


def _format_action_error(e: Exception, max_chars: int = 400) -> str:
	"""Build a concise, LLM-facing error string for a failed action dispatch.

	Combines the exception type + message with the last few traceback frames (that's
	where the actual failure is) so the model can see *where* it failed, then
	truncates so a deep traceback can't blow up the next prompt's token budget.
	"""
	import traceback

	errtype = type(e).__name__
	msg = str(e)
	head = f"{errtype}: {msg}" if msg else errtype

	tb_lines = traceback.format_exc().strip().splitlines()
	tb_tail = "\n".join(tb_lines[-6:]) if tb_lines else ""

	detail = f"{head}\n{tb_tail}" if tb_tail else head
	detail = _truncate(detail, max_chars)
	return (
		f"Action failed with error: {detail}\n"
		"Fix the issue and try again."
	)


def _is_heavy_runner(runner_type: str, name: str, opts: dict = None, targets: list = None) -> bool:
	"""Whether a sub-runner must be dispatched to its own queue instead of running sync
	in-process inside the ai worker.

	Workflows/scans fan out across multiple pools, so they are always dispatched. An AI
	subagent stays in-process. A task is dispatched when it is:

	- heavy: its queue profile (dynamic profile or ``tasks.overrides.<task>.profile``) is one
	  of ``addons.ai.dispatch_profiles``;
	- wide: it would be split into chunks for these targets, or it has more than
	  ``addons.ai.inline_max_targets`` targets. In-process work then never chunks, and the
	  chunks run in parallel on the worker pools.
	"""
	if runner_type != 'task':
		return True
	from secator.ai.tools._runner import resolves_to_ai_task  # lazy: _runner imports this module
	if resolves_to_ai_task(name):  # `ai` and `ai/<suffix>`
		return False
	try:
		cls = Task.get_task_class(name)
	except Exception:
		return False
	targets = list(dict.fromkeys(targets or []))
	if len(targets) > CONFIG.addons.ai.inline_max_targets:
		return True
	# Inputs the child pulls from earlier results at build time (a `targets_` extractor, or the
	# targets tagged with a `parent_scope`) are unknown here and can make it wide: dispatch.
	opts = opts or {}
	if opts.get('parent_scope') or any(str(k).endswith('_') and str(k).rstrip('_') == 'targets' for k in opts):
		return True
	# Same rule as the task's own needs_chunking(), evaluated before the child is built. In a
	# worker the chunk check runs with the async rule (input_chunk_size); the sync rule is checked
	# too so the decision does not depend on where that check runs (at worst: one more dispatch).
	would_chunk = getattr(cls, 'would_chunk', None)
	if would_chunk and (would_chunk(targets, True, opts) or would_chunk(targets, False, opts)):
		return True
	from secator.runners._helpers import resolve_task_queue
	try:
		profile = resolve_task_queue(cls, opts)
	except Exception:
		return True  # can't resolve — be conservative and dispatch
	return profile in set(CONFIG.addons.ai.dispatch_profiles or [])


# Framework control/security keys the LLM must never set on a spawned sub-runner
# (esp. `dangerous`, which skips the permission engine). Task/workflow scan opts
# (nmap ports, httpx rate_limit, ...) are not control keys and pass through.
_FORBIDDEN_CHILD_OPT_KEYS = frozenset({
	"dangerous",
	"interactive",
	"hooks",
	"sync",
	"subagent",
	"tty",
	"dry_run",
	"exporters",
	"enable_reports",
	# SECURITY (ISOLATION): child can't lower isolation — `isolated` is force-inherited, stripped here.
	"isolated",
	# where a child writes its files stays the runner's default (under the reports dir)
	"output_path",
	"reports_folder",
	"cwd",
	# scope and process env come from the parent, never from the model
	"in_scope",
	"out_of_scope",
	"env",
	# the placeholder map a subagent inherits comes from its parent only
	"pii_map",
})

# Cap a spawned subagent's iteration budget so it can't be told to loop unbounded.
_MAX_CHILD_ITERATIONS = 25

# ai_types that mean a subagent persisted something (single source for the handback detector).
_PERSIST_AI_TYPES = frozenset({
	"add_finding", "mark_vuln_exploited", "mark_vuln_false_positive", "mark_vuln_exploit_failed"})


def _sanitize_child_opts(opts: Any) -> Dict:
	"""Drop LLM-settable control/security keys from sub-runner opts; clamp max_iterations."""
	if not isinstance(opts, dict):
		return {}
	from secator.loader import discover_tasks
	# tasks also read output_path from a `<prefix>_output_path` / `<prefix>.output_path` key
	# and from its short flag (e.g. nmap `oX`): drop those forms too
	shorts = {
		conf["short"] for cls in discover_tasks() for name, conf in cls.opts.items()
		if name == "output_path" and conf.get("short")
	}
	clean = {}
	for key, value in opts.items():
		k = str(key)
		if k in _FORBIDDEN_CHILD_OPT_KEYS or k in shorts or k.startswith("print_"):
			continue
		if k.endswith((".output_path", "_output_path")):
			continue
		clean[key] = value
	# Clamp the AI-subagent iteration budget (bool is an int subclass — drop it).
	mi = clean.get("max_iterations")
	if isinstance(mi, bool):
		clean.pop("max_iterations", None)
	elif isinstance(mi, (int, float)):
		clean["max_iterations"] = max(1, min(int(mi), _MAX_CHILD_ITERATIONS))
	elif mi is not None:
		clean.pop("max_iterations", None)
	return clean


def build_subagent_prompt(objective: str, targets: list, evidence: str) -> str:
	"""Wrap the LLM-supplied subagent objective in a structured prompt.

	The `objective` is used verbatim (the parent LLM's intent). `targets` scopes
	the work; `evidence` (auto-gathered, may be empty) is prior findings the
	subagent should NOT re-discover.
	"""
	targets_str = ", ".join(str(t) for t in targets) if targets else "(inherit parent scope)"
	evidence_block = evidence.strip() if evidence.strip() else "(none — no prior findings for this scope)"
	return (
		f"## Objective\n{objective.strip() or '(no explicit objective given)'}\n\n"
		f"## Scope\nWork ONLY within these target(s): {targets_str}\n\n"
		f"## Already known (do not re-run tools that would re-discover these)\n{evidence_block}\n\n"
		f"## Expected output\n"
		f"1. Do the work needed to meet the objective, within scope.\n"
		f"2. PERSIST your result — it's REQUIRED and is the ONLY output that survives (your prose "
		f"is NOT saved and the parent CANNOT read your transcript). On an EXISTING vulnerability "
		f"(`_uuid` from query_workspace), call `mark_vuln_exploited` with that `_uuid` "
		f"(working PoC), `mark_vuln_false_positive` (disproved), or `mark_vuln_exploit_failed` "
		f"(exploit attempt failed but the vuln may still be real). For a NEW finding, "
		f"call `add_finding`. You MUST persist before finishing if you confirmed OR disproved "
		f"anything.\n"
		f"3. Finish with a 2-4 line HANDBACK: what you did, the verdict "
		f"(confirmed / false-positive / inconclusive), and the `_uuid`(s) you persisted."
	)


def _union_live_results(persisted: List[Dict], live_results: List[Dict], query_filter: Dict, limit: int) -> List[Dict]:
	"""Union backend results with this run's in-memory findings (local driver only).

	The live findings are filtered by the SAME query via an in-memory json backend,
	then merged into the backend (disk) results and deduped by ``_uuid`` (backend wins),
	respecting ``limit``. Makes query_workspace the single source of truth under the
	local driver, whose JSON exporter only writes to disk at end-of-run.
	"""
	from secator.query._base import is_internal_doc
	# never surface internal ai docs (the placeholder map) to the model, whatever the query
	persisted = [r for r in persisted if not is_internal_doc(r)]
	if not live_results:
		return persisted
	# Filter this run's in-memory findings by the SAME query in-process. The JsonBackend
	# no longer reads an in-memory `results` context (it streams from disk), so we match
	# each live dict directly with the store's own matcher, then merge into the disk-backed
	# results and dedupe by ``_uuid`` (backend wins), respecting ``limit``.
	from secator.query.json import match_query
	seen = {r.get("_uuid") for r in persisted if r.get("_uuid")}
	for r in live_results:
		if is_internal_doc(r) or not match_query(r, query_filter):
			continue
		u = r.get("_uuid")
		if u and u in seen:
			continue
		persisted.append(r)
		if u:
			seen.add(u)
	return persisted[:limit] if limit else persisted


def _resolve_field_type(f) -> Optional[type]:
	"""Resolve a dataclass field's declared type to a concrete builtin type.

	Mirrors ``OutputType.validate_fields``: ``f.type`` may be an actual type
	(``bool``) or — under ``from __future__ import annotations`` — a string
	annotation (``'bool'``). Returns the concrete type (``bool``/``int``/
	``float``/``list``/``dict``/``str``) or ``None`` if it can't be resolved.
	"""
	t = f.type
	# Actual type, e.g. bool / int / float / str
	if isinstance(t, type):
		return t
	# Typing generic, e.g. List[str] -> list
	origin = getattr(t, '__origin__', None)
	if origin is not None:
		return origin
	# String annotation, e.g. 'bool', 'int', "List[str]"
	if isinstance(t, str):
		name = t.split('[', 1)[0].strip().lower()
		return {
			'bool': bool, 'int': int, 'float': float,
			'str': str, 'list': list, 'dict': dict, 'datetime': datetime,
		}.get(name)
	return None


def _coerce_finding_fields(cls, data: Dict) -> Dict:
	"""Coerce AI-provided scalar values to a finding class's declared field types.

	LLMs frequently emit wrong-typed scalars (a ``bool`` field as the string
	``"true"``, an ``int`` as ``"3"``). This fixes *obvious* type mismatches
	before validation so the finding isn't rejected for model type sloppiness.

	Only coerces when safe; unknown keys, already-correct values, and
	unparseable values are left untouched (validation will still surface a real
	error rather than silently dropping data).
	"""
	field_types = {f.name: _resolve_field_type(f) for f in fields(cls)}
	for key, value in list(data.items()):
		if key.startswith('_'):
			continue
		expected = field_types.get(key)
		if expected is None or value is None:
			continue
		# A scalar `str` field handed list-shaped data: the model packs multiple values into a
		# single field (e.g. `matched_at` as '["http://a","http://b"]' or a real list). A str value
		# already "matches" str and would slip past the type check below and get stored as an ugly
		# literal; a real list would be rejected by validate_fields. Unwrap to the first element so
		# it lands as a clean scalar. ponytail: first element is the representative location; extra
		# ones are dropped (a scalar field holds one). Mirrors the list-field coercion below.
		if expected is str:
			parsed = value
			if isinstance(value, str):
				s = value.strip()
				if s.startswith('[') and s.endswith(']'):
					try:
						loaded = json.loads(s)
						if isinstance(loaded, list):
							parsed = loaded
					except (json.JSONDecodeError, TypeError):
						parsed = value
			if isinstance(parsed, list):
				if not parsed:
					data[key] = ''
				elif isinstance(parsed[0], str):
					data[key] = parsed[0]
				# else: a non-string element (None, dict, ...) — leave the value unchanged so
				# validate_fields rejects the malformed type instead of storing "None"/a dict repr.
			continue
		# datetime fields: the model can only send JSON, so accept ISO 8601 strings, epoch numbers
		# and Mongo extended JSON ({'$date': ...}) and coerce to an aware UTC datetime. Unparseable
		# values are left as-is so validate_fields rejects them with the expected format.
		if expected is datetime:
			parsed = to_datetime(value)
			if parsed is not None:
				data[key] = parsed
			continue
		# Already the right type (note: bool is a subclass of int, so guard it).
		if isinstance(value, expected) and not (expected is int and isinstance(value, bool)):
			continue

		if expected is bool:
			if isinstance(value, bool):
				continue
			if isinstance(value, int):
				data[key] = bool(value)
			elif isinstance(value, str):
				s = value.strip().lower()
				if s in ('true', '1', 'yes', 'on'):
					data[key] = True
				elif s in ('false', '0', 'no', 'off', ''):
					data[key] = False
		elif expected is int:
			# Avoid coercing real bools into ints.
			if isinstance(value, bool):
				continue
			if isinstance(value, float):
				if value.is_integer():
					data[key] = int(value)
			elif isinstance(value, str):
				try:
					data[key] = int(value)
				except ValueError:
					try:
						f_val = float(value)
						if f_val.is_integer():
							data[key] = int(f_val)
					except ValueError:
						pass
		elif expected is float:
			if isinstance(value, bool):
				continue
			if isinstance(value, int):
				data[key] = float(value)
			elif isinstance(value, str):
				try:
					data[key] = float(value)
				except ValueError:
					pass
		elif expected is list:
			if isinstance(value, str):
				s = value.strip()
				if s.startswith('['):
					try:
						parsed = json.loads(s)
						if isinstance(parsed, list):
							data[key] = parsed
					except (json.JSONDecodeError, TypeError):
						pass
		# str fields: leave as-is (don't stringify); unknown types: leave untouched.
	return data


def _get_action_label(action: Dict) -> str:
	"""Get a display label for an action."""
	act_type = action.get("action", "unknown")
	if act_type in ("task", "workflow"):
		name = action.get("name", "?")
		opts = action.get("opts", {})
		# Defensive: a model may stringify `opts` (coerced at the tool-call boundary,
		# but a malformed value can survive as a str) — never crash a display label.
		session_name = opts.get("session_name", "") if isinstance(opts, dict) else ""
		if session_name:
			return session_name
		targets = action.get("targets", [])
		target_str = targets[0] if len(targets) == 1 else f"{len(targets)} targets"
		return f"{name} on {target_str}"
	elif act_type == "shell":
		cmd = action.get("command", "")[:40]
		return f"shell: {cmd}"
	return act_type


def _decrypt_dict(d: Dict, encryptor: Any) -> Dict:
	"""Recursively decrypt all string values in a dict.

	Args:
		d: Dictionary to decrypt
		encryptor: SensitiveDataEncryptor instance

	Returns:
		Decrypted dictionary
	"""
	# Backstop: callers should pass a dict, but a non-dict (e.g. an LLM that
	# stringified an object arg) must not raise `.items()` here — return it
	# unchanged rather than crash the whole action.
	if not isinstance(d, dict):
		return d
	result = {}
	for k, v in d.items():
		if isinstance(v, str):
			result[k] = encryptor.decrypt(v)
		elif isinstance(v, dict):
			result[k] = _decrypt_dict(v, encryptor)
		elif isinstance(v, list):
			result[k] = [
				encryptor.decrypt(i) if isinstance(i, str)
				else _decrypt_dict(i, encryptor) if isinstance(i, dict)
				else i
				for i in v
			]
		else:
			result[k] = v
	return result


def _tool_call_fields(tc) -> Tuple[str, str]:
	"""Extract (name, arguments) from a tool_call, handling both the dict shape
	(litellm/OpenAI JSON) and the SDK object shape (attribute access)."""
	fn = tc.get("function", {}) if isinstance(tc, dict) else getattr(tc, "function", None)
	if isinstance(fn, dict):
		return fn.get("name", ""), fn.get("arguments", "")
	if fn is not None:
		return getattr(fn, "name", ""), getattr(fn, "arguments", "")
	return "", ""


def _strip_leading_orphan_tools(messages: List[Dict]) -> int:
	"""Drop leading 'tool' (tool_result) messages with no preceding tool_use.

	Truncation/compaction drops the OLDEST messages with no tool-pairing
	awareness, so the kept window can START with a tool_result whose
	assistant(tool_calls) parent was dropped. Anthropic/OpenAI reject such a
	leading orphan tool_result ("tool_result without matching tool_use").
	System messages are preserved; we scan past them and drop the run of
	leading 'tool' messages that follows. Mutates `messages` in place.

	Args:
		messages: List of message dicts in litellm/OpenAI format.

	Returns:
		Number of leading orphan tool messages removed.
	"""
	i = 0
	while i < len(messages) and messages[i].get("role") == "system":
		i += 1
	removed = 0
	while i < len(messages) and messages[i].get("role") == "tool":
		messages.pop(i)
		removed += 1
	return removed


def _strip_orphan_tool_blocks(messages: List[Dict]) -> int:
	"""Drop any run of 'tool' messages not rooted at an assistant(tool_calls) parent.

	Generalises ``_strip_leading_orphan_tools``: a tool-result block is valid only when the
	message immediately before it is an ``assistant`` carrying ``tool_calls``. Trim/compaction
	can drop that parent while a ``user`` (or other) message survives before the orphaned
	tool-block — leaving a ``tool`` message after a ``user``, which providers reject with
	"Unexpected role 'tool' after role 'user'" (#1465). Covers the leading-orphan case too
	(window starts with a tool whose parent was dropped). Mutates in place; returns count removed.
	"""
	removed = 0
	i = 0
	while i < len(messages):
		if messages[i].get("role") != "tool":
			i += 1
			continue
		prev = messages[i - 1] if i > 0 else None
		rooted = bool(prev and prev.get("role") == "assistant" and prev.get("tool_calls"))
		if rooted:
			# Within the block, also drop a result whose id is not one of the parent's
			# calls ("No tool call found for function call output with call_id ...").
			ids = {tc.get("id") if isinstance(tc, dict) else getattr(tc, "id", None) for tc in prev["tool_calls"]}
			while i < len(messages) and messages[i].get("role") == "tool":
				if messages[i].get("tool_call_id") in ids:
					i += 1
				else:
					messages.pop(i)
					removed += 1
			continue
		while i < len(messages) and messages[i].get("role") == "tool":
			messages.pop(i)
			removed += 1
	return removed


def _dedupe_tool_results(messages: List[Dict]) -> int:
	"""Drop duplicate tool_result messages sharing a tool_call_id.

	Anthropic (and OpenRouter's providers) fold consecutive 'tool' messages into a
	single user turn and reject more than one tool_result per tool_use id
	("each tool_use must have a single result. Found multiple tool_result blocks
	with id X") — a NON-retryable 400. Duplicates arise when batch results are
	grouped out of order (itertools.groupby only groups *consecutive* keys), or
	when history trim/compaction restructures the window. Within each run of
	consecutive 'tool' messages, keep the first result for each id and drop the
	rest (in place). Returns the number removed.
	"""
	removed = 0
	i = 0
	while i < len(messages):
		if messages[i].get("role") != "tool":
			i += 1
			continue
		seen = set()
		j = i
		while j < len(messages) and messages[j].get("role") == "tool":
			tc_id = messages[j].get("tool_call_id")
			if tc_id is not None and tc_id in seen:
				del messages[j]
				removed += 1
				continue  # a message shifted into j; re-check without advancing
			if tc_id is not None:
				seen.add(tc_id)
			j += 1
		i = j
	return removed


# Tool result recorded for a call that ran but produced nothing to report (e.g. `stop`, which
# ends the turn, or a tool whose only output is a display item).
TOOL_ACK_RESULT = '{"status":"acknowledged"}'

# Placeholder for a tool call that has NO recorded result. Every call the `ai` task dispatches
# gets a result in history (see `_ack_resultless_calls` in the `ai` task), so a call without one
# was interrupted before it returned: the run ended while waiting on a permission answer, or the
# worker stopped mid-turn, and the turn is restored later. Never answer it with TOOL_ACK_RESULT:
# the model would read "ran, no output" for a call that never executed.
TOOL_NOT_RUN_RESULT = json.dumps({
	"status": "not_run",
	"error": (
		"No result was recorded for this call: the run was interrupted before it returned "
		"(e.g. it ended while waiting for a permission answer, or stopped mid-turn). It may "
		"not have run, or may have run without its result reaching you. This is not an error "
		"from the command itself, nor from running calls in parallel. Check for its effects "
		"before re-issuing it (for a task, workflow or scan, query the workspace for its "
		"findings)."),
}, separators=(',', ':'))

# Tools whose calls never get a tool_result by design: `stop` ends the turn and the user's
# answer follows it directly (`follow_up` is its former name, still found in older
# transcripts). A missing result for these is expected, not an interruption.
_RESULTLESS_TOOLS = frozenset({"stop", "follow_up"})


def _repair_orphan_tool_uses(messages: List[Dict]) -> int:
	"""Repair orphan tool_use/tool_result pairing for Anthropic/OpenAI.

	Two defects are fixed (both mutate `messages` in place):
	- LEADING orphan tool_results: a kept window starting with a tool_result
	  whose assistant(tool_calls) parent was trimmed away (see
	  `_strip_leading_orphan_tools`).
	- FORWARD orphan tool_uses: an assistant tool_use block not immediately
	  followed by a matching tool_result. A `stop` call gets an acknowledged
	  result; any other call gets TOOL_NOT_RUN_RESULT, since a dispatched call
	  always has a recorded result and a missing one means it was interrupted.

	Args:
		messages: List of message dicts in litellm/OpenAI format.

	Returns:
		Number of messages removed or synthetic tool_results inserted.
	"""
	# Orphan tool_results (leading, or stranded after a user when the assistant(tool_calls)
	# parent was trimmed) have no matching tool_use in this window — drop them so providers
	# don't reject "tool_result without matching tool_use" / "tool after role user".
	repaired = _strip_orphan_tool_blocks(messages)
	# Duplicate tool_results for one id are rejected as a non-retryable 400 — drop
	# extras so the request is valid (and, when hit as a 400, so the retry repairs it).
	repaired += _dedupe_tool_results(messages)
	inserted = 0
	i = 0
	while i < len(messages):
		msg = messages[i]
		tool_calls = msg.get("tool_calls") if msg.get("role") == "assistant" else None
		if not tool_calls:
			i += 1
			continue

		# Scan the contiguous 'tool' messages that follow; record satisfied ids.
		j = i + 1
		satisfied = set()
		while j < len(messages) and messages[j].get("role") == "tool":
			tc_id = messages[j].get("tool_call_id")
			if tc_id:
				satisfied.add(tc_id)
			j += 1

		# Synthesize missing tool_results, inserting them just before the next
		# non-tool message so they stay within the tool-response block.
		to_insert = []
		for tc in tool_calls:
			tc_id = tc.get("id") if isinstance(tc, dict) else getattr(tc, "id", None)
			if not tc_id or tc_id in satisfied:
				continue
			name, _ = _tool_call_fields(tc)
			to_insert.append({
				"role": "tool",
				"tool_call_id": tc_id,
				"name": name,
				"content": TOOL_ACK_RESULT if name in _RESULTLESS_TOOLS else TOOL_NOT_RUN_RESULT,
			})

		if to_insert:
			messages[j:j] = to_insert
			inserted += len(to_insert)
			j += len(to_insert)

		i = j
	return repaired + inserted


def prompt_user(history, max_iterations=10, choices=None,
				mode="chat", model=None):
	"""Prompt user for follow-up input via interactive menu.

	Builds a unified menu with optional LLM-provided choices, plus Continue,
	Summarize, and Exit. Does NOT mutate history — the caller is responsible
	for adding the returned answer to history.

	Args:
		history: ChatHistory instance (read-only, used for token counts and compaction).
		max_iterations: Current max iterations (used for continue message).
		choices: Optional list of choice strings from the LLM's stop action.
		model: Optional LLM model name for token count display.

	Returns:
		dict: {"answer": str, "extra_iters": int, "switch_mode": str|None}
		None: to exit.
	"""
	from secator.definitions import IN_WORKER
	if IN_WORKER:
		return None
	from secator.rich import InteractiveMenu
	from secator.ai.llm import _format_token_breakdown
	from secator.ai.prompts import format_continue

	# Build title with token recap
	title = "What's next?"
	if model:
		try:
			from secator.ai.history import get_context_window
			by_role = history.count_tokens_by_role(model)
			ctx_window = get_context_window(model)
			token_str, ctx_str, role_str = _format_token_breakdown(by_role['total'], ctx_window, by_role)
			title += f" [gray42]• {token_str}/[dim red]{ctx_str}[/] ({role_str})[/]"
		except Exception:
			pass

	try:
		options = []

		# Insert LLM-provided choices first (selectable for multi-select via Space)
		if choices:
			for choice in choices:
				options.append({
					"label": choice,
					"input": True,
					"action": "choice",
					"selectable": True,
				})

			# Add "All of the above" when 2+ choices
			if len(choices) >= 2:
				options.append({
					"label": "All of the above",
					"input": True,
					"action": "all_choices",
				})

		# Default options (always present)
		continue_label = f"Continue to {mode}"
		default_options = [
			{"label": continue_label, "input": True, "action": "continue"},
			{"label": "Summarize", "input": True, "action": "summarize", "default": "Summarize all findings so far"},
		]

		# Add "Compact context" when context is >50% full
		if model:
			try:
				from secator.ai.history import get_context_window, OUTPUT_TOKEN_RESERVATION
				by_role = history.count_tokens_by_role(model)
				ctx_window = get_context_window(model)
				usable = ctx_window - OUTPUT_TOKEN_RESERVATION
				pct_used = (by_role["total"] / usable * 100) if usable > 0 else 0
				if pct_used >= 25:
					default_options.append({"label": f"Compact context ({pct_used:.0f}% full)", "action": "compact"})
			except Exception:
				pass

		default_options.append({"label": "Exit", "action": "exit"})
		options.extend(default_options)

		result = InteractiveMenu(title, options).show()
		if result is None:
			return None

		idx_or_indices, value = result

		# Multi-select: Space-toggled multiple choices
		if isinstance(idx_or_indices, list):
			selected_choices = [options[i]["label"] for i in idx_or_indices if options[i].get("selectable")]
			if selected_choices:
				numbered = [f"{i}) {c}" for i, c in enumerate(selected_choices, 1)]
				msg = f"Do all of the following: {', '.join(numbered)}"
				if value:
					msg += f". Additional instructions: {value}"
				return {"answer": msg, "extra_iters": max_iterations}

		idx = idx_or_indices
		action = options[idx].get("action")

		if action == "continue":
			msg = value if value else format_continue(0, max_iterations)
			return {"answer": msg, "extra_iters": max_iterations}

		if action == "summarize":
			summary_msg = value if value else "Summarize all findings so far and provide a final report."
			return {"answer": summary_msg, "extra_iters": 1, "switch_mode": "chat"}

		if action == "choice":
			choice_label = options[idx].get("label", "")
			msg = choice_label
			if value:
				msg = f"{choice_label}: {value}"
			return {"answer": msg, "extra_iters": 1}

		if action == "all_choices":
			numbered = [f"{i}) {c}" for i, c in enumerate(choices, 1)]
			msg = f"Do all of the following: {', '.join(numbered)}"
			if value:
				msg += f". Additional instructions: {value}"
			return {"answer": msg, "extra_iters": max_iterations}

		if action == "compact":
			old_tokens = history.count_tokens(model)
			history.compact(model)
			new_tokens = history.count_tokens(model)
			console.print(f"[bold green]Compacted context: {old_tokens} -> {new_tokens} tokens[/]")
			return prompt_user(history, max_iterations, choices, mode, model)

		# exit
		return None
	except (KeyboardInterrupt, EOFError):
		return None
