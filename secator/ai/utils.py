# secator/ai/utils.py
"""Utility functions for AI task - LLM initialization, calling, and response parsing."""
import json
import logging
import os
import random
import re
from dataclasses import fields
from datetime import datetime
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from secator.definitions import LLM_SPINNER_MESSAGES
from secator.config import CONFIG
from secator.output_types import Warning, Error
from rich.markup import escape

from secator.rich import console
from secator.runners import Task
from secator.utils import format_token_count, to_datetime

# Module-level state for litellm initialization
_llm_initialized = False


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


def init_llm(api_key: Optional[str] = None):
	"""Initialize litellm once (singleton pattern to avoid callback accumulation)."""
	global _llm_initialized

	import litellm

	# Set the key of THIS call, clearing any earlier one: litellm.api_key is process-wide, so a
	# stale key would otherwise be sent to whatever provider a later key-less call targets.
	litellm.api_key = api_key or None

	if _llm_initialized:
		return

	from litellm.integrations.custom_logger import CustomLogger

	# Suppress litellm's own debug logs unless 'litellm.debug' is explicitly set
	if "litellm.debug" not in CONFIG.debug:
		litellm.suppress_debug_info = True
		litellm.set_verbose = False
		litellm.json_logs = True
		logging.getLogger("LiteLLM").setLevel(logging.WARNING)
		logging.getLogger("litellm").setLevel(logging.WARNING)
		logging.getLogger("httpx").setLevel(logging.WARNING)

	class LLMCallbackHandler(CustomLogger):
		"""Custom handler for logging LLM calls."""
		_last_message_count = 0

		def log_pre_api_call(self, model, messages, kwargs):
			if "litellm" not in CONFIG.debug:
				return
			from secator.rich import CustomMarkdown as Markdown
			from rich.panel import Panel
			from rich.text import Text
			from rich.console import Group
			MAX_LEN = 2000
			role_styles = {"system": "blue", "user": "green", "assistant": "red", "tool": "yellow"}
			message_count = len(messages)
			# Only update counter when conversation is growing (same conversation)
			# A smaller message list means a side call (e.g. detect_mode) — show all, don't update
			is_side_call = message_count <= self._last_message_count
			prev_count = 0 if is_side_call else self._last_message_count
			if not is_side_call:
				self._last_message_count = message_count
			panels = []
			if prev_count > 0:
				panels.append(Text(f"... {prev_count} previous message(s) hidden ...", style="dim"))
			for count, msg in enumerate(messages, 1):
				if count <= prev_count:
					continue
				role = msg.get("role", "unknown").upper()
				content = msg.get("content") or ""
				content = content.strip() if isinstance(content, str) else str(content)
				style = role_styles.get(msg.get("role", ""), "white")
				if "litellm.raw" not in CONFIG.debug:
					if len(content) > MAX_LEN:
						content = content[:MAX_LEN] + f"\n\n... ({len(content) - MAX_LEN} chars truncated)"
				# For assistant messages with tool_calls, show the tool calls
				if msg.get("role") == "assistant" and msg.get("tool_calls"):
					parts = [content] if content else []
					for tc in msg["tool_calls"]:
						fn = tc.get("function", {})
						parts.append(f"**tool_call**: `{fn.get('name', '')}({fn.get('arguments', '')})`")
					renderable = Markdown("\n\n".join(parts))
				elif msg.get("role") == "assistant":
					renderable = Markdown(content)
				else:
					renderable = Text(content)

				# For tool results, pretty-print the JSON content
				title_extra = ""
				if msg.get("role") == "tool":
					tool_name = msg.get("name", msg.get("tool_call_id", ""))
					title_extra = f" [dim]{tool_name}[/]"
					try:
						from rich.pretty import Pretty
						data = json.loads(content)
						renderable = Pretty(data)
					except (ValueError, TypeError):
						pass

				panels.append(Panel(
					renderable,
					title=f"[bold {style}]{role}[/]{title_extra} [dim]({count}/{message_count})[/]",
					border_style=style
				))
			console.print(Panel(
				Group(*panels),
				title=f"[bold white]LLM REQUEST[/] [dim]({message_count} messages)[/]",
				border_style="white"
			))

		def log_success_event(self, kwargs, response_obj, start_time, end_time):
			if "litellm" not in CONFIG.debug or not response_obj.choices:
				return
			from secator.rich import CustomMarkdown as Markdown
			from rich.panel import Panel
			content, tool_calls, _ = _merge_choices(response_obj.choices)
			parts = []
			if content:
				parts.append(content)
			for tc in tool_calls:
				parts.append(f"**tool_call**: `{tc.function.name}({tc.function.arguments})`")
			text = "\n\n".join(parts) if parts else "(empty response)"
			if "litellm.raw" not in CONFIG.debug:
				MAX_LEN = 2000
				if len(text) > MAX_LEN:
					text = text[:MAX_LEN] + f"\n\n... ({len(text) - MAX_LEN} chars truncated)"
			console.print(Panel(
				Markdown(text),
				title="[bold red]LLM RESPONSE[/]",
				border_style="red"
			))

	litellm.callbacks = [LLMCallbackHandler()]
	_llm_initialized = True


def _estimate_usage(model: str, messages: List[Dict], content: str, tool_calls) -> Dict:
	"""Estimate tokens when the provider omits `usage`, so calls are never unmetered.

	Uses litellm's own token counter for the model in use — prompt tokens from the
	request messages, completion tokens from the response text (+ any tool-call
	name/arguments). Returns the same shape as the real-usage dict (cost unknown).
	"""
	import litellm

	def _count(**kw):
		try:
			return litellm.token_counter(model=model, **kw) or 0
		except Exception:
			return 0

	prompt_tokens = _count(messages=messages)
	completion_text = content or ""
	for tc in tool_calls or []:
		name, args = _tool_call_fields(tc)
		completion_text += f" {name} {args}"
	completion_tokens = _count(text=completion_text)
	return {
		"tokens": prompt_tokens + completion_tokens,
		"prompt_tokens": prompt_tokens,
		"completion_tokens": completion_tokens,
		"cost": None,
	}


class OAuth2TokenCache:
	"""In-memory OAuth2 client-credentials access token for the configured LLM endpoint.

	The token is fetched from ``addons.ai.oauth2_endpoint`` and reused until shortly before
	its ``expires_in``; ``get(force=True)`` refetches it (e.g. after a 401). It is never
	logged or persisted.
	"""

	REFRESH_MARGIN = 30  # seconds before expiry to refetch

	def __init__(self):
		import threading
		self._lock = threading.Lock()
		self._key = None
		self._token = None
		self._expires_at = 0.0

	def get(self, force=False):
		import time
		cfg = CONFIG.addons.ai
		key = (cfg.oauth2_endpoint, cfg.oauth2_client_id, cfg.oauth2_client_secret, cfg.oauth2_scope)
		with self._lock:
			if force or key != self._key or time.monotonic() >= self._expires_at:
				self._token, ttl = self._fetch(*key)
				self._key = key
				self._expires_at = time.monotonic() + max(ttl - self.REFRESH_MARGIN, ttl / 2)
			return self._token

	@staticmethod
	def _fetch(endpoint, client_id, client_secret, scope):
		"""POST a client_credentials grant (RFC 6749 4.4, HTTP Basic client auth)."""
		import math
		import requests
		from urllib.parse import quote_plus
		_, err = _normalize_api_base(endpoint)
		if err:
			raise ValueError('addons.ai.oauth2_endpoint must be https:// (http:// only for a bare localhost host).')
		data = {'grant_type': 'client_credentials'}
		if scope:
			data['scope'] = scope
		resp = requests.post(
			# RFC 6749 2.3.1: form-encode both parts before HTTP Basic.
			endpoint, data=data, auth=(quote_plus(client_id, safe=''), quote_plus(client_secret, safe='')),
			timeout=15, allow_redirects=False, verify=_ssl_verify())
		if resp.status_code != 200:
			raise RuntimeError(f'OAuth2 token request failed (HTTP {resp.status_code}).')
		try:
			body = resp.json()
			token = body['access_token']
			ttl = 300.0 if body.get('expires_in') is None else float(body['expires_in'])
		except (ValueError, KeyError, TypeError):
			token, ttl = None, 0
		# An empty token would make litellm fall back to another configured key for this base.
		if not token or not isinstance(token, str) or not math.isfinite(ttl) or ttl <= 0:
			raise RuntimeError('OAuth2 token response has no valid access_token.')
		return token, ttl


# Process-wide so every call (agent loop, subagents, compaction) shares one token; keeping it on the
# runner would put the token into runner state and subagent opts.
_oauth2_tokens = OAuth2TokenCache()


def _uses_oauth2(api_base, api_key):
	"""Whether this call gets the OAuth2 token: only with no explicit key, on the configured base."""
	cfg = CONFIG.addons.ai
	base = (cfg.api_base or '').rstrip('/')
	return bool(cfg.oauth2_endpoint and base and not api_key and (api_base or '').rstrip('/') == base)


# Overflow messages LiteLLM's own check misses, e.g. an endpoint answering 5xx for a negative
# `max_tokens` it computed as window - prompt, or Anthropic's "prompt is too long".
_CONTEXT_OVERFLOW_RE = re.compile(r'max[_ ]?tokens must be (positive|at least 1)|prompt is too long', re.I)


class LLMRefusalError(ValueError):
	"""The model (or the endpoint's moderation) declined the request and generated nothing."""

	def __init__(self, message, category=None, usage=None):
		super().__init__(message)
		self.category = category
		self.usage = usage or {}


_REFUSAL_ADVICE = ('Retrying sends the same request. Use another model, or set a fallback model '
                   '(`--fallback-model` / addons.ai.fallback_model) to retry declined turns on it.')


# Response fields that can carry model output: only their key names are ever reported.
_OUTPUT_KEY_RE = re.compile(r'content|text|message|refusal|thinking|reasoning|output|choices', re.I)


def _response_diagnostics(raw):
	"""A response's non-content fields: key names, stop reasons, usage, ids and short scalar extras."""
	kept = ('usage', 'stop_details', 'error')
	diag = {'keys': sorted(k for k in raw if k != 'original_response')}
	diag.update({
		k: v for k, v in raw.items()
		if v not in (None, '', [], {}) and not _OUTPUT_KEY_RE.search(k) and (
			k in kept or isinstance(v, (int, float, bool)) or (isinstance(v, str) and len(v) <= 100))})
	for choice in raw.get('choices') or []:
		message = choice.get('message') or {}
		diag.update({
			'choice_keys': sorted(choice), 'message_keys': sorted(message),
			'finish_reason': choice.get('finish_reason'),
			'provider_specific_field_keys': sorted(message.get('provider_specific_fields') or {})})
	return diag


def _response_shape_hint(text):
	"""Why a response (its raw keys or body, as text) is not an OpenAI chat completion, or ''."""
	if "'stop_reason'" in text and "'content'" in text:
		return 'it looks like the Anthropic Messages format: route the model as anthropic/<id> with the same api_base'
	if 'data: {' in text:
		return 'the endpoint answered this non-streaming request with a stream (SSE)'
	return ''


def _is_context_overflow(error):
	from litellm.litellm_core_utils.exception_mapping_utils import ExceptionCheckers
	text = str(error)
	return bool(ExceptionCheckers.is_error_str_context_window_exceeded(text) or _CONTEXT_OVERFLOW_RE.search(text))


def _merge_choices(choices):
	"""(content, tool_calls, finish_reason) of all ``choices`` (we never ask for ``n`` > 1).

	Some OpenAI-compatible endpoints (and LiteLLM's Responses bridge) return one choice per
	output message, the tool calls on the last one: a short text then a tool call is two
	choices, so reading ``choices[0]`` only would drop the tool call.
	"""
	content = '\n\n'.join(c.message.content for c in choices if c.message.content)
	tool_calls, seen = [], set()
	for tc in (tc for c in choices for tc in (getattr(c.message, 'tool_calls', None) or [])):
		tc_id = getattr(tc, 'id', None)
		if tc_id is None or tc_id not in seen:  # an endpoint ignoring `n` could repeat a call
			seen.add(tc_id)
			tool_calls.append(tc)
	return content, tool_calls, getattr(choices[-1], 'finish_reason', None)


# Error of an endpoint that lost the tool calls of an assistant message with text.
_LOST_TOOL_CALLS_RE = re.compile(r'No tool call found for function call output', re.I)
# API bases (`openai/` route) that answered it: their requests are split from then on.
_SPLIT_TOOL_CALL_BASES = set()


def _split_text_and_tool_calls(messages):
	"""Replay an assistant turn with both text and tool calls as two assistant messages.

	Some OpenAI-compatible endpoints convert Chat Completions to the Responses API and drop
	the tool calls of an assistant message that also has text, then reject the following
	tool results ("No tool call found for function call output"). The text goes first, then
	a tool-call-only message, so the tool results still follow their calls. Only used for
	such endpoints: chat templates that need alternating roles reject two assistant messages.
	"""
	out = []
	for msg in messages:
		if msg.get("role") == "assistant" and msg.get("tool_calls") and msg.get("content"):
			out.append({"role": "assistant", "content": msg["content"]})
			msg = {**msg, "content": None}
		out.append(msg)
	return out


def call_llm(
	messages: List[Dict],
	model: str,
	temperature: float = 0.7,
	api_base: Optional[str] = None,
	api_key: Optional[str] = None,
	tools: Optional[List[Dict]] = None,
	purpose: str = 'main',
) -> Dict:
	"""Call litellm completion and return response with usage. ``purpose`` names the call in errors."""
	import time
	import litellm
	from secator.ai.history import OUTPUT_TOKEN_RESERVATION

	max_retries = 3

	# Initialize litellm once (avoids callback accumulation)
	init_llm(api_key=api_key)

	# Strip secator-internal per-message fields before sending to the model. Each
	# message may carry bookkeeping keys ChatHistory owns (e.g. `_token_count` /
	# `_token_model`, its per-model token cache) — not part of the chat-completion
	# message schema. Some providers reject them or, worse, silently return an empty
	# response when a message has unknown keys (observed with a local model). We can't
	# use litellm's drop_params (it only drops top-level params, not nested message
	# sub-fields), so copy each message without the `_`-prefixed keys. The originals
	# are untouched, so the caller's token cache / accounting keep working.
	llm_messages = [
		{k: v for k, v in m.items() if not str(k).startswith('_')}
		for m in messages
	]

	kwargs = dict(
		model=model,
		messages=llm_messages,
		temperature=temperature,
		# Let litellm drop params the model rejects instead of raising, e.g. a
		# temperature other than 1 while reasoning / thinking is active.
		drop_params=True,
		api_base=api_base,
		# Always set: without it, some OpenAI-compatible endpoints compute it as window - prompt.
		max_tokens=_model_info(model).get('max_output_tokens') or OUTPUT_TOKEN_RESERVATION,
	)
	# drop_params knows only the route's own models: through an OpenAI-compatible base
	# (`openai/<id>`), ask LiteLLM about the id under its own provider instead.
	info = _model_info(model)
	if model.startswith('openai/') and info.get('litellm_provider') not in (None, 'openai'):
		try:
			sent = litellm.utils.get_optional_params(
				model=model.split('/')[-1], custom_llm_provider=info['litellm_provider'], temperature=temperature)
		except litellm.UnsupportedParamsError:
			sent = {}
		except Exception:  # noqa: BLE001 - unknown to LiteLLM: send the temperature as asked
			sent = {'temperature': temperature}
		# Rejected (raised, or dropped quietly when LITELLM_DROP_PARAMS is set): such models
		# (reasoning models) accept only temperature=1.
		if 'temperature' not in sent:
			kwargs['temperature'] = 1
	# OAuth2: (re)checked on every call so a long run never sends an expired token.
	use_oauth2 = _uses_oauth2(api_base, api_key)
	oauth2_retried = False
	if use_oauth2:
		if _normalize_api_base(api_base)[1]:
			raise ValueError('addons.ai.api_base must be https:// (http:// only for a bare localhost host) with OAuth2.')
		kwargs["api_key"] = _oauth2_tokens.get()
	# HARD DEBUG (ALL COMPLETE MESSAGES EXCEPT SYSPROMPT)
	# Remove only when we have a better way to show this
	if tools is not None:
		kwargs["tools"] = tools  # tool_choice left unset: "auto" is the default with tools

	# Normalize assistant messages that have tool_calls but no 'content' key.
	# litellm's trim_messages crashes with KeyError: 'content' on such messages.
	# An empty content on a tool-call turn (older saved histories) becomes None too:
	# some Chat-to-Responses converters treat "" as a text message and drop the calls.
	for msg in kwargs["messages"]:
		if msg.get("role") == "assistant" and ("content" not in msg or (msg.get("tool_calls") and msg["content"] == "")):
			msg["content"] = None

	# Sanitize orphan tool_use blocks (Anthropic requires every tool_use to have
	# a matching tool_result). Safety net in case the caller bypassed ChatHistory.
	_repair_orphan_tool_uses(kwargs["messages"])
	if model.startswith('openai/') and (api_base or '') in _SPLIT_TOOL_CALL_BASES:
		kwargs["messages"] = _split_text_and_tool_calls(kwargs["messages"])

	def split_after(error):
		"""Split text + tool-call turns and retry once the endpoint said it lost their calls."""
		if not model.startswith('openai/') or not _LOST_TOOL_CALLS_RE.search(str(error)):
			return False
		split = _split_text_and_tool_calls(kwargs["messages"])
		if len(split) == len(kwargs["messages"]):
			return False
		kwargs["messages"] = split
		_SPLIT_TOOL_CALL_BASES.add(api_base or '')
		console.print(Warning(message=(
			"The endpoint lost the tool calls of a reply with text: sending such replies as a text "
			"message then a tool-call message from now on.")))
		return True

	# 400s are non-transient (malformed request, context_length_exceeded, ...) —
	# handled separately below and NOT in this transient-retry tuple.
	retryable = (
		litellm.InternalServerError, litellm.RateLimitError,
		litellm.ServiceUnavailableError, litellm.APIConnectionError,
		litellm.APIError
	)
	for attempt in range(1, max_retries + 1):
		# Chat Completions tool messages have no `name` and strict OpenAI-compatible
		# endpoints reject it; litellm's other routes match tool results by
		# `tool_call_id` (Gemini recovers the name from it). Done per attempt, as the
		# orphan repair inserts tool messages (these dicts are already copies).
		for msg in kwargs["messages"]:
			if msg.get("role") == "tool":
				msg.pop("name", None)
		try:
			response = litellm.completion(**kwargs)
			break
		except litellm.BadRequestError as e:
			# 400s fail fast, except the orphan tool_use case which we repair
			# and retry without backoff, while attempts remain (else raise it).
			if attempt < max_retries and split_after(e):
				continue
			err_str = str(e)
			if 'tool_use' in err_str and 'tool_result' in err_str:
				repaired = _repair_orphan_tool_uses(kwargs["messages"])
				if repaired and attempt < max_retries:
					console.print(Warning(
						message=f"Repaired {repaired} orphan tool_use block(s); retrying LLM call."))
					continue
			console.print(Error(message=f"LLM call failed with non-retryable 400: {e}"))
			if not isinstance(e, litellm.ContextWindowExceededError) and _is_context_overflow(e):
				raise litellm.ContextWindowExceededError(
					message=err_str, model=model, llm_provider=getattr(e, 'llm_provider', '')) from e
			raise
		except retryable as e:
			if attempt < max_retries and split_after(e):
				continue
			hint = _response_shape_hint(str(e))
			if hint:  # retrying gets the same body
				raise ValueError(f"LLM response for model {model} ({purpose} call) is not an OpenAI chat completion: {hint}") from e
			# A prompt over the window fails the same way on every retry: let the caller trim it.
			if _is_context_overflow(e):
				raise litellm.ContextWindowExceededError(
					message=str(e), model=model, llm_provider=getattr(e, 'llm_provider', '')) from e
			if attempt < max_retries:
				wait = 2 ** attempt
				console.print(Warning(
					message=f"LLM call failed (attempt {attempt}/{max_retries}): {e}. Retrying in {wait}s..."))
				time.sleep(wait)
			else:
				raise
		except litellm.AuthenticationError as e:
			if use_oauth2 and not oauth2_retried and attempt < max_retries:
				# Token revoked or expired early: refetch once and retry.
				oauth2_retried = True
				kwargs["api_key"] = _oauth2_tokens.get(force=True)
				continue
			console.print(Error(message=e))
			hint = ('Check addons.ai.oauth2_client_id / oauth2_client_secret / oauth2_scope' if use_oauth2
				else 'Please set a valid API key with `secator config set addons.ai.api_key <KEY>`')
			console.print(Error(message=hint))
			raise

	# An empty `choices` list comes back without an exception: raise one that carries
	# the response fields saying why (stop reason, provider error, usage).
	content, tool_calls, finish_reason = _merge_choices(response.choices) if response.choices else ('', [], None)
	empty = not (content or tool_calls)
	raw = response.model_dump() if empty and hasattr(response, 'model_dump') else {}
	usage_raw = raw.get('usage') or {}
	refusal_usage = {
		'tokens': usage_raw.get('total_tokens') or 0, 'prompt_tokens': usage_raw.get('prompt_tokens'),
		'completion_tokens': usage_raw.get('completion_tokens'), 'cost': None}
	stop_details = raw.get('stop_details') if isinstance(raw.get('stop_details'), dict) else {}
	reason = (raw.get('choices') or [{}])[-1].get('finish_reason') or raw.get('stop_reason') or raw.get('finish_reason')
	diag = str(_response_diagnostics(raw))[:1500]
	# A declined request (Anthropic: HTTP 200, stop_reason=refusal, no answer; LiteLLM's anthropic
	# route maps it to finish_reason=content_filter) is answered the same way on every retry.
	if empty and (reason in ('refusal', 'content_filter') or stop_details.get('type') == 'refusal'):
		category = stop_details.get('category')
		why = ', '.join(str(x) for x in (category or reason, stop_details.get('explanation')) if x)
		note = ' A router\'s content filter can be intermittent and route-dependent.' if reason == 'content_filter' else ''
		raise LLMRefusalError(
			f"Model {model} declined the {purpose} call ({why}): no answer was generated.{note} {_REFUSAL_ADVICE} "
			f"Response: {diag}", category=category, usage=refusal_usage)
	if not response.choices:
		# Claude models answer a safety refusal with no output; an OpenAI-compatible endpoint
		# that drops the stop reason turns it into an empty `choices` list.
		if usage_raw.get('completion_tokens') == 0 and 'claude' in model:
			raise LLMRefusalError(
				f"Model {model} returned nothing for the {purpose} call (0 output tokens, "
				f"{usage_raw.get('prompt_tokens')} prompt tokens): most likely a safety refusal (e.g. Anthropic's "
				f"cyber classifier) whose stop reason the endpoint did not pass on. {_REFUSAL_ADVICE} If the endpoint "
				"also serves the Anthropic Messages API, routing the model as anthropic/<id> with the same api_base "
				f"keeps the refusal category. Response: {diag}", usage=refusal_usage)
		hint = _response_shape_hint(str(sorted(raw)))
		if not hint and usage_raw.get('completion_tokens') == 0:
			hint = ('the model generated nothing (0 output tokens): a refusal or an upstream error the endpoint '
			        'did not pass on. Set LITELLM_LOG=DEBUG to see the raw response')
		raise ValueError(
			f"LLM returned no choices for model {model} ({purpose} call)" + (f": {hint}" if hint else '')
			+ f". Response: {diag}")
	usage = None

	if hasattr(response, 'usage') and response.usage:
		try:
			cost = litellm.completion_cost(completion_response=response)
		except Exception:
			cost = None

		usage = {
			"tokens": response.usage.total_tokens,
			"prompt_tokens": getattr(response.usage, "prompt_tokens", None),
			"completion_tokens": getattr(response.usage, "completion_tokens", None),
			"cost": cost,
		}
	else:
		# usage missing/empty (streaming, some models) — estimate so the call
		# is still metered instead of silently counting 0 tokens.
		usage = _estimate_usage(model, kwargs["messages"], content, tool_calls)
		console.print(Warning(
			message=f"LLM response missing usage; estimated ~{usage['tokens']} tokens for metering."))

	# finish_reason distinguishes a genuinely-empty turn from a truncated one
	# (finish_reason == "length") — the caller uses it to report the real cause
	# of an empty response instead of blaming tool-calling support.
	return {"content": content, "usage": usage, "tool_calls": tool_calls, "finish_reason": finish_reason}


# Some models (Hermes-style / XML tool-calling) emit tool calls as TEXT in the
# message content instead of native structured `tool_calls`. litellm hands that
# text back as `content` with an empty `tool_calls`. These regexes recover the
# calls so the loop can dispatch them like native ones.
_TOOL_CALL_BLOCK_RE = re.compile(r'<tool_call>\s*(.*?)\s*</tool_call>', re.DOTALL | re.IGNORECASE)
_FUNCTION_RE = re.compile(r'<function=([^>\s]+)\s*>', re.IGNORECASE)
_PARAM_RE = re.compile(
	r'<parameter=([^>\s]+)\s*>(.*?)(?=<parameter=|</parameter>|</function>|</tool_call>|\Z)',
	re.DOTALL | re.IGNORECASE,
)


def _coerce_param_value(raw: str) -> Any:
	"""A <parameter> value may be JSON (number/bool/object/array/quoted string) or
	plain text. Try JSON; fall back to the raw string on failure."""
	if raw == "":
		return raw
	try:
		return json.loads(raw)
	except (json.JSONDecodeError, ValueError):
		return raw


def _parse_tool_call_block(block: str, index: int):
	"""Parse one <tool_call> body into a litellm-shaped call, or None if unparseable.

	Supports both bodies models emit:
	  * XML-style:  <function=NAME> <parameter=KEY>VALUE</parameter> ...
	  * JSON-style: {"name": "NAME", "arguments": {...}}
	"""
	name = None
	args: Dict = {}
	fn = _FUNCTION_RE.search(block)
	if fn:
		name = fn.group(1).strip()
		for key, raw in _PARAM_RE.findall(block):
			args[key.strip()] = _coerce_param_value(raw.strip())
	else:
		try:
			data = json.loads(block.strip())
		except (json.JSONDecodeError, TypeError, ValueError):
			return None
		if not isinstance(data, dict):
			return None
		name = data.get("name") or data.get("function")
		args = data.get("arguments") or data.get("parameters") or {}
		if isinstance(args, str):
			try:
				args = json.loads(args)
			except (json.JSONDecodeError, ValueError):
				pass
	if not name:
		return None
	# Shape it exactly like a native litellm tool call (attribute access + JSON-string
	# arguments) so _process_tool_calls / _add_assistant_to_history consume it unchanged.
	return SimpleNamespace(
		id=f"textcall_{index}_{name}",
		type="function",
		function=SimpleNamespace(name=name, arguments=json.dumps(args)),
	)


def parse_text_tool_calls(content: Optional[str]) -> Tuple[List, Optional[str]]:
	"""Recover tool calls a model emitted as text inside `content`.

	Returns (tool_calls, cleaned_content):
	  * tool_calls — litellm-shaped calls (empty if none found / all unparseable);
	  * cleaned_content — `content` with every consumed <tool_call> block stripped,
	    so the raw XML is not shown to the user. Unchanged when nothing is parsed.
	Never raises: malformed blocks are skipped.
	"""
	if not content or '<tool_call>' not in content.lower():
		return [], content
	tool_calls = [
		call for i, block in enumerate(_TOOL_CALL_BLOCK_RE.findall(content))
		if (call := _parse_tool_call_block(block, i)) is not None
	]
	if not tool_calls:
		return [], content
	cleaned = _TOOL_CALL_BLOCK_RE.sub('', content).strip()
	return tool_calls, cleaned


def _format_token_breakdown(token_count, ctx_window, by_role):
	"""Format the token/context-window/per-role strings shared by the LLM status
	spinner and the prompt_user title recap."""
	token_str = format_token_count(token_count, icon='arrow_up', compact=True)
	ctx_str = format_token_count(ctx_window, compact=True)
	role_parts = []
	for role in ('system', 'user', 'assistant', 'tool'):
		if role in by_role:
			role_parts.append(f'[orange4]{role}[/]:{format_token_count(by_role[role], compact=True)}')
	role_str = ' | '.join(role_parts)
	return token_str, ctx_str, role_str


def format_llm_status(token_count, ctx_window, by_role, model=None):
	"""Format a rich status message for LLM calls with model, token counts and a spinner message."""
	token_str, ctx_str, role_str = _format_token_breakdown(token_count, ctx_window, by_role)
	model_str = f"{escape(model.rsplit('/', 1)[-1] or model)} • " if model else ""
	return (
		f"[bold orange3]{random.choice(LLM_SPINNER_MESSAGES)}[/]"
		f" [gray42] • {model_str}{token_str}/[dim red]{ctx_str}[/] ({role_str})[/]"
	)


def _normalize_api_base(raw):
	"""Validate/normalize a user-entered API base. Returns ``(base, error|None)``."""
	base = (raw or '').strip().rstrip('/')
	if not base:
		return '', 'API base cannot be empty.'
	from urllib.parse import urlparse
	if base.startswith('https://'):
		try:
			host = urlparse(base).hostname
		except ValueError:
			host = None
		return (base, None) if host else ('', 'Invalid API base URL.')
	# http:// is allowed ONLY for a bare localhost dev gateway. Resolve the REAL
	# destination via urlparse (not string-splitting): `http://localhost@evil` parses
	# to host `evil`, and embedded userinfo (`user:pass@`) must be rejected — otherwise
	# the Bearer key would be sent in cleartext to a remote host.
	try:
		parsed = urlparse(base)
	except ValueError:
		return '', 'Invalid API base URL.'
	if (parsed.scheme == 'http'
			and parsed.hostname in ('localhost', '127.0.0.1')
			and not parsed.username and not parsed.password):
		return base, None
	return '', 'API base must be https:// (http:// allowed only for a bare localhost host).'


def _ssl_verify():
	"""Whether to verify TLS certs for the setup model-listing call.

	Honors the SAME ``SSL_VERIFY`` env knob litellm reads for the inference call, so a
	gateway with a self-signed / non-public cert that works for the AI task (``SSL_VERIFY=False``)
	also works here. Falsey = ``false``/``0``/``no``/``off`` (any case); default is verify.
	"""
	val = os.environ.get('SSL_VERIFY')
	if val is None:
		return True
	return val.strip().lower() not in ('false', '0', 'no', 'off', '')


def _model_info(model):
	"""LiteLLM's metadata for ``model`` (price, context, flags), or ``{}`` when it has none."""
	import litellm
	parts = model.split('/')
	# `openai/anthropic/claude-x` (a gateway route) is priced as `anthropic/claude-x`, then `claude-x`.
	for i in range(len(parts)):
		info = litellm.model_cost.get('/'.join(parts[i:]))
		if info:
			return info
	return {}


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
