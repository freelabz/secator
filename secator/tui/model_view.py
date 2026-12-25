"""Model view for the ``ai`` TUI: the conversation as the model receives it.

The ``ai`` task keeps a model-facing history (``ChatHistory.messages``): the system prompt,
the user turns, the per-iteration instructions the loop injects under the ``user`` role, the
assistant replies with their raw tool calls, and each tool result. When the sensitive-data
encryptor is on, every one of those messages is stored ALREADY encrypted — hosts, IPs,
emails and custom patterns appear as their ``[TYPE:hash]`` placeholders, the same text that
was sent. The model view renders that history verbatim, so it never has to re-encrypt
anything: no new placeholder is minted and the encryptor's map is never touched.

It is the live history the next request is built from. Per-request adjustments made on a
copy at send time (trimming to the context budget, synthetic acknowledgements for tool
calls that never got a result) are not shown.

Pure helpers live here (no Textual import) so they can be unit-tested without an app.
"""
from __future__ import annotations

import hashlib
import json
import re

from rich.highlighter import JSONHighlighter
from rich.text import Text

from secator.ai.encryption import _PLACEHOLDER_RE, find_placeholders
from secator.ai.history import classify_user_message
from secator.tui.palette import COLORS

_JSON_HIGHLIGHTER = JSONHighlighter()
# a workspace read is fenced as untrusted data: the JSON is inside, a note may follow
_ENVELOPE_RE = re.compile(r"^\s*<workspace_data>\s*(.*?)\s*</workspace_data>(.*)$", re.DOTALL)

# Style of a placeholder inside a model-view message (the encrypted value as sent).
PLACEHOLDER_STYLE = f"bold {COLORS.model}"
# Tool results longer than this many lines (or characters) start collapsed (click to expand).
COLLAPSE_LINES = 20
COLLAPSE_CHARS = 4000

MODEL_VIEW_ON = "Model view on: showing what the model receives"
MODEL_VIEW_OFF = "Model view off"


def highlight_placeholders(text: str, style: str = "", json_syntax: bool = False) -> Text:
	"""``text`` as a Rich ``Text`` (no markup parsing) with every placeholder highlighted.

	With ``json_syntax`` the keys, strings, numbers and punctuation are coloured like ``jq``
	first, so a reflowed tool result reads as JSON; placeholders are styled last and win."""
	out = Text(text or "", style=style)
	if json_syntax:
		_JSON_HIGHLIGHTER.highlight(out)
	for m in _PLACEHOLDER_RE.finditer(text or ""):
		out.stylize(PLACEHOLDER_STYLE, m.start(), m.end())
	return out


def _as_pretty_json(text: str) -> "str | None":
	"""``text`` reflowed with two-space indent if it is a JSON object or array, else ``None``.

	Placeholders (``[TYPE:hash]``) live inside string values, so the text still parses and the
	reflow keeps them verbatim. A result fenced in ``<workspace_data>`` is reflowed inside its fence."""
	fenced = _ENVELOPE_RE.match(text or "")
	if fenced:
		inner = _as_pretty_json(fenced.group(1))
		return None if inner is None else f"<workspace_data>\n{inner}\n</workspace_data>{fenced.group(2)}"
	stripped = (text or "").strip()
	if not stripped or stripped[0] not in "{[":
		return None
	try:
		parsed = json.loads(stripped)
	except ValueError:
		return None
	if not isinstance(parsed, (dict, list)):
		return None
	return json.dumps(parsed, ensure_ascii=False, indent=2, default=str)


def _content_text(content) -> str:
	"""A message ``content`` as text: strings as-is, multi-part content (lists of text
	blocks) joined, anything else as JSON."""
	if content is None:
		return ""
	if isinstance(content, str):
		return content
	if isinstance(content, list):
		parts = []
		for part in content:
			if isinstance(part, dict) and isinstance(part.get("text"), str):
				parts.append(part["text"])
			else:
				parts.append(json.dumps(part, ensure_ascii=False, default=str))
		return "\n".join(parts)
	return json.dumps(content, ensure_ascii=False, default=str)


def _tool_call_text(tc) -> "tuple[str, str]":
	"""``(name, arguments)`` of a raw tool call, arguments pretty-printed when they are JSON."""
	fn = (tc.get("function") or {}) if isinstance(tc, dict) else {}
	name = str(fn.get("name") or "tool")
	args = fn.get("arguments")
	if isinstance(args, str):
		try:
			args = json.loads(args)
		except ValueError:
			return name, args
	if args is None:
		return name, ""
	return name, json.dumps(args, ensure_ascii=False, indent=2, default=str)


def model_view_entries(messages) -> list:
	"""One display entry per model-facing message (and per raw tool call), in send order.

	Each entry is a dict: ``role`` (system/user/assistant/tool_call/tool), ``label`` (the
	header), ``body`` (the exact text sent or received) and ``collapsed`` (start folded:
	the system prompt and long tool results). Reads ``messages`` only — never mutates them.
	"""
	entries = []
	for m in messages or []:
		if not isinstance(m, dict):
			continue
		role = m.get("role") or ""
		body = _content_text(m.get("content"))
		if role == "system":
			entries.append({
				"role": "system", "label": f"system prompt · {len(body):,} chars",
				"body": body, "collapsed": True, "json": False})
		elif role == "user":
			kind, _ = classify_user_message(body)
			label = {
				"internal": "user · loop instruction",
				"summary": "user · summary of earlier turns",
			}.get(kind, "user")
			entries.append({"role": "user", "label": label, "body": body, "collapsed": False, "json": False})
		elif role == "assistant":
			if body.strip():
				entries.append({
					"role": "assistant", "label": "assistant", "body": body, "collapsed": False, "json": False})
			for tc in m.get("tool_calls") or []:
				name, args = _tool_call_text(tc)
				cid = tc.get("id") if isinstance(tc, dict) else ""
				label = f"tool call · {name}" + (f" · {cid}" if cid else "")
				entries.append({"role": "tool_call", "label": label, "body": args, "collapsed": False, "json": True})
		elif role == "tool":
			pretty = _as_pretty_json(body)   # reflow a minified JSON result so it reads like jq
			if pretty is not None:
				body = pretty
			name = m.get("name") or ""
			cid = m.get("tool_call_id") or ""
			lines = body.count("\n") + 1 if body else 0
			label = "tool result" + (f" · {name}" if name else "") + (f" · {cid}" if cid else "")
			collapsed = lines > COLLAPSE_LINES or len(body) > COLLAPSE_CHARS
			if collapsed:
				label += f" · {lines} lines" if lines > COLLAPSE_LINES else f" · {len(body):,} chars"
			entries.append({
				"role": "tool", "label": label, "body": body, "collapsed": collapsed, "json": pretty is not None})
		else:
			entries.append({
				"role": role or "message", "label": role or "message", "body": body,
				"collapsed": False, "json": False})
	return entries


def model_view_summary(messages, encrypted: bool) -> str:
	"""The second banner line: message count + how many distinct encrypted values were sent."""
	n = sum(1 for m in messages or [] if isinstance(m, dict))
	head = f"{n} message{'s' if n != 1 else ''}"
	if not encrypted:
		return f"{head} · sensitive-data encryption is off: values are sent as written"
	found = set()
	for m in messages or []:
		if isinstance(m, dict):
			found.update(find_placeholders(_content_text(m.get("content"))))
			for tc in m.get("tool_calls") or []:
				found.update(find_placeholders(_tool_call_text(tc)[1]))
	k = len(found)
	return f"{head} · {k} encrypted value{'s' if k != 1 else ''} shown as placeholders"


def message_signature(m) -> tuple:
	"""A cheap fingerprint of one message, used to tell an appended history from a rewritten
	one (compaction, a new system prompt, a stubbed tool result) between refreshes. Runs every
	second over the whole history, so it never serializes large contents: role, ids, content
	length and its head/tail, plus a digest of the (small) tool calls."""
	if not isinstance(m, dict):
		return ()
	content = _content_text(m.get("content"))
	calls = m.get("tool_calls") or []
	calls_sig = ""
	if calls:
		raw = json.dumps(calls, ensure_ascii=False, sort_keys=True, default=str)
		calls_sig = hashlib.blake2b(raw.encode("utf-8", "replace"), digest_size=8).hexdigest()
	return (
		m.get("role"), m.get("tool_call_id"), m.get("name"),
		len(content), content[:64], content[-64:], calls_sig)
