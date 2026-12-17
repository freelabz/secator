"""run_subagent: one approval before the spawn, a child ai task, a handback."""
import json
import re
import threading
import uuid
from collections import Counter
from urllib.parse import urlparse

from secator.ai.guardrails import Rule
from secator.ai.guardrails.targets import normalize_target
from secator.ai.prompts import normalize_mode
from secator.ai.tools.base import (
	BaseTool, Call, Denial, ToolError, USAGE_COUNTERS, _DESCRIPTION_SCHEMA, _TARGETS_SCHEMA)
from secator.ai.tools.base import _function, _param, result_context
from secator.ai.tools.runners import build_runner, follow, resolve_task, runner_card
from secator.config import CONFIG
from secator.output_types import Ai, Error, FINDING_TYPES, INTERNAL_FIELDS, Info

_MAX_SUBAGENTS_PER_TURN = 5
_SLOT_LOCK = threading.Lock()   # a batch spawns from several threads
# A declared command is a plain binary name: it can never widen into a path, a glob or a rule.
_COMMAND_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$')
# A target approved at spawn carries no rule syntax or wildcard, the brackets of an IPv6 authority aside.
_TARGET_FORBIDDEN_RE = re.compile(r'[\s*?,(){}\[\]]')
_BRACKETED_IPV6_RE = re.compile(r'^\[[0-9A-Fa-f:.]+\](:\d+)?$')
_PERSISTING_TYPES = ("add_finding", "mark_vuln_exploited", "mark_vuln_false_positive", "mark_vuln_exploit_failed")
_MAX_FINDING_UUIDS = 20


def build_subagent_prompt(objective, targets, evidence, findings=""):
	"""The subagent's first user message: objective, scope, the findings it works on, what is already known, what
	to hand back."""
	targets_str = ", ".join(str(t) for t in targets) if targets else "(inherit parent scope)"
	evidence_block = evidence.strip() if evidence.strip() else "(none — no prior findings for this scope)"
	findings_block = f"## Findings to work on (full records)\n{findings}\n\n" if findings else ""
	return (
		f"## Objective\n{objective.strip() or '(no explicit objective given)'}\n\n"
		f"## Scope\nWork ONLY within these target(s): {targets_str}\n\n"
		f"{findings_block}"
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


def _evidence(ctx, targets, limit=40):
	"""What the workspace already holds on the targets, one line per finding."""
	targets = [t for t in targets or [] if t]
	if not targets:
		return ""
	try:
		results = ctx.get_query_engine().search(
			{"$or": [{"host": {"$in": targets}}, {"ip": {"$in": targets}}, {"url": {"$in": targets}}]}, limit=limit) or []
	except Exception:  # the evidence is a convenience: a store failure must not prevent the spawn
		return ""
	lines = []
	for result in results[:limit]:
		d = result.toDict() if hasattr(result, "toDict") else result
		key = d.get("url") or d.get("matched_at") or d.get("ip", "") or d.get("host", "")
		port = f":{d.get('port')}" if d.get("port") else ""
		name = f" {d.get('name')}" if d.get("name") else ""
		lines.append(f"- {d.get('_type', 'finding')} {key}{port}{name}".rstrip())
	return "\n".join(lines)


def _findings(ctx, uuids):
	"""The full records of the findings the parent named by `_uuid`, one JSON line each, for the child's prompt."""
	from secator.ai.tools.findings import _union_live_results
	uuids = [uuids] if isinstance(uuids, str) else uuids
	uuids = list(dict.fromkeys(str(u).strip() for u in uuids or [] if str(u).strip()))
	if not uuids:
		return ""
	if len(uuids) > _MAX_FINDING_UUIDS:
		raise ToolError(f"finding_uuids takes at most {_MAX_FINDING_UUIDS} uuids: split the work, or narrow it.")
	query = {"_uuid": {"$in": uuids}}
	engine = ctx.get_query_engine()
	results = engine.search(query, limit=len(uuids))
	if engine.backend.name == "json":  # this driver writes at the end of the run
		results = _union_live_results(results, ctx.results or [], query, len(uuids))
	rows = {}
	for result in results:
		row = result.toDict() if hasattr(result, "toDict") else dict(result)
		rows.setdefault(row.get("_uuid"), {k: v for k, v in row.items() if k == "_uuid" or k not in INTERNAL_FIELDS})
	missing = [u for u in uuids if u not in rows]
	if missing:
		raise ToolError(f"No finding with _uuid {', '.join(missing)} in this workspace: re-check the uuids with "
		                "query_workspace.")
	return "\n".join(json.dumps(rows[u], separators=(",", ":"), default=str) for u in uuids)


def _resume_session(ctx, subagent_id):
	"""The session id to resume a subagent under, so a message to a finished one wakes it from where it left off.

	The live map answers in the same process; after a process restart dropped that map, the subagent's
	conversation is still in the store under a session id whose first hex chars are the `sa-` id, so a prefix
	search recovers it (where the store supports one: the mongodb and api drivers do). Found ids are
	cached on the run."""
	session = ctx.subagent_session_ids.get(subagent_id)
	if session:
		return session
	prefix = subagent_id[3:] if subagent_id.startswith("sa-") else subagent_id
	if not re.fullmatch(r"[0-9a-f]{8,}", prefix):
		return None
	try:
		docs = ctx.get_query_engine().search(
			{"_type": "ai", "_context.session_id": {"$regex": f"^{prefix}"}}, limit=1) or []
	except Exception:  # noqa: BLE001 - a backend without prefix search: same-process resume still works
		return None
	for doc in docs:
		row = doc.toDict() if hasattr(doc, "toDict") else dict(doc)
		found = (row.get("_context") or {}).get("session_id")
		if found:
			ctx.subagent_session_ids[subagent_id] = found
			return found
	return None


def _take_slot(ctx):
	"""Count one more subagent against the run's cap and the batch's; raises ``ToolError`` at either."""
	if ctx.subagent:
		raise ToolError("Subagent spawn denied: a subagent cannot spawn nested subagents", "warning")
	max_total = CONFIG.addons.ai.max_subagents
	with _SLOT_LOCK:
		total = int(ctx.context.get("ai_subagent_count", 0) or 0)
		turn = int(ctx.context.get("ai_subagent_turn_count", 0) or 0)
		if total >= max_total:
			raise ToolError(
				f"Subagent spawn denied: this run already spawned its maximum of {max_total} "
				f"subagents. Do NOT call run_subagent again; carry out the remaining work yourself.", "warning")
		if ctx.in_batch and turn >= _MAX_SUBAGENTS_PER_TURN:
			raise ToolError(f"Subagent spawn denied: per-turn fan-out cap ({_MAX_SUBAGENTS_PER_TURN}) reached", "warning")
		ctx.context["ai_subagent_count"] = total + 1
		if ctx.in_batch:
			ctx.context["ai_subagent_turn_count"] = turn + 1


def _release_slot(ctx):
	with _SLOT_LOCK:
		for key in ("ai_subagent_count",) + (("ai_subagent_turn_count",) if ctx.in_batch else ()):
			ctx.context[key] = max(0, int(ctx.context.get(key, 0) or 0) - 1)


def blocked_handback(ctx):
	"""What a subagent hands back when its calls keep needing an approval nobody can give: its last message."""
	def lines(blocked):
		shown = [f"- {display}: {reason}" for display, reason in list(blocked.items())[:20]]
		return shown + ([f"- ... and {len(blocked) - 20} more"] if len(blocked) > 20 else [])

	parts = [
		f"Stopped early: {ctx.unapproved_streak} actions in a row were denied because they need user "
		"approval, and this subagent runs non-interactively (nobody can approve them).",
		"Blocked, needs approval:", *lines(ctx.blocked["unapproved"])]
	if ctx.blocked["denied"]:
		parts += ["Denied by guardrail rules or scope (approval won't change these):", *lines(ctx.blocked["denied"])]
	parts.append(
		"To go on: get the user's approval for the blocked commands/targets/paths, then re-run the subagent "
		"declaring them (run_subagent `commands` / `targets`), or do that work yourself.")
	content = "\n".join(parts)
	ctx.history.add_assistant(ctx.encryptor.encrypt(content))
	return Ai(content=content, ai_type="response", mode=ctx.mode, model=ctx.active_model, summary=True, extra_data={
		"blocked_unapproved": list(ctx.blocked["unapproved"]), "blocked_denied": list(ctx.blocked["denied"])})


class RunSubagent(BaseTool):
	name = "run_subagent"
	action = "subagent"
	auto_allow = untrusted = True   # its handback carries what the child read from the targets
	own_asks = True
	background = True   # a subagent works for minutes: its parent always goes on meanwhile
	schema = {"type": "function", "function": {
		"name": "run_subagent",
		"description": (
			"Spawn an autonomous AI subagent with a fresh context window that works the objective "
			"non-interactively, on the same model as you, and hands back a summary — the ONLY way to spawn a subagent (do NOT "
			"use run_task with name='ai'). Use it ONLY to offload a big multi-step piece of work, or when the user asks "
			"for a subagent; a single query, lookup, check or short command you do yourself.\n"
			"Mode: in an AUTO or scan session you MAY set `mode` to pick the subagent's mode "
			"(e.g. hand a confirmed vuln to an `exploit` subagent); in an AUTO session it switches itself when its work "
			"needs it. In a user-PINNED read-only `chat` "
			"session the subagent is forced to `chat`; do NOT set a different `mode` there.\n"
			"Example (good): run_subagent(objective='Validate and exploit CVE-2021-41773 on "
			"10.0.0.9, record a PoC', finding_uuids=['<_uuid>'], targets=['10.0.0.9'], commands=['curl', 'python3'], "
			"description='Exploit the Apache path traversal', mode='exploit'). "
			"Bad: run_subagent(objective='do stuff') — no targets, vague objective."
		),
		"parameters": {
			"type": "object",
			"properties": {
				"objective": {
					"type": "string",
					"description": "The subagent's goal, with ALL context it needs (target details, "
					               "credentials/versions). It has a fresh context window and sees only what you "
					               "pass. Name the findings it works on in finding_uuids, never paste them here."
				},
				"finding_uuids": {
					"type": "array",
					"items": {"type": "string"},
					"description": f"The `_uuid`s (from query_workspace) of the findings the subagent works on, at "
					               f"most {_MAX_FINDING_UUIDS}: their full records are put in its prompt."
				},
				"targets": _TARGETS_SCHEMA,
				"commands": {
					"type": "array",
					"items": {"type": "string"},
					"description": "Shell commands (plain binary names, e.g. ['nuclei', 'curl']) the subagent will "
					               "run with run_shell. The subagent can't ask the user for approval: the user is "
					               "asked ONCE, before the spawn, for the declared commands and targets that need "
					               "it; anything not declared and not already allowed is denied to the subagent."
				},
				"description": _DESCRIPTION_SCHEMA,
				"mode": {
					"type": "string",
					"enum": ["chat", "scan", "exploit"],
					"description": "Optional mode for the subagent (chat/scan/exploit). Honored only in an "
					               "auto or scan session; ignored/forced to chat in a pinned chat session. "
					               "Omit to inherit the current mode."
				}
			},
			"required": ["objective", "targets", "description"]
		}
	}}

	def preflight(self, call, ctx):
		"""Settle the child's mode, then ask once for the commands and targets it declared and would be denied."""
		mode = normalize_mode(call.get("mode") or "") or None
		pinned_chat = not ctx.mode_is_auto and ctx.mode == "chat"
		if pinned_chat and mode not in (None, "chat"):
			raise ToolError(
				"A subagent cannot be spawned in a different mode than the current 'chat' mode. "
				"Ask the user to change the current mode to 'auto' so the subagent can pick its mode.")
		# Its session, and the id the model names it by, are known before it starts: its job's records show it.
		session = str(uuid.uuid4())
		call.state = {"mode": "chat" if pinned_chat else mode or ctx.mode or "chat", "granted": [], "session": session,
		              "id": f"sa-{session[:8]}", "findings": _findings(ctx, call.get("finding_uuids"))}
		if ctx.dangerous or call.verdict is None:
			return None
		engine = ctx.permission_engine
		commands = call.get("commands") or []
		commands = [commands] if isinstance(commands, str) else commands
		if not isinstance(commands, list):
			return Denial('Subagent spawn denied: `commands` must be a list of command names (e.g. ["nuclei", "curl"]).')
		commands = list(dict.fromkeys(str(c).strip() for c in commands if str(c).strip()))
		invalid = [c for c in commands if not _COMMAND_RE.match(c)]
		if invalid:
			return Denial(f"Subagent spawn denied: invalid command name(s) {', '.join(invalid)}. Declare plain "
			              f"binary names (e.g. nuclei, curl): no paths, wildcards or arguments.")
		# In the sandbox any command is allowed: there is nothing to ask.
		checks = {} if engine.isolated else {name: engine.check_command([name]) for name in commands}
		denied = [name for name, check in checks.items() if check.decision == "deny" and check.kind != "no_rule"]
		if denied:
			return Denial(f"Subagent spawn denied: command(s) {', '.join(denied)} are always denied by the "
			              f"guardrails. Remove them from `commands` and plan the subagent's work without them.")
		need_commands = [name for name, check in checks.items() if check.decision != "allow"]
		# A URL is approved as its host, an exact rule: a prefix would also match `<host>.other.net`.
		need_targets = []
		for pending in call.verdict.pending:
			target = normalize_target(pending.value)
			if pending.ptype == "target" and target.startswith(("http://", "https://")):
				try:
					target = urlparse(target).hostname or target
				except ValueError:
					pass
			if pending.ptype == "target" and target not in need_targets:
				need_targets.append(target)
		bad_targets = [t for t in need_targets if _TARGET_FORBIDDEN_RE.search(t) and not _BRACKETED_IPV6_RE.match(t)]
		if bad_targets:
			return Denial(
				f"Subagent spawn denied: target(s) {', '.join(bad_targets)} can't be approved (wildcards or rule syntax).")
		if not need_commands and not need_targets:
			return None
		if not ctx.backend.interactive:
			# Nobody to ask: an unapproved target would be denied to the child anyway, so the spawn is
			# refused; unapproved commands are only listed as denied in the child's prompt.
			from secator.ai.tools.permissions import UNANSWERED_ASK
			return Denial(f"Subagent spawn denied: target(s) {', '.join(need_targets)} {UNANSWERED_ASK}",
			              unanswered=True) if need_targets else None
		return (yield from self._ask(call, ctx, need_commands, need_targets))

	def label(self, call):
		return f"subagent {call.state['id']}" if isinstance(call.state, dict) and call.state.get("id") else self.action

	def _ask(self, call, ctx, commands, targets):
		from secator.ai.tools.permissions import ask
		label, on = call.description, f" on {', '.join(targets)}" if targets else ""
		question = f"Subagent '{label}' will run: {', '.join(commands)}{on}" if commands else \
			f"Subagent '{label}' will target: {', '.join(targets)}"
		asked = [f"{kind}(s) {', '.join(values)}" for kind, values in (("command", commands), ("target", targets)) if values]
		denial = yield from ask(
			ctx, f"{question}. Allow?", "subagent", "; ".join(asked),
			f"Subagent not spawned: the user did not approve its {' and '.join(asked)}. "
			f"Do the work without them, or ask the user.", command=self.display(call))
		if not denial:  # the approval is this child's alone: the run's own engine is unchanged
			call.state["granted"] = [Rule("shell", name) for name in commands] + [Rule("target", t) for t in targets]
		return denial

	def reserve(self, call, ctx):
		_take_slot(ctx)
		call.state["reserved"] = True

	def run(self, call, ctx):
		state = call.state or {}
		if state.get("resume_prompt"):  # a message_subagent resume dispatched here as a background job
			yield from self._launch(
				call, ctx, session=state["session"], subagent_id=state["id"], prompt=state["resume_prompt"],
				targets=ctx.targets, objective=state.get("resume_text", ""), granted=state.get("granted", []),
				mode=state.get("mode") or ctx.mode or "chat", description=call.description)
			return
		objective = call.get("objective") or call.get("prompt") or ""
		targets = call.get("targets", ctx.targets)
		prompt = build_subagent_prompt(objective, targets, _evidence(ctx, targets), state.get("findings", ""))
		yield from self._launch(
			call, ctx, session=state["session"], subagent_id=state["id"], prompt=prompt,
			targets=targets, objective=objective, granted=state["granted"],
			mode=state["mode"], description=call.description)

	def _launch(self, call, ctx, *, session, subagent_id, prompt, targets, objective, granted, mode, description):
		"""Start (or resume, when ``session`` already has a stored conversation) a child ai run as a background
		job and hand its result back. A resumed session loads its prior turns from the store, so ``prompt``
		becomes the next turn — the same path a fresh spawn takes, with nothing in the store to load yet."""
		from secator.ai.interactivity import ParentChannel
		if not call.state.pop("reserved", False):
			_take_slot(ctx)
		held = True
		try:
			child = resolve_task("ai", self.name)
			child.opts = opts = {
				"prompt": prompt, "mode": mode, "subagent": True, "interactive": False,
				"sync": True}  # in process: it holds a live channel to its parent, whose background job runs it
			# The child runs on the parent's ACTIVE model and credentials, whatever it was told: while the parent
			# is on its fallback the child starts there too. On the fallback it has nothing further to fall back
			# to (the main model already declined this work), so its own fallback is cleared.
			opts["model"] = ctx.active_model
			opts["fallback_model"] = "" if ctx.model_override else ctx.fallback_model
			for key in ("api_key", "api_base"):
				if value := getattr(ctx, key):
					opts[key] = value
			opts["sensitive"] = ctx.encryptor.enabled
			if ctx.encryptor.enabled:
				opts.update(prompt=ctx.encryptor.encrypt_known(opts["prompt"]), pii_map=dict(ctx.encryptor.pii_map))
			opts["max_iterations"] = ctx.budget.limit
			opts["dangerous"] = bool(ctx.dangerous)
			if ctx.dry_run:
				yield Info(message=f"[DRY RUN] Would run task: ai on {targets}")
				return
			context = result_context(call, ctx)
			parent_session = context.get("session_id")
			# In process only: never stored. Its requests that need nobody are answered at once.
			opts["parent_channel"] = channel = ParentChannel(decide=lambda prompt: parent_decision(ctx, prompt))
			context.update(
				parent_session_id=parent_session, session_id=session,
				# The parent's live approvals (read by the child, never written) and this spawn's own.
				ai_inherited_runtime_allow=ctx.permission_engine.live_runtime_allow(),
				ai_subagent_granted_allow=list(granted))
			runner, context = build_runner(child, targets, call, ctx, context)
			held = False  # the child exists: it keeps its slot
		finally:
			if held:
				_release_slot(ctx)
		ctx.subagent_sessions.add(session)
		ctx.subagents[subagent_id] = channel
		ctx.subagent_session_ids[subagent_id] = session  # so a message after it ends can resume this session
		ctx.subagent_grants[subagent_id] = list(granted)  # and keep what the user approved for it
		# The card and the handback belong to the parent's conversation.
		card_context = {**{k: v for k, v in context.items() if k not in ("subagent", "parent_session_id")},
		                "session_id": parent_session}
		if ctx.context.get("parent_session_id"):
			card_context["parent_session_id"] = ctx.context["parent_session_id"]
		yield runner_card(child, targets, call, context["task_id"], card_context,
		                  subagent=description, subagent_session_id=session, objective=objective,
		                  subagent_id=subagent_id)
		try:
			yield from self._handback(
				follow(runner, ctx), session, {**card_context, "tool_call_id": call.id or None}, channel)
		finally:
			channel.ended = True

	def _handback(self, items, session, context, channel=None):
		"""The child's findings, then one response: its summary, what it persisted, what it spent."""
		last_response = turn_text = summary = ""
		persisted, found, errors, totals, found_count = [], [], [], {}, 0
		for item in items:
			# Every item of the child carries its running totals: the last ones count every model call it made.
			totals = item._context if "ai_tokens" in item._context else totals
			# How the run itself failed (its context carries the spawning call's id), not a tool error it recovered from.
			if isinstance(item, Error) and item._context.get("tool_call_id") in (None, context.get("tool_call_id")):
				errors.append(str(item.message)[:300])
			if isinstance(item, tuple(FINDING_TYPES)) and not isinstance(item, Ai):
				found_count += 1
				if len(found) < 10:
					found.append(f"{item._type} {item}")
				yield item
			if not isinstance(item, Ai):
				continue
			if item.ai_type == "response":
				turn_text = (item.content or "").strip()
				last_response = turn_text or last_response
			elif item.ai_type == "stopped":  # the end of the run: what that turn wrote, and the `stop` reason
				reason = (item.content or "").strip()
				if reason not in ("", "completed"):  # a bare `stop` has no summary
					summary = "\n\n".join(dict.fromkeys(text for text in (turn_text, reason) if text))
			elif item.ai_type in _PERSISTING_TYPES:
				persisted.append(item.ai_type)
		if not summary:  # no summary (turn cap, model error): its last reply and what it produced
			summary = last_response or "(subagent produced no summary)"
			if found:
				more = f" (+{found_count - len(found)} more)" if found_count > len(found) else ""
				summary += f"\nProduced {found_count} finding(s): " + "; ".join(found) + more
			if errors:
				summary += "\nLast errors: " + " | ".join(errors[-3:])
		note = " Persisted: NOTHING (subagent made no add_finding/mark_vuln_* call)."
		if persisted:
			note = " Persisted: " + ", ".join(f"{t} ×{n}" if n > 1 else t for t, n in Counter(persisted).items()) + "."
		unread = 0
		if channel:  # closed first: a message after this count is refused, not lost
			with channel.lock:
				channel.ended = True
				unread = len(channel.inbox) - channel.read
		if unread:
			note += f" {unread} message(s) from you arrived after it finished and were not read."
		usage = {key: cast(totals.get(total) or 0) for key, total, cast in USAGE_COUNTERS}
		yield Ai(content=summary + "\n[subagent handback]" + note,
		         ai_type="response", extra_data={"subagent_session_id": session, "usage": usage}, _context=context)


def subagent_requests(ctx):
	"""The permission requests of the run's subagents that wait for an answer, as (subagent id, request)."""
	return [(subagent_id, request) for subagent_id, channel in list(ctx.subagents.items())
	        for request in list(channel.requests) if not request.done.is_set()]


def _allows(engine, ptype, value):
	"""Whether the run's own engine allows what a subagent asks for: the exact value (a shell command: approved as a
	whole; its parts are the child's own rules, the same). Reads only: it runs on the subagent's thread too."""
	if ptype == "shell":
		return value.strip() in engine.approved_shell_commands
	return engine.check_value(ptype, value).decision == "allow"


def parent_decision(ctx, prompt):
	"""A subagent's request that needs nobody: True when this run's rules allow it, False when this run has no user
	to approve it (the model of the run alone can never approve), None when its model and its user decide."""
	if _allows(ctx.permission_engine, prompt.ptype, prompt.value):
		return True
	return None if ctx.backend.interactive else False


# outcome of an answer to a permission request -> what the model is told
_RELAYED = {
	"allow": "Approved: {s} runs the call.",
	"deny": "Denied: {s} is told its call was not approved.",
	"user_deny": "Denied: the user did not approve it; {s} is told its call was not approved.",
	"unanswered": "Denied: you do not have this permission yourself and no user can approve it in this run; {s} is "
	              "told its call was not approved.",
}


class MessageSubagent(BaseTool):
	name = "message_subagent"
	auto_allow = True   # an allow is never the model's alone: see preflight
	schema = _function("message_subagent", (
		"Send a message to one of your subagents (its `sa-` id is in <background_jobs>), e.g. to redirect it, narrow "
		"its work or give it new context. A RUNNING subagent reads it at its next turn, as a message from you; its "
		"answer comes in its handback. A subagent that already FINISHED is woken and resumed from where it left "
		"off, with your message as its next turn; its answer comes back as a new background job you read with "
		"check_background_jobs. It never waits. Also answers a running subagent's permission request (`request_id` "
		"and `decision`): an allow counts only for what you are allowed yourself, otherwise the user is asked. "
		"Example: message_subagent(subagent_id='sa-1a2b3c4d', text='Now also check the /admin panel')."
	), {
		"subagent_id": _param("string", "The subagent's id (e.g. 'sa-1a2b3c4d')."),
		"text": _param("string", "The message (optional when answering a request)."),
		"request_id": _param("string", "A pending permission request of that subagent (e.g. 'r-1')."),
		"decision": _param("string", "The answer to `request_id`.", enum=["allow", "deny"]),
	}, ["subagent_id"])

	def _channel(self, call, ctx):
		subagent_id = str(call.get("subagent_id") or "").strip()
		channel = ctx.subagents.get(subagent_id)
		if channel is None:
			raise ToolError(f"{subagent_id!r} is not one of your subagents: use an `sa-` id from <background_jobs>.")
		if channel.ended:
			raise ToolError(f"{subagent_id} finished: it reads no more messages. Its handback has its result.")
		return subagent_id, channel

	def preflight(self, call, ctx):
		"""The answer to a permission request. The model alone can only deny: an allow is relayed when this run's
		own engine already allows that exact action, or when its user approves the request when asked now."""
		request_id = str(call.get("request_id") or "").strip()
		if not request_id:
			return None
		subagent_id, channel = self._channel(call, ctx)
		request = next((r for r in channel.requests if r.id == request_id and not r.done.is_set()), None)
		if request is None:
			raise ToolError(f"{subagent_id} has no pending permission request {request_id!r}.")
		if call.get("decision") not in ("allow", "deny"):
			raise ToolError("Answer a permission request with decision 'allow' or 'deny'.")
		prompt, outcome = request.prompt, "deny"
		if call["decision"] == "allow":
			outcome = "allow" if _allows(ctx.permission_engine, prompt.ptype, prompt.value) else "unanswered"
		if outcome == "unanswered" and ctx.backend.interactive:  # the user decides, in this run's own prompt
			from secator.ai.tools.permissions import ask
			# The terminal menu titles a target / path ask by its value: the subagent is named under it too.
			command = prompt.command if prompt.ptype == "shell" else f"subagent {subagent_id}: {prompt.command}"
			denial = yield from ask(
				ctx, f"Permission request from subagent {subagent_id}: {prompt.question}", prompt.ptype, prompt.value,
				f"Action denied: the request of subagent {subagent_id} was not approved", command=command)
			outcome = "user_deny" if denial else "allow"
			if not denial and prompt.ptype == "shell":  # as for this run's own commands: approved as a whole
				ctx.permission_engine.approved_shell_commands.add(prompt.value.strip())
		call.state = (request, outcome)
		return None

	def run(self, call, ctx):
		from secator.ai.interactivity import Answer
		subagent_id = str(call.get("subagent_id") or "").strip()
		text = str(call.get("text") or "").strip()
		if not text and not call.state:
			raise ToolError("Empty message: nothing was sent.")
		channel = ctx.subagents.get(subagent_id)
		if channel is not None:
			with channel.lock:  # the message and the answer go together, or neither
				if not channel.ended:
					if call.state and call.state[0].done.is_set():
						raise ToolError(f"{subagent_id} no longer waits for {call.state[0].id}: it was stopped or answered.")
					if text:  # before the answer: the subagent reads it at the turn the answer resumes
						channel.inbox.append(text)
					if call.state:
						request, outcome = call.state
						request.resolve(Answer("allow" if outcome == "allow" else "deny"))
					yield from ()   # the subagent records the message when it reads it, and shows the answer
					return
		if call.state:
			raise ToolError(f"{subagent_id} finished: it no longer waits for {call.state[0].id}.")
		# It has finished, or this run restarted and lost the in-memory channel: wake it by resuming its saved
		# session (loaded from the store, so it survives a process restart) with the message as its next turn.
		session = _resume_session(ctx, subagent_id)
		if not session:
			raise ToolError(f"{subagent_id!r} is not one of your subagents: use an `sa-` id from <background_jobs>.")
		if ctx.jobs is None:
			raise ToolError(f"{subagent_id} has finished and cannot be resumed here (no background jobs). "
			                "Its handback has its result; spawn a new subagent for more work.")
		resume = Call("run_subagent", {"description": f"resume {subagent_id}", "objective": text}, id=call.id)
		# What the user approved for it at its spawn still holds; anything new it needs is asked through its parent.
		resume.state = {"mode": ctx.mode or "chat", "session": session, "id": subagent_id,
		                "granted": list(ctx.subagent_grants.get(subagent_id, [])),
		                "resume_prompt": f"[Message from your parent agent]: {text}", "resume_text": text}
		yield from ctx.jobs.submit(resume, ctx)   # runs RunSubagent.run (resume branch) as a background job

	def empty_result(self, call):
		subagent_id = call.get("subagent_id")
		if call.state:
			return _RELAYED[call.state[1]].format(s=subagent_id)
		return f"Delivered to {subagent_id}: it reads it at its next turn."
