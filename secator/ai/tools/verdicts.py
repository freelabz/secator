"""Verdicts on a vulnerability: the mark_vuln_* tools, the attempts they record, the status derived from them."""
import threading
import time
from datetime import datetime, timezone

from secator.ai.tools.base import BaseTool, ToolError, _function, _param
from secator.ai.tools.findings import _CONFIDENCE_NB, _apply_finding_update, _lookup_finding, _merge_extra_data
from secator.output_types import Ai, Error, ExploitAttempt

_NO_VULN = "No vulnerability found with _uuid={} in this workspace. Re-check the `_uuid` from query_workspace results."
_ATTEMPT_FIELDS = ("technique", "tool", "command", "payload", "evidence")
_VERDICTS = ("success", "failed", "partial", "false_positive")
# The statuses the verdict tools set; EXPLOITING is an attempt in progress: its action shows it, the doc does not.
EXPLOITED, EXPLOITING, EXPLOIT_FAILED, FALSE_POSITIVE, FIXED = (
	"EXPLOITED", "EXPLOITING", "EXPLOIT FAILED", "FALSE_POSITIVE", "FIXED")
# Ai item types recording a change to a finding (`add_vuln_poc` only in older sessions).
FINDING_ACTIONS = (
	"add_finding", "update_finding", "add_vuln_poc", "mark_vuln_exploited", "mark_vuln_exploit_in_progress",
	"mark_vuln_exploit_failed", "mark_vuln_false_positive", "mark_vuln_fixed")
# One lock per vulnerability identity: the calls of a batch run in threads, and a failed attempt must not
# read the attempts before a concurrent success is stored, then write its stale status over it.
_ROLLUP_LOCKS = {}
_ROLLUP_LOCKS_GUARD = threading.Lock()


def vuln_status(doc):
	"""The status a vulnerability shows: a flagged false positive reads as one whatever its stored status."""
	return FALSE_POSITIVE if doc.get("is_false_positive") else doc.get("status") or ""


def _text(description):
	return _param("string", description)


def _uuid_schema(verdict):
	return _text(f"The `_uuid` of the vulnerability to mark {verdict} (from query_workspace results).")


_EXTRA_DATA_SCHEMA = _param(
	"object", "Extra structured context merged into the vuln (existing keys preserved). Optional.",
	additionalProperties=True)
_COMMAND_SCHEMAS = {
	"command": _text("The exact command run for this attempt. Optional."),
	"payload": _text("The payload used. Optional."),
}


def _rollup_lock(key):
	with _ROLLUP_LOCKS_GUARD:
		return _ROLLUP_LOCKS.setdefault(key, threading.Lock())


def _scoped_vuln_update(ctx, uuid, update, doc=None):
	"""``$set`` on the vulnerability with this ``_uuid``; the updated doc, or None when nothing matched."""
	return _apply_finding_update(ctx, {"_type": "vulnerability", "_uuid": uuid}, update, doc=doc)


def _attempts(ctx, vuln, pending):
	"""Stored attempts on a vulnerability's identity, plus the one just yielded when the store does not have it yet."""
	attempts = ctx.get_query_engine().search({
		"_type": "exploit_attempt", "vuln_name": vuln.get("name", ""), "vuln_id": vuln.get("id", ""),
		"matched_at": vuln.get("matched_at", "")}, scope_only=True) or []
	pending = pending.toDict()
	if pending.get("_uuid") and any(a.get("_uuid") == pending["_uuid"] for a in attempts):
		return attempts
	return attempts + [pending]


def _attempt_counts(attempts):
	"""How many attempts ended in each verdict: the recap kept on the vulnerability."""
	verdicts = [str(a.get("verdict") or "").lower() for a in attempts]
	return {verdict: verdicts.count(verdict) for verdict in _VERDICTS}


def _recompute_vuln_rollup(ctx, vuln, pending):
	"""Derive status, ``verified`` and ``poc`` of every occurrence of a vulnerability from all its attempts."""
	identity = {key: vuln.get(key, "") for key in ("name", "id", "matched_at")}
	with _rollup_lock(tuple(identity.values())):
		attempts = _attempts(ctx, vuln, pending)
		occurrences = ctx.get_query_engine().search({"_type": "vulnerability", **identity}, scope_only=True) or []
		current = next((v for v in occurrences if not v.get("_duplicate")), occurrences[0] if occurrences else {})
		counts = _attempt_counts(attempts)
		# A success is never downgraded: neither by a later failure, nor when the status alone records it.
		if counts["success"]:
			successes = [a for a in attempts if str(a.get("verdict") or "").lower() == "success"]
			status, poc = EXPLOITED, max(successes, key=lambda a: a.get("_timestamp") or 0).get("poc") or ""
		elif current.get("status") == EXPLOITED:
			status, poc = EXPLOITED, current.get("poc") or ""
		else:
			status, poc = EXPLOIT_FAILED, ""
		update = {"status": status, "verified": status == EXPLOITED, "poc": poc, "extra_data.exploit_attempts": counts}
		# Stamped on a successful attempt only (a failure keeps a sticky EXPLOITED, it confirms nothing);
		# the first confirmation keeps its date: a later success does not move it.
		if counts["success"] and not current.get("verified_at"):
			update.update(verified_by="ai", verified_at=int(time.time()))
		primary = None
		for occurrence in occurrences:
			if not occurrence.get("_uuid"):
				continue
			updated = _scoped_vuln_update(ctx, occurrence["_uuid"], update, doc=occurrence)
			if updated and (primary is None or not updated.get("_duplicate")):
				primary = updated
		return primary


class _MarkVuln(BaseTool):
	"""Record a verdict on an existing vulnerability; a subclass is one verdict."""
	auto_allow = True
	verdict = ""        # verdict of the exploit attempt the call records; none is recorded when empty
	direct = None       # the `$set` of a verdict the tool owns; None derives the status from the attempts
	stamp = ""          # field set to the time of the call when the verdict changes the status
	enrich = ()         # arguments that fill the vulnerability's own fields
	reason_key = ""     # `extra_data` key keeping the reason
	failure = ""        # how a failed write names the verdict
	message = ""        # content of the result item

	def run(self, call, ctx):
		uuid = str(call.get("_uuid") or "").strip()
		poc = str(call.get("poc") or "").strip()
		if not uuid:
			raise ToolError(f"{self.name} requires the vulnerability `_uuid` (from query_workspace results).")
		if self.verdict == "success" and not poc:
			raise ToolError(f"{self.name} requires a non-empty `poc` (commands + outputs proving exploitation).")
		vuln = _lookup_finding(ctx, uuid)
		if not vuln or vuln.get("_type") != "vulnerability":
			raise ToolError(_NO_VULN.format(uuid))
		previous_status = vuln_status(vuln)
		reason = str(call.get("reason") or "").strip() if self.reason_key else ""
		verdict = "partial" if self.verdict == "failed" and str(call.get("verdict")).strip().lower() == "partial" \
			else self.verdict
		attempt = None
		if verdict:
			# The date of an exploitation is set here: the model does not know it.
			poc = f"_Exploited on {datetime.now(timezone.utc).strftime('%Y-%m-%d')}_\n\n{poc}" if verdict == "success" else ""
			attempt = ExploitAttempt(
				name=str(call.get("name") or vuln.get("name") or "exploit attempt").strip(), verdict=verdict,
				vuln_name=vuln.get("name") or "", vuln_id=vuln.get("id") or "", matched_at=vuln.get("matched_at") or "",
				vulnerability_uuid=vuln.get("_uuid") or "", poc=poc, reason=reason,
				session_id=ctx.context.get("session_id") or ctx.session_id, agent=ctx.active_model,
				**{key: call.get(key) or "" for key in _ATTEMPT_FIELDS})
			yield attempt
		update = {key: value for key in self.enrich if (value := str(call.get(key) or "").strip())}
		confidence = update.pop("confidence", "").lower()
		if confidence in _CONFIDENCE_NB:
			update.update(confidence=confidence, confidence_nb=_CONFIDENCE_NB[confidence])
		if self.stamp and vuln.get("status") != self.direct["status"]:
			update[self.stamp] = int(time.time())
		if self.direct and attempt:
			update["extra_data.exploit_attempts"] = _attempt_counts(_attempts(ctx, vuln, attempt))
		if reason:
			update[f"extra_data.{self.reason_key}"] = reason
		_merge_extra_data(update, call.get("extra_data"))
		if self.direct:
			try:
				updated = _scoped_vuln_update(ctx, uuid, {**self.direct, **update}, doc=vuln)
			except Exception as e:
				raise ToolError(f"Failed to mark vulnerability {self.failure}: {e}")
			if not updated:
				raise ToolError(_NO_VULN.format(uuid))
		else:
			# The attempt is recorded: a failed enrichment is reported, the status is still derived from it.
			error = None
			try:
				if update and not _scoped_vuln_update(ctx, uuid, update):
					error = _NO_VULN.format(uuid)
			except Exception as e:
				error = f"Failed to enrich vulnerability: {e}"
			if error:
				yield Error(message=error)
			try:
				updated = _recompute_vuln_rollup(ctx, vuln, attempt)
			except Exception as e:
				raise ToolError(f"Failed to mark vulnerability {self.failure}: {e}")
		content = self.message.format(label=(updated or vuln).get("name") or uuid, verdict=verdict,
		                              reason=f" ({reason})." if reason else ".")
		# The status before and after the call: readers of the action show the change without re-deriving it.
		yield Ai(content=content, ai_type=self.name, extra_data={
			**({"finding": updated} if updated else {}), **({"attempt": attempt.toDict()} if attempt else {}),
			**({"reason": reason} if reason else {}),
			"previous_status": previous_status, "status": vuln_status(updated or vuln)})


class MarkVulnExploited(_MarkVuln):
	name = "mark_vuln_exploited"
	verdict = "success"
	enrich = ("remediation", "impact", "confidence")
	failure = "exploited"
	message = "Marked {label} as exploited (PoC recorded)."
	schema = _function("mark_vuln_exploited", (
		"Mark an EXISTING vulnerability as exploited after you successfully exploited it, recording "
		"its proof-of-concept. Use this INSTEAD of add_finding(exploit). Identify the vulnerability by "
		"the `_uuid` you saw in query_workspace results. The vuln is set to status='EXPLOITED' "
		"(verified). You MUST provide `poc` — the exact commands and outputs proving a true, "
		"successful exploitation (not just a scanner match). Also provide `remediation` and `impact`, "
		"which fill the vulnerability's own fields (do NOT put them inside the `poc`). The exploitation "
		"date is stamped automatically. This RECORDS an append-only exploit attempt (so parallel "
		"agents accumulate history); the vuln's status is derived server-side from all its attempts "
		"(a prior success stays sticky). Optionally describe it via technique/tool/command/payload/evidence."
	), {
		"_uuid": _uuid_schema("exploited"),
		"poc": _text(
			"Markdown proof-of-concept demonstrating a true, successful exploitation (not a scanner "
			"match). Start with `### Description` then `### Details` (the exact commands run and their "
			"real outputs), optionally `### Extracted information`. Do NOT include a title, a "
			"vulnerability summary, or remediation — those live on the vuln itself (its name/"
			"description) and in the `remediation`/`impact` args. Required; be concrete and reproducible."),
		"remediation": _text(
			"Markdown remediation steps (prioritized fixes). Fills the vuln's `remediation` field; "
			"do NOT put this inside `poc`. Optional but strongly encouraged."),
		"impact": _text(
			"The concrete impact of the confirmed exploitation (what an attacker gains / data at "
			"risk). Fills the vuln's `impact` field; do NOT put this inside `poc`. Optional but "
			"strongly encouraged."),
		"confidence": {
			"type": "string", "enum": ["low", "medium", "high"],
			"description": "Re-prioritize the vulnerability (e.g. 'high' for a confirmed exploitation). Optional."},
		"technique": _text("Exploitation technique/class (e.g. 'SQLi auth bypass', 'SSRF to metadata'). Optional."),
		"tool": _text("Tool/framework used (e.g. 'sqlmap', 'manual', 'metasploit'). Optional."),
		**_COMMAND_SCHEMAS,
		"evidence": _text("Short raw output snippet proving the result. Optional."),
		"extra_data": _EXTRA_DATA_SCHEMA,
	}, ["_uuid", "poc"])


class MarkVulnExploitFailed(_MarkVuln):
	name = "mark_vuln_exploit_failed"
	verdict = "failed"
	enrich = ("remediation", "impact")
	reason_key = "exploit_failed_reason"
	failure = "exploit-failed"
	message = "Recorded {verdict} exploit attempt on {label}{reason}"
	schema = _function("mark_vuln_exploit_failed", (
		"Mark an EXISTING vulnerability as EXPLOIT FAILED — a REAL vulnerability that YOU could not "
		"exploit in this attempt. Identify it by the `_uuid` from query_workspace results. Sets "
		"status='EXPLOIT FAILED' but keeps the vuln VISIBLE and retryable (does NOT hide it) — a later "
		"attempt may succeed, and the remediation still applies. Use this (NOT mark_vuln_false_positive) "
		"whenever the vuln is genuine but your exploitation didn't land. Give a short `reason`; provide "
		"`remediation`/`impact` if you assessed them. This RECORDS an append-only exploit attempt "
		"(failed, or 'partial' if you made progress); the vuln's status is derived from all attempts, "
		"so a prior success is never overwritten. Optionally describe it via technique/tool/command/"
		"payload/evidence."
	), {
		"_uuid": _uuid_schema("exploit-failed"),
		"verdict": {
			"type": "string", "enum": ["failed", "partial"],
			"description": "'failed' (default) or 'partial' if you made meaningful progress but no full compromise."},
		"reason": _text("Short reason the exploit didn't land (e.g. 'WAF blocked payload', 'no reachable sink'). "
		                "Recorded on the vuln."),
		"remediation": _text("Markdown remediation steps for the vuln (it still applies). Fills the vuln's "
		                     "`remediation` field. Optional."),
		"impact": _text("The potential impact if it were exploited. Fills the vuln's `impact` field. Optional."),
		"technique": _text("Exploitation technique/class attempted (e.g. 'SQLi auth bypass'). Optional."),
		"tool": _text("Tool/framework used (e.g. 'sqlmap', 'manual'). Optional."),
		**_COMMAND_SCHEMAS,
		"evidence": _text("Short raw output snippet showing the result. Optional."),
		"extra_data": _EXTRA_DATA_SCHEMA,
	}, ["_uuid"])


class MarkVulnExploitInProgress(BaseTool):
	"""Record that an exploit attempt on a vulnerability started: an attempt in progress, with no verdict."""
	name = "mark_vuln_exploit_in_progress"
	auto_allow = True
	schema = _function("mark_vuln_exploit_in_progress", (
		"Record that you START exploiting an EXISTING vulnerability, identified by the `_uuid` from "
		"query_workspace results. Call it once when you start on it; then record the verdict with "
		"mark_vuln_exploited / mark_vuln_exploit_failed / mark_vuln_false_positive."
	), {"_uuid": _uuid_schema("in progress")}, ["_uuid"])

	def run(self, call, ctx):
		uuid = str(call.get("_uuid") or "").strip()
		vuln = _lookup_finding(ctx, uuid) if uuid else None
		if not vuln or vuln.get("_type") != "vulnerability":
			raise ToolError(_NO_VULN.format(uuid))
		attempt = ExploitAttempt(
			name=vuln.get("name") or "exploit attempt", verdict="", status="in_progress",
			vuln_name=vuln.get("name") or "", vuln_id=vuln.get("id") or "", matched_at=vuln.get("matched_at") or "",
			vulnerability_uuid=uuid, session_id=ctx.context.get("session_id") or ctx.session_id, agent=ctx.active_model)
		yield attempt
		yield Ai(content=f"Exploiting {attempt.name}.", ai_type=self.name, extra_data={
			"finding": vuln, "previous_status": vuln_status(vuln), "status": EXPLOITING})


class MarkVulnFalsePositive(_MarkVuln):
	name = "mark_vuln_false_positive"
	verdict = "false_positive"
	direct = {"is_false_positive": True, "status": FALSE_POSITIVE, "verified": False}
	reason_key = "false_positive_reason"
	failure = "false positive"
	message = "Marked {label} as a false positive{reason}"
	schema = _function("mark_vuln_false_positive", (
		"Mark an EXISTING vulnerability as a false positive when you determined it could NOT be "
		"exploited (scanner false positive, not reachable, already patched). Identify it by the `_uuid` "
		"from query_workspace results. The vuln is hidden from reports (is_false_positive=true, "
		"status='FALSE_POSITIVE') but KEPT and recoverable — never deleted. Give a short `reason`."
	), {
		"_uuid": _uuid_schema("false positive"),
		"reason": _text("Short reason why it's a false positive (e.g. 'not reachable', 'patched'). "
		                "Recorded on the vuln."),
		"extra_data": _EXTRA_DATA_SCHEMA,
	}, ["_uuid"])


class MarkVulnFixed(_MarkVuln):
	name = "mark_vuln_fixed"
	direct = {"status": FIXED, "verified": False}
	stamp = "fixed_at"
	reason_key = "fixed_reason"
	failure = "fixed"
	message = "Marked {label} as fixed{reason}"
	schema = _function("mark_vuln_fixed", (
		"Mark an EXISTING vulnerability as FIXED — a REAL vulnerability (typically one previously "
		"confirmed EXPLOITED) that no longer reproduces because it has been remediated/patched. "
		"Identify it by the `_uuid` from query_workspace results. Sets status='FIXED' but keeps the vuln "
		"VISIBLE (does NOT hide it) — it is a resolved part of the history, not a false positive. Use this "
		"(NOT mark_vuln_false_positive) when the vuln WAS genuine but is now gone/closed. Give a short "
		"`reason` (what changed). Prefer pairing it with an `add_note` recording the evidence that it is gone."
	), {
		"_uuid": _uuid_schema("fixed"),
		"reason": _text("Short reason it's now fixed (e.g. 'patched to 1.2.4', 'endpoint removed'). "
		                "Recorded on the vuln."),
		"extra_data": _EXTRA_DATA_SCHEMA,
	}, ["_uuid"])
