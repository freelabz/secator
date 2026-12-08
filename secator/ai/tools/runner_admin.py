"""Tools on runners that already exist: list_runners, get_runner, stop_runner."""
import re

from secator.ai.runner_history import (
	TERMINAL_STATUSES, _own_ids, filter_runners, find_runner_doc, runner_live_view, runner_scope)
from secator.ai.tools.base import BaseTool, ToolError, _function, result_context
from secator.ai.tools.runners import stop_runner
from secator.ai.tools.shell import _MAX_OUTPUT_CHARS, _plain, _scrub_secrets
from secator.output_types import Ai, Info, Warning
from secator.query._base import RUNNER_ORDER_DESC

_RUNNER_ID_SCHEMA = {
	"type": "string",
	"description": "The runner id: a run card's / run result's runner_id, or `run_id`/`_id` from list_runners.",
}
_RUNNER_TYPE_SCHEMA = {
	"type": "string",
	"enum": ["task", "workflow", "scan"],
	"description": "The runner type, if known (faster lookup). Omit to search all types.",
}
_SELF_ID_KEYS = ("task_id", "task_chunk_id", "workflow_id", "scan_id")
_ITSELF = "That runner is this AI run itself (or runs it): end your turn with stop instead."
_MAX_MATCHES, _MAX_LINE_CHARS = 50, 1000
_LINES_RE = re.compile(r"\s*(\d+)\s*(-)?\s*(\d+)?\s*")


def _query_context(call, ctx):
	"""Context of a row read from the store: the model sees it, it is not reported again."""
	return {**result_context(call, ctx), "ai_query_result": True}


def _lookup(call, ctx):
	"""The store, the doc and the type of the runner a call names; the doc is None when it is not found."""
	try:
		engine = ctx.get_query_engine()
	except Exception:  # no store to look in
		return None, None, None
	doc, rtype = find_runner_doc(
		engine, call.get("runner_id"), call.get("runner_type"), ctx.context.get("workspace_id") or None)
	return engine, doc, rtype


def _output_slice(text, grep=None, lines=None, max_matches=_MAX_MATCHES):
	"""Lines of a stored output numbered like ``grep -n``: a range (``'A-B'``, ``'A-'``, ``'A'``), the ones matching
	a regex, or both; a status line first, at most ``_MAX_OUTPUT_CHARS`` in all."""
	rows = _scrub_secrets(_plain(text)).split("\n")
	first, last = 1, len(rows)
	if lines:
		m = _LINES_RE.fullmatch(str(lines))
		if not m:
			raise ToolError("output_lines takes a line range like '120-180', or '120-' up to the end.")
		first = max(int(m.group(1)), 1)
		last = min(int(m.group(3)) if m.group(3) else last if m.group(2) else first, last)
	picked = list(enumerate(rows[first - 1:last], first))
	if grep:
		try:
			pattern = re.compile(str(grep))
		except re.error as e:
			raise ToolError(f"output_grep is not a valid regex: {e}")
		picked = [(n, row) for n, row in picked if pattern.search(row)]
	total = len(picked)
	shown, size = [], 0
	limit = max_matches if isinstance(max_matches, int) and max_matches > 0 else _MAX_MATCHES
	for n, row in picked[:limit] if grep else picked:
		row = f"{n}:{row[:_MAX_LINE_CHARS]}{'...' if len(row) > _MAX_LINE_CHARS else ''}"
		if size + len(row) > _MAX_OUTPUT_CHARS:
			break
		shown.append(row)
		size += len(row) + 1
	what = f"{total:,} line{'' if total == 1 else 's'} matching" if grep else f"lines {first:,}-{max(last, first):,} of"
	status = f"[{what} {len(rows):,}{'' if len(shown) == total else f', first {len(shown):,} shown'}]"
	return "\n".join([status, *shown])


class ListRunners(BaseTool):
	name = "list_runners"
	auto_allow = True
	schema = _function("list_runners", (
		"List the run history of this workspace — the scans / workflows / tasks that have run, "
		"newest first, with their status, targets and timing. Use it to answer questions like "
		"'which scans ran in the last 24h?' or 'what failed recently?'. This lists RUN activity; "
		"use query_workspace for the findings those runs produced."
	), {
		"runner_type": {
			"type": "string",
			"enum": ["scan", "workflow", "task"],
			"description": "Filter to one runner type (e.g. 'scan'). Omit to list all types."
		},
		"since": {
			"type": "string",
			"description": "Only runners started within this window: a relative age like '24h', '7d', '30m', '2w', or an ISO-8601 date/datetime. Omit for no time filter."  # noqa: E501
		},
		"status": {
			"type": "string",
			"description": "Filter by run status (e.g. 'SUCCESS', 'FAILURE', 'RUNNING'). Omit for any."
		},
		"include_children": {
			"type": "boolean",
			"description": "Include nested child runners (a scan's sub-workflows/tasks). Default false = top-level runs only."  # noqa: E501
		},
		"limit": {"type": "integer", "description": "Maximum runners to return (default 50).", "default": 50}
	}, [])

	def run(self, call, ctx):
		runner_type = str(call.get("runner_type") or "").strip().lower() or None
		since, status, limit = call.get("since"), call.get("status"), call.get("limit", 50)
		workspace_id = ctx.context.get("workspace_id", "")
		engine = ctx.get_query_engine()
		if engine.backend.name != "json" and not workspace_id:
			raise ToolError("No workspace available to list runners", "warning")
		try:
			runners = engine.list_runners(
				workspace_id=workspace_id or None, runner_type=runner_type,
				has_parent=None if call.get("include_children") else False, order=RUNNER_ORDER_DESC)
		except Exception as e:
			raise ToolError(f"Failed to list runners: {e}")
		try:
			summaries = filter_runners(runners, since=since, status=status, limit=limit)
		except ValueError as e:
			raise ToolError(str(e))
		filters = (f" since {since}" if since else "", f" status={status}" if status else "")
		yield Ai(
			content=f"{runner_type or 'runner'} history" + "".join(filters), ai_type="list_runners",
			extra_data={"runners": summaries, "count": len(summaries),
			            "has_more": 0 < (limit if isinstance(limit, (int, float)) else 50) <= len(summaries),
			            "runner_type": runner_type, "since": since, "status": status})
		if not summaries:
			yield Info(message="No runners found" + (f" of type {runner_type}" if runner_type else "") + filters[0]
			           + (f" with status {status}" if status else "") + ".")
		context = _query_context(call, ctx)
		for row in summaries:
			yield {"_type": "runner", **row, "_context": context}


class GetRunner(BaseTool):
	name = "get_runner"
	auto_allow = True
	untrusted = True
	schema = _function("get_runner", (
		"Get the LIVE status of one task / workflow / scan, running or finished: status, "
		"progress, targets, timing, child runners (workflows/scans), counts of what it found "
		"so far by type, its errors/warnings, and the `query` that scopes query_workspace to "
		"its findings. Example: get_runner(runner_id='<id>', runner_type='scan'). It also re-reads the output of a "
		"past command, e.g. the runner_id a long run_shell output names, even when its file is gone: pass "
		"output_grep or output_lines (at most 4,000 characters come back)."
	), {
		"runner_id": _RUNNER_ID_SCHEMA, "runner_type": _RUNNER_TYPE_SCHEMA,
		"output_grep": {"type": "string", "description": "Return the lines of its stored output matching this "
		                "regex (Python syntax), numbered like grep -n."},
		"output_lines": {"type": "string", "description": "Return this line range of its stored output, e.g. "
		                 "'120-180', or '120-' up to the end."},
		"max_matches": {"type": "integer", "default": _MAX_MATCHES,
		                "description": f"With output_grep, the most matching lines returned (default {_MAX_MATCHES})."},
	}, ["runner_id"])

	def run(self, call, ctx):
		runner_id = str(call.get("runner_id") or "").strip()
		if not runner_id:
			raise ToolError("get_runner needs a runner_id.")
		engine, doc, rtype = _lookup(call, ctx)
		if doc is None:
			raise ToolError(f"Runner {runner_id!r} not found in this workspace. Use a runner_id from a run result "
			                f"or list_runners (`run_id`).")
		view = runner_live_view(engine, doc, rtype, workspace_id=ctx.context.get("workspace_id") or None)
		grep, lines = call.get("output_grep"), call.get("output_lines")
		if grep or lines:
			stored = doc.get("output")
			view["output"] = _output_slice(stored, grep, lines, call.get("max_matches")) if stored and isinstance(
				stored, str) else "(this runner has no stored output)"
		yield {"_type": "runner_status", **view, "_context": _query_context(call, ctx)}


class StopRunner(BaseTool):
	name = "stop_runner"
	auto_allow = True
	schema = _function("stop_runner", (
		"Stop a RUNNING task / workflow / scan by id (from a run result, get_runner or "
		"list_runners). Stopping a runner you started is immediate; stopping any other runner "
		"asks the user first. What it already found stays stored. "
		"Example: stop_runner(runner_id='<id>', runner_type='task', reason='no live hosts left to probe')."
	), {
		"runner_id": _RUNNER_ID_SCHEMA,
		"runner_type": _RUNNER_TYPE_SCHEMA,
		"reason": {"type": "string", "description": "Why you stop it (shown to the user)."},
	}, ["runner_id", "reason"])

	def preflight(self, call, ctx):
		"""Find the runner; one this run did not start is only stopped with the user's approval."""
		from secator.ai.tools.permissions import ask
		runner_id = str(call.get("runner_id") or "").strip()
		reason = str(call.get("reason") or "").strip()
		if not runner_id:
			raise ToolError("stop_runner needs a runner_id.")
		self_ids = {str(ctx.context[key]) for key in _SELF_ID_KEYS if ctx.context.get(key)}
		if runner_id in self_ids:
			raise ToolError(_ITSELF)
		live = ctx.spawned_runners.get(runner_id)
		engine, doc, rtype = _lookup(call, ctx)
		if doc is None and live is None:
			raise ToolError(f"Runner {runner_id!r} not found in this workspace. Use a runner_id from a run result, "
			                f"get_runner or list_runners (`run_id`).")
		rtype = rtype or (live.config.type if live is not None else "") or "task"
		doc_context = (doc or {}).get("context") or {}
		celery_id = ctx.context.get("celery_id")
		if doc is not None:
			runs_this = bool(celery_id) and doc_context.get("celery_id") == celery_id and not doc.get("has_parent")
			if _own_ids(doc, rtype) & self_ids or runs_this:
				raise ToolError(_ITSELF)
			live = live or next((ctx.spawned_runners[i] for i in _own_ids(doc, rtype) if i in ctx.spawned_runners), None)
		call.state = stop = {
			"live": live, "doc": doc or {}, "engine": engine, "type": rtype, "reason": reason,
			"id": runner_scope(doc, rtype)[0] if doc else runner_id,
			"name": (doc or {}).get("name") or (live.config.name if live is not None else "") or runner_id,
			"status": str((doc or {}).get("status") or "").upper()}
		target = f"{rtype} {stop['name']}"
		if stop["status"] in TERMINAL_STATUSES or (live is not None and live.done is True):
			yield self._result(call, ctx, stop["status"] or "DONE", False, (
				f"{target} already finished ({stop['status'] or 'done'}): nothing to stop."))
			return True
		owned = live is not None or (
			bool(doc_context.get("session_id")) and doc_context["session_id"] in ctx.subagent_sessions)
		if not owned:
			denial = yield from ask(
				ctx, f"Stop {target} ({stop['id']})? It was not started by this AI run. Reason: {reason or 'none given'}",
				"stop_runner", stop["id"], f"Not stopped: the user did not approve stopping {target}.",
				command=f"stop_runner {target} ({stop['id']})")
			if denial:
				raise ToolError(denial, "warning")
		return None

	def run(self, call, ctx):
		stop = call.state
		live, doc, target = stop["live"], stop["doc"], f"{stop['type']} {stop['name']}"
		how, revoked = "", []
		if live is not None:
			try:
				how = stop_runner(live)
				revoked = list(live.celery_ids_map) if not live.sync else []
			except Exception as e:
				raise ToolError(f"Could not stop {target}: {e}", "warning")
		else:
			from secator.celery import revoke_task
			doc_context = doc.get("context") or {}
			celery_ids = list(doc_context.get("celery_ids") or [])
			if not doc.get("has_parent") and doc_context.get("celery_id"):
				celery_ids.append(doc_context["celery_id"])
			for celery_id in dict.fromkeys(i for i in celery_ids if i and i != ctx.context.get("celery_id")):
				try:
					revoke_task(celery_id, stop["name"])
					revoked.append(celery_id)
				except Exception as e:
					yield Warning(message=f"Could not revoke Celery task {celery_id}: {e}")
			how = "revoked its Celery tasks" if revoked else ""
		if not how:
			if live is None:
				where = "it runs inside another process and has no Celery task to revoke"
			elif live.sync:
				where = "it runs synchronously in this turn and cannot be stopped from here yet"
			else:
				where = "it runs in this process with no command or Celery task to stop right now"
			hint = " Stop the runner it runs under instead." if doc.get("has_parent") else ""
			yield self._result(call, ctx, stop["status"] or "RUNNING", False, f"Could not stop {target}: {where}.{hint}",
			                   refused_reason=where)
			return
		status = None
		if stop["engine"] is not None:
			try:
				after, _ = find_runner_doc(stop["engine"], stop["id"], stop["type"], ctx.context.get("workspace_id") or None)
				status = str((after or {}).get("status") or "").upper() or None
			except Exception:  # the stop was requested: a failed read-back only loses the status line
				pass
		message = f"Stop requested for {target}: {how}"
		message += f" ({len(revoked)} Celery task(s) revoked)." if revoked else "."
		if status and status not in TERMINAL_STATUSES:
			message += (f" Its stored status still reads {status}: it updates once the runner "
			            f"handles the stop, so check again with get_runner before relying on it.")
		yield self._result(call, ctx, status or "STOPPING", True, message, revoked_celery_ids=revoked, reason=stop["reason"])

	@staticmethod
	def _result(call, ctx, status, stopped, message, **extra):
		stop = call.state
		return {"_type": "runner_stop", "runner_id": stop["id"], "runner_type": stop["type"], "name": stop["name"],
		        "stopped": stopped, "status": status, "message": message,
		        **{key: value for key, value in extra.items() if value}, "_context": _query_context(call, ctx)}
