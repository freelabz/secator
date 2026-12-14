"""Helpers for the AI ``list_runners`` tool (runner run-history).

Pure, backend-agnostic functions over the runner dicts returned by
``QueryEngine.list_runners`` — timestamp parsing (a runner's ``start_time`` is an
epoch float on the json store but an ISO string once serialized elsewhere), a
relative/absolute ``since`` window parser ("24h", "7d", an ISO date), and the
filter/sort/summarize step. Kept out of the handler so they are unit-testable
without the AI action machinery.
"""

import re
from datetime import datetime, timedelta, timezone

_WINDOW_RE = re.compile(r'^\s*(\d+)\s*([smhdw])\s*$', re.I)
_UNIT_SECONDS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}

# The compact fields returned to the model per runner (rich runner docs are huge —
# config/opts/profiles/results would blow the token budget for a history listing).
SUMMARY_FIELDS = (
	'name', 'status', 'targets', 'start_time', 'end_time', 'elapsed_human',
	'results_count', 'errors_count', 'progress',
)

# `_context` keys the model never needs: run plumbing (Celery, workflow wiring, chunks, report paths),
# AI session state, and the workspace, which every query already fixes. Every other key is shown: the
# ids of the task, workflow and scan behind a run or a finding, the drivers it was stored with, and any
# key an integration adds.
_CONTEXT_PLUMBING = frozenset({
	'ancestor_id', 'node_id', 'node_name', 'node_chain_start', 'parent_scope', 'scope', 'task_chunk_id',
	'has_parent', 'celery_id', 'celery_ids', 'routing_key', 'worker_name', 'report_dir', 'content', 'targets',
	'workspace_id', 'workspace_name', 'workspace_duplicate',
	'session_id', 'parent_session_id', 'subagent', 'tool_call_id', 'tool_call_name',
})


def model_context(context):
	"""The part of a run's or a finding's ``_context`` the model can reason on (see ``_CONTEXT_PLUMBING``)."""
	return {k: v for k, v in (context or {}).items()
	        if k not in _CONTEXT_PLUMBING and not k.startswith(('_', 'ai_')) and v not in (None, '', [], {})}


def parse_dt(value):
	"""Parse a runner timestamp into an aware UTC ``datetime``, or None.

	Accepts an epoch int/float (json store), an ISO-8601 string (serialized backends,
	trailing ``Z`` tolerated), or a ``datetime`` (naive is assumed UTC)."""
	if value is None or value == '':
		return None
	if isinstance(value, datetime):
		return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
	if isinstance(value, (int, float)):
		try:
			return datetime.fromtimestamp(float(value), tz=timezone.utc)
		except (OverflowError, OSError, ValueError):
			return None
	if isinstance(value, str):
		v = value.strip()
		# A bare epoch that arrived as a string.
		if re.fullmatch(r'\d+(\.\d+)?', v):
			try:
				return datetime.fromtimestamp(float(v), tz=timezone.utc)
			except (OverflowError, OSError, ValueError):
				return None
		try:
			dt = datetime.fromisoformat(v.replace('Z', '+00:00'))
			return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
		except ValueError:
			return None
	return None


def parse_since(since, now=None):
	"""Turn a ``since`` argument into a UTC cutoff ``datetime``, or None if unset/unparseable.

	Accepts a relative window (``24h``, ``7d``, ``30m``, ``90s``, ``2w``) or an absolute
	ISO-8601 date/datetime. ``now`` is injectable for tests."""
	if not since:
		return None
	now = now or datetime.now(timezone.utc)
	m = _WINDOW_RE.match(str(since))
	if m:
		return now - timedelta(seconds=int(m.group(1)) * _UNIT_SECONDS[m.group(2).lower()])
	return parse_dt(since)


def summarize_runner(runner):
	"""Reduce a full runner dict to the compact history summary (SUMMARY_FIELDS + ids)."""
	out = {k: runner.get(k) for k in SUMMARY_FIELDS if k in runner}
	rtype = (runner.get('_type') or '').rstrip('s')
	out['_type'] = rtype
	rid = runner.get('_id') or runner.get('_id_str')
	if rid:
		out['_id'] = rid
	# Surface the raw run-scope id (`_context.{type}_id`) separately from the report id:
	# `_id` is a report-folder path (`scans/0` on json, `scans/<uuid>` on mongodb), but the
	# findings carry `_context.{type}_id`, so that is what a follow-up query_workspace needs.
	context = runner.get('context') or runner.get('_context') or {}
	scope_id = context.get(f'{rtype}_id') if rtype else None
	if scope_id:
		out['run_id'] = scope_id
	shown = {k: v for k, v in model_context(context).items() if k != f'{rtype}_id'}
	if shown:
		out['context'] = shown
	return out


def filter_runners(runners, since=None, status=None, limit=50, now=None):
	"""Filter runners by ``since`` (cutoff on start_time, else end_time) and ``status``,
	cap to ``limit``, and return compact summaries.

	The incoming order is kept: the caller asks the query layer for the order it wants
	(``list_runners(order='desc')`` for most recent first), which also applies a backend's
	fallback timestamp (e.g. a local report's file mtime), so the cap keeps the first
	``limit`` runners of that order. Runners with no parseable timestamp are dropped when
	a ``since`` filter is set (they can't be shown to satisfy a time window)."""
	cutoff = parse_since(since, now=now)
	# A non-empty `since` that can't be parsed must be rejected, not silently ignored:
	# returning unfiltered history under the requested-window label would let the model
	# report older runs as matches for a window it never actually applied.
	if cutoff is None and since not in (None, ''):
		raise ValueError(
			f'invalid "since" value {since!r}: use a window like "24h"/"7d"/"30m"/"2w" or an ISO-8601 date')
	status_norm = status.strip().upper() if isinstance(status, str) and status.strip() else None
	rows = []
	for r in runners:
		if status_norm and str(r.get('status', '')).upper() != status_norm:
			continue
		dt = parse_dt(r.get('start_time')) or parse_dt(r.get('end_time'))
		if cutoff is not None and (dt is None or dt < cutoff):
			continue
		rows.append((dt, r))
	try:
		limit = int(limit)
	except (TypeError, ValueError):
		limit = 50
	if limit > 0:
		rows = rows[:limit]
	return [summarize_runner(r) for _, r in rows]


# ---------- get_runner / stop_runner helpers ----------

RUNNER_TYPES = ('task', 'workflow', 'scan')
TERMINAL_STATUSES = ('SUCCESS', 'FAILURE', 'REVOKED', 'SKIPPED')
# Findings read to build a live view's per-type counts (the counts say "N+" past it).
LIVE_VIEW_SCAN_LIMIT = 1000
_MAX_CHILDREN = 20
_MAX_MESSAGES = 5
_MAX_MESSAGE_CHARS = 200


def _own_ids(doc, rtype):
	"""Every id a runner doc answers to: its doc key (``_id``, or the ``_id_str`` a backend's
	``list_runners`` sets when the doc has no ``_id``, e.g. ``tasks/chunk-1`` on sqlite, which
	``summarize_runner`` then shows as ``_id``) and its own context ids."""
	context = doc.get('context') or {}
	ids = (doc.get('_id'), doc.get('_id_str'), context.get(f'{rtype}_chunk_id'), context.get(f'{rtype}_id'))
	return {str(i) for i in ids if i}


def _in_workspace(doc, workspace_id):
	"""Whether a runner doc belongs to ``workspace_id`` (any doc when no workspace is set). A
	backend's get-by-id is not workspace-scoped, so a doc from another workspace is dropped."""
	if not workspace_id:
		return True
	context = doc.get('context') or {}
	owners = {str(v) for v in (context.get('workspace_id'), context.get('workspace_name')) if v}
	return str(workspace_id) in owners


def find_runner_doc(engine, runner_id, runner_type=None, workspace_id=None):
	"""Return ``(doc, runner_type)`` of one runner, or ``(None, None)``.

	Works on every query backend through the same two calls ``list_runners`` uses:
	``get_runner`` by id first (the backend's own lookup: doc key, plus the context ids on
	json/sqlite), then a scan of ``list_runners`` matching the doc ``_id`` or its own
	``{type}_chunk_id`` / ``{type}_id`` — so the id from a runner card, a run tool result or
	a ``list_runners`` row (``_id`` or ``run_id``) all resolve. Only a runner of the run's
	workspace is returned."""
	runner_id = str(runner_id or '').strip()
	if not runner_id:
		return None, None
	rtype = str(runner_type or '').strip().lower().rstrip('s') or None
	types = (rtype,) if rtype in RUNNER_TYPES else RUNNER_TYPES
	for t in types:
		try:
			doc = engine.get_runner(runner_id, t)
		except Exception:  # noqa: BLE001 - an unknown id/type must not break the lookup
			doc = None
		if doc and _in_workspace(doc, workspace_id):
			return doc, t
	for t in types:
		try:
			docs = engine.list_runners(workspace_id=workspace_id or None, runner_type=t) or []
		except Exception:  # noqa: BLE001
			continue
		for doc in docs:
			if runner_id in _own_ids(doc, t) and _in_workspace(doc, workspace_id):
				return doc, t
	return None, None


def runner_scope(doc, rtype):
	"""``(doc_id, scope_id)``: the runner doc key and the ``_context.{type}_id`` its findings carry."""
	context = doc.get('context') or {}
	scope_id = context.get(f'{rtype}_id') or doc.get('_id')
	doc_id = context.get(f'{rtype}_chunk_id') or context.get(f'{rtype}_id') or doc.get('_id')
	return str(doc_id or ''), str(scope_id or '')


def _elapsed(doc, now=None):
	start = parse_dt(doc.get('start_time'))
	end = parse_dt(doc.get('end_time'))
	if start is None:
		return doc.get('elapsed')
	if end is None and str(doc.get('status', '')).upper() in TERMINAL_STATUSES:
		return doc.get('elapsed')
	now = now or datetime.now(timezone.utc)
	return round(((end or now) - start).total_seconds(), 1)


def _iso(value):
	dt = parse_dt(value)
	return dt.isoformat() if dt else None


def _short(msg):
	msg = str(msg or '')
	return msg if len(msg) <= _MAX_MESSAGE_CHARS else msg[:_MAX_MESSAGE_CHARS] + '...'


def runner_children(engine, rtype, scope_id, workspace_id=None):
	"""Child runners of a workflow/scan (their context carries its ``{type}_id``), compact."""
	if rtype not in ('workflow', 'scan') or not scope_id:
		return []
	child_types = ('workflow', 'task') if rtype == 'scan' else ('task',)
	out = []
	for t in child_types:
		try:
			docs = engine.list_runners(workspace_id=workspace_id or None, runner_type=t, has_parent=True) or []
		except Exception:  # noqa: BLE001
			continue
		for doc in docs:
			if str((doc.get('context') or {}).get(f'{rtype}_id') or '') != scope_id:
				continue
			child_id, _ = runner_scope(doc, t)
			out.append({'id': child_id, 'type': t, 'name': doc.get('name'),
			            'status': str(doc.get('status') or 'PENDING').upper(), 'progress': doc.get('progress', 0)})
	return out


def runner_live_view(engine, doc, rtype, workspace_id=None, now=None):
	"""Compact live view of one runner: status/progress/timing from its doc (rewritten by the
	driver during the run), child runners, and what it produced so far (finding counts by
	``_type`` + truncated errors/warnings), plus the ``query`` that scopes its findings."""
	doc_id, scope_id = runner_scope(doc, rtype)
	targets = doc.get('targets') or []
	if not isinstance(targets, list):
		targets = [targets]
	status = str(doc.get('status') or 'PENDING').upper()
	view = {
		'runner_id': doc_id,
		'runner_type': rtype,
		'name': doc.get('name'),
		'description': (doc.get('config') or {}).get('description') or None,
		'status': status,
		'done': bool(doc.get('done', status in TERMINAL_STATUSES)),
		'progress': doc.get('progress', 0),
		'targets_count': len(targets),
		'targets': [str(t) for t in targets[:5]],
		'start_time': _iso(doc.get('start_time')),
		'end_time': _iso(doc.get('end_time')),
		'elapsed': _elapsed(doc, now=now),
		'last_updated': _iso(doc.get('last_updated_db')),
	}
	if doc.get('chunk_count'):
		view['chunk'] = doc.get('chunk')
		view['chunk_count'] = doc.get('chunk_count')
	children = runner_children(engine, rtype, scope_id, workspace_id=workspace_id)
	if children:
		done = len([c for c in children if c['status'] in TERMINAL_STATUSES])
		view['children_done'] = f'{done}/{len(children)}'
		view['children'] = children[:_MAX_CHILDREN]
	query = {f'_context.{rtype}_id': scope_id}
	counts, errors, warnings = {}, [], []
	try:
		found = engine.search(query, limit=LIVE_VIEW_SCAN_LIMIT) or []
	except Exception:  # noqa: BLE001 - a store hiccup leaves the counts out, not the view
		found = None
	if found is not None:
		for r in found:
			t = r.get('_type', '') if isinstance(r, dict) else ''
			counts[t] = counts.get(t, 0) + 1
			if t == 'error' and len(errors) < _MAX_MESSAGES:
				errors.append(_short(r.get('message')))
			elif t == 'warning' and len(warnings) < _MAX_MESSAGES:
				warnings.append(_short(r.get('message')))
		view['findings'] = counts
		view['findings_total'] = f'{len(found)}+' if len(found) >= LIVE_VIEW_SCAN_LIMIT else len(found)
	if errors:
		view['errors'] = errors
	if warnings:
		view['warnings'] = warnings
	view['query'] = query
	return view
