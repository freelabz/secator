# secator/query/json.py

import json
import orjson
import re
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

from secator.utils import to_datetime
from secator.query._base import QueryBackend, sort_runners_chronologically, validate_runner_order
from secator.config import CONFIG
from secator.utils import get_workspace_folder_name
from secator.utils import debug
from secator.query._base import strip_leading_glob


def resolve_local_report_paths(report_query, workspace_name):
	"""Rewrite a `report show`/`query` runner path so a human-friendly on-disk folder number resolves
	to the runner's real {type}_id (the UUID stamped into findings' _context).

	Local runs keep two ids: the sequential report FOLDER number (``tasks/0``, user-facing) and the
	run-scope ``_context.{type}_id`` UUID that findings actually carry. A path like ``task/0`` names the
	folder, so translate ``0`` -> that folder's ``info.context.{type}_id`` before it becomes a query
	filter. Values that are not a local folder number (already a UUID, or a missing folder) pass through
	unchanged. Only meaningful for the local json backend; DB backends already store the real id.

	Args:
		report_query (str): Comma-separated runner paths, e.g. ``tasks/0,scans/5``.
		workspace_name (str): Workspace whose report tree to resolve against.

	Returns:
		str: The runner path with folder numbers replaced by their real {type}_id.
	"""
	if not report_query:
		return report_query
	ws_path = Path(CONFIG.dirs.reports).expanduser() / get_workspace_folder_name(workspace_name)
	out = []
	for part in report_query.split(','):
		token = part.strip()
		if '/' not in token:
			out.append(part)
			continue
		runner_type, runner_id = token.split('/', 1)
		singular = runner_type.strip().lower().rstrip('s')
		report_file = ws_path / f'{singular}s' / runner_id.strip() / 'report.json'
		try:
			with open(report_file) as f:
				real_id = json.load(f).get('info', {}).get('context', {}).get(f'{singular}_id')
			out.append(f'{runner_type}/{real_id}' if real_id else part)
		except (FileNotFoundError, json.JSONDecodeError):
			out.append(part)
	return ','.join(out)


def _regex_match(field, pattern):
	if field is None:
		return False
	if isinstance(field, list):
		# Like Mongo: a list matches when any of its elements does.
		return any(_regex_match(item, pattern) for item in field)
	pattern = strip_leading_glob(pattern)
	try:
		return re.search(pattern, str(field)) is not None
	except re.error:
		return False


OPERATORS = {
	"$regex": _regex_match,
	# Backend queries reach here with $contains already rewritten to an escaped (?i) $regex
	# (QueryBackend._merge_query); kept, with the same case-insensitive semantics, for direct callers.
	"$contains": lambda field, value: str(value).lower() in str(field).lower() if field else False,
	"$in": lambda field, values: field in values if field else False,
	"$nin": lambda field, values: field not in values if field else False,
	"$gt": lambda field, value: field > value if field is not None else False,
	"$gte": lambda field, value: field >= value if field is not None else False,
	"$lt": lambda field, value: field < value if field is not None else False,
	"$lte": lambda field, value: field <= value if field is not None else False,
	"$ne": lambda field, value: field != value,
}


def get_nested_field(item, key: str) -> Any:
	"""Get nested field value using dot notation (e.g., '_context.workspace_id').

	Supports both dict and object (e.g. OutputType dataclass) access.
	"""
	keys = key.split('.')
	value = item
	for k in keys:
		if isinstance(value, dict):
			value = value.get(k)
		elif hasattr(value, k):
			value = getattr(value, k)
		else:
			return None
	return value


def _has_datetime_operand(condition) -> bool:
	if isinstance(condition, datetime):
		return True
	if isinstance(condition, dict):
		return any(
			isinstance(v, datetime) or (isinstance(v, list) and any(isinstance(x, datetime) for x in v))
			or (k == '$not' and _has_datetime_operand(v))
			for k, v in condition.items())
	return False


def _datetime_condition(condition):
	"""Parse the value operands of ``condition`` to datetimes (unparseable ones are kept)."""
	def conv(v):
		if isinstance(v, (str, dict)):
			dt = to_datetime(v)
			return v if dt is None else dt
		return v
	if isinstance(condition, dict) and any(str(k).startswith('$') for k in condition):
		out = {}
		for op, v in condition.items():
			if op in ('$in', '$nin') and isinstance(v, list):
				out[op] = [conv(x) for x in v]
			elif op in ('$eq', '$ne', '$gt', '$gte', '$lt', '$lte'):
				out[op] = conv(v)
			elif op == '$not' and isinstance(v, dict):
				out[op] = _datetime_condition(v)
			else:
				out[op] = v
		return out
	return conv(condition)


def match_query(item: dict, query: dict) -> bool:
	"""Check if item matches MongoDB-style query."""
	if '$and' in query:
		and_result = all(match_query(item, sub_query) for sub_query in query['$and'])
		remaining = {k: v for k, v in query.items() if k != '$and'}
		if remaining:
			return and_result and match_query(item, remaining)
		return and_result
	if '$or' in query:
		or_result = any(match_query(item, sub_query) for sub_query in query['$or'])
		remaining = {k: v for k, v in query.items() if k != '$or'}
		if remaining:
			return or_result and match_query(item, remaining)
		return or_result
	for key, condition in query.items():
		value = get_nested_field(item, key)
		# A datetime operand (a date filter on a datetime field, see QueryBackend._merge_query):
		# parse the stored value (an ISO string in the json store) so it compares by instant.
		if _has_datetime_operand(condition):
			value = to_datetime(value)
		elif isinstance(value, datetime):
			# The reverse: an in-memory datetime (a live OutputType or its toDict()) matched against a
			# raw, un-normalized filter (string operands) — parse the operands instead.
			condition = _datetime_condition(condition)

		if isinstance(condition, dict):
			for op, op_value in condition.items():
				if op == '$not':
					# Negated operator dict, e.g. {'$not': {'$regex': p}} from '!~='.
					# Fails the match if every inner operator matches.
					if isinstance(op_value, dict) and all(
						OPERATORS[iop](value, ival)
						for iop, ival in op_value.items() if iop in OPERATORS
					):
						return False
					continue
				if op not in OPERATORS:
					continue
				try:
					if not OPERATORS[op](value, op_value):
						return False
				except TypeError:
					return False  # incomparable types (e.g. a date vs an unparseable string): no match
		else:
			if value != condition:
				return False
	return True


def _apply_set(rec: dict, set_fields: dict) -> None:
	"""Apply a MongoDB-style ``$set`` to ``rec`` in place, resolving dotted keys to
	nested dicts (``extra_data.foo`` -> ``rec['extra_data']['foo']``)."""
	for k, v in set_fields.items():
		if '.' in k:
			parts = k.split('.')
			cur = rec
			for p in parts[:-1]:
				nxt = cur.get(p)
				if not isinstance(nxt, dict):
					nxt = {}
					cur[p] = nxt
				cur = nxt
			cur[parts[-1]] = v
		else:
			rec[k] = v


def _line_needles(query):
	"""Byte strings a raw ndjson line must ALL contain to possibly match ``query``: a cheap
	prefilter that skips most lines without parsing them (a line that passes is still parsed and
	matched). Taken from equalities at the top level or in ``$and`` branches:

	- ``_uuid`` (a point read): the uuid itself.
	- ``_type`` (every per-type view, e.g. ``secator q --group``): the JSON-encoded type name
	  (``"url"``), which every record of that type contains verbatim.
	"""
	if not isinstance(query, dict):
		return []
	needles = []
	for key in ('_uuid', '_type'):
		value = query.get(key)
		if isinstance(value, str) and value:
			needles.append(orjson.dumps(value))
	and_queries = query.get('$and')
	if isinstance(and_queries, list):
		for sub in and_queries:
			needles.extend(_line_needles(sub))
	return needles


# Every `"_type": "<name>"` pair of a raw ndjson line (nested ones included, so the record's own
# type is always among them).
_LINE_TYPES = re.compile(rb'"_type"\s*:\s*"([^"\\]*)"')


def _line_type_sets(query):
	"""Sets of type names (bytes) a raw ndjson line must name at least one of, as a ``"_type"``
	value: from ``_type: {$in: [...]}`` (a multi-type read, see
	``secator.query._stream.iter_types_raw``) at the top level or in ``$and`` branches. The
	multi-type counterpart of the ``_line_needles`` prefilter; one regex scan per line, however
	many types are listed. Names a plain JSON string cannot hold verbatim disable it."""
	if not isinstance(query, dict):
		return []
	sets = []
	cond = query.get('_type')
	values = cond.get('$in') if isinstance(cond, dict) else None
	if (isinstance(values, list) and values
			and all(isinstance(v, str) and v and orjson.dumps(v)[1:-1] == v.encode() for v in values)):
		sets.append(frozenset(v.encode() for v in values))
	and_queries = query.get('$and')
	if isinstance(and_queries, list):
		for sub in and_queries:
			sets.extend(_line_type_sets(sub))
	return sets


class JsonBackend(QueryBackend):
	"""Query backend for JSON files on filesystem."""

	name = "json"
	scan_per_query = True  # every query reads every report file of the workspace

	def __init__(self, workspace_id: str, config: Optional[dict] = None,
				 context: Optional[dict] = None, all_workspaces: bool = False):
		super().__init__(workspace_id, config, context=context, all_workspaces=all_workspaces)
		reports_dir = config.get('reports_dir', CONFIG.dirs.reports) if config else CONFIG.dirs.reports
		self.reports_dir = Path(reports_dir).expanduser()

	def get_base_query(self) -> dict:
		"""Base query for JSON: the display filters only.

		Workspace filtering is implicit (we only load from the workspace directory), and local
		JSON records may not carry ``_context.workspace_id``, so it is not part of the query. The
		false-positive filter is, like on every other backend (``scope_only`` reads and updates
		drop it).
		"""
		return {'is_false_positive': {'$ne': True}}

	def _get_workspace_path(self) -> Path:
		"""Get path to workspace reports directory."""
		# Sanitize workspace name the same way as the runner does
		workspace_folder = get_workspace_folder_name(self.workspace_id, self.reports_dir)
		return self.reports_dir / workspace_folder

	def _workspace_paths(self):
		"""The workspace dirs this backend reads: its own, or every workspace dir of the reports dir in
		``all_workspaces`` mode (where the run-scoped ``context['report_dir']`` hint is not used)."""
		if not self.all_workspaces:
			return [self._get_workspace_path()]
		return [Path(ws['path']) for ws in self.list_workspaces()]

	def _run_dir_hint(self):
		"""The run-scoped report dir to read instead of the workspace, if any (never across workspaces)."""
		return None if self.all_workspaces else self.context.get('report_dir')

	def _iter_report_dir(self, report_dir: Path, runner_type_singular: str, query: dict, needles: list = None,
						type_sets: list = None, workspace_name: str = None):
		"""Yield one runner's records matching ``query``, keeping only each finding's LATEST record.

		The live store (``results.ndjson``) is append-only: updating a finding appends a new record
		for the same ``_uuid`` and the last one wins. A finding therefore matches (or not) by its
		latest record only — an OPEN finding later updated to FIXED is not returned for
		``status: OPEN``. Records are yielded at their latest record's position (the order a
		compacted store keeps, see ``secator.utils.compact_ndjson``).

		Two streaming passes over ONE open file handle: pass 1 indexes each ``_uuid``'s last line
		(small entries, never full records), pass 2 parses only those latest lines and yields the
		ones that match. Using the same handle means a concurrent compaction (which replaces the
		file) cannot shift positions between the passes. Memory stays O(distinct uuids in this
		file); the caller can stop early. Each record gets the ``{type}_id`` context injection. A
		legacy ``report.json`` (no ndjson) is read whole.

		``needles``: pass 1 skips ndjson lines missing any of these byte strings without parsing
		them (see ``_line_needles``); ``type_sets`` skips lines naming none of a set's types
		(see ``_line_type_sets``). Every record of one finding has the same ``_uuid`` and
		``_type``, so the latest record of each finding that can match is still indexed.

		``workspace_name``: set as ``_context.workspace_name`` on records that carry none (cross-workspace
		reads, so each result names its workspace)."""
		runner_id = report_dir.name

		def _tag(rec):
			if isinstance(rec, dict) and f'{runner_type_singular}_id' not in rec.get('_context', {}):
				rec.setdefault('_context', {})[f'{runner_type_singular}_id'] = runner_id
			if workspace_name and isinstance(rec, dict) and not rec.get('_context', {}).get('workspace_name'):
				rec.setdefault('_context', {})['workspace_name'] = workspace_name
			return rec

		def _latest_matching(records):
			"""records(keep=None): callable returning a fresh iterator of (index, record), only the
			indexes in ``keep`` when given."""
			latest, keep = {}, set()
			for index, rec in records():
				uid = rec.get('_uuid') if isinstance(rec, dict) else None
				if uid:
					latest[uid] = index  # a later record of the same finding supersedes this one
				else:
					keep.add(index)
			keep.update(latest.values())
			for _, rec in records(keep):
				rec = _tag(rec)
				if match_query(rec, query):
					yield rec

		ndjson = report_dir / 'results.ndjson'
		if ndjson.exists():
			try:
				with open(ndjson, 'rb') as f:
					def records(keep=None):
						f.seek(0)
						for index, line in enumerate(f):
							if keep is not None:
								if index not in keep:
									continue
							elif needles and not all(map(line.__contains__, needles)):
								continue
							elif type_sets and not all(not s.isdisjoint(_LINE_TYPES.findall(line)) for s in type_sets):
								continue
							line = line.strip()
							if not line:
								continue
							try:
								yield index, orjson.loads(line)
							except json.JSONDecodeError:
								continue  # torn final line after a crash -> skip
					yield from _latest_matching(records)
			except IOError as e:
				debug(f'Error reading {ndjson}: {e}', sub='query.json')
			return
		report_file = report_dir / 'report.json'
		if not report_file.exists():
			return
		try:
			with open(report_file, 'r') as f:
				data = orjson.loads(f.read())  # legacy/completed report — nested JSON, can't stream without json_stream
		except (json.JSONDecodeError, IOError) as e:
			debug(f'Error loading {report_file}: {e}', sub='query.json')
			return
		flat = [rec for lst in data.get('results', {}).values() if isinstance(lst, list) for rec in lst]
		yield from _latest_matching(lambda keep=None: (
			(index, rec) for index, rec in enumerate(flat) if keep is None or index in keep))

	def _iter_latest(self, query: dict):
		"""Stream the records matching ``query`` across the run-scoped dir (when hinted) or every
		runner dir of the workspace, each finding by its latest record (see ``_iter_report_dir``).
		A point read (``_uuid`` equality) or a per-type read (``_type`` equality) only
		parses the lines containing that uuid / type name. A finding lives in one runner's store;
		should a ``_uuid`` appear in several, the oldest runner dir wins: dirs are read in the order
		they were numbered, so a runner that emits a finding of a run it started holds the copy read."""
		needles = _line_needles(query)
		type_sets = _line_type_sets(query)
		report_dir = self._run_dir_hint()
		if report_dir:
			report_dir = Path(report_dir)
			dirs = [(report_dir, report_dir.parent.name.rstrip('s') or 'task', None)]
		else:
			dirs = []
			for workspace_path in self._workspace_paths():
				if not workspace_path.exists():
					continue
				workspace_name = workspace_path.name if self.all_workspaces else None
				for runner_type in ['tasks', 'workflows', 'scans']:
					runner_path = workspace_path / runner_type
					if runner_path.exists():
						runner_dirs = sorted((d for d in runner_path.iterdir() if d.is_dir()), key=lambda d: (len(d.name), d.name))
						dirs.extend((d, runner_type.rstrip('s'), workspace_name) for d in runner_dirs)
		seen = set()
		for d, singular, workspace_name in dirs:
			for rec in self._iter_report_dir(d, singular, query, needles, type_sets, workspace_name):
				uid = rec.get('_uuid') if isinstance(rec, dict) else None
				if uid:
					if uid in seen:
						continue
					seen.add(uid)
				yield rec

	def _execute_search(self, query: dict, limit: int = 100, exclude_fields: list = None,
	                    offset: int = 0) -> List[Dict[str, Any]]:
		"""Search findings matching query by FILTERING WHILE STREAMING over each finding's latest
		record (``_iter_latest``): peak memory is O(distinct uuids) small index entries plus the
		returned page, never every matching record, and the scan stops once ``offset + limit``
		matches are collected."""
		results = []
		for rec in self._iter_latest(query):
			if offset:
				offset -= 1
				continue
			if exclude_fields and isinstance(rec, dict):
				rec = {k: v for k, v in rec.items() if k not in exclude_fields}
			results.append(rec)
			if limit and len(results) >= limit:
				break
		return results

	def _execute_iterate(self, query: dict, batch_size: int = 1000):
		"""Stream matching records in batches (each finding's latest record, see ``_iter_latest``),
		never materializing the full record set (the base impl does _execute_search(limit=0), which
		collects everything). Used by the exporters (via StreamView.__iter__) so a report over N
		findings stays flat."""
		batch = []
		for rec in self._iter_latest(query):
			batch.append(rec)
			if len(batch) >= batch_size:
				yield batch
				batch = []
		if batch:
			yield batch

	def _execute_count(self, query: dict) -> int:
		"""Count DISTINCT matching findings by their latest record (see ``_iter_latest``)."""
		return sum(1 for _ in self._iter_latest(query))

	def _report_files(self):
		"""Yield the report.json paths this backend reads — the run-scoped file when
		``context['report_dir']`` is set, else every report in the workspace."""
		report_dir = self._run_dir_hint()
		if report_dir:
			p = Path(report_dir) / 'report.json'
			if p.exists():
				yield p
			return
		for d in self._report_dirs():
			if (d / 'report.json').exists():
				yield d / 'report.json'

	def _report_dirs(self):
		"""Yield each runner's report DIR — the run-scoped dir when ``context['report_dir']``
		is set, else every runner dir in the workspace. (``_report_files`` yields the legacy
		``report.json`` paths; this yields the dirs so we can reach the live ``results.ndjson``
		too.)"""
		report_dir = self._run_dir_hint()
		if report_dir:
			p = Path(report_dir)
			if p.exists():
				yield p
			return
		for workspace_path in self._workspace_paths():
			if not workspace_path.exists():
				continue
			for runner_type in ['tasks', 'workflows', 'scans']:
				runner_path = workspace_path / runner_type
				if not runner_path.exists():
					continue
				for d in runner_path.iterdir():
					if d.is_dir():
						yield d

	def _execute_update(self, query: dict, update: dict) -> int:
		"""Apply a ``$set`` to matching findings directly in the store.

		The live store is the append-only ``results.ndjson`` (last-wins by ``_uuid`` on
		read), so an update appends the matched record with the ``$set`` applied — the same
		mechanism the ``update_finding`` hook uses — instead of rewriting a bucketed
		``report.json`` the runner only writes at end-of-run (mid-run, findings are queryable
		from the ndjson but were NOT in report.json, so the old rewrite matched nothing).
		Legacy dirs that only have a ``report.json`` keep the atomic-rewrite path.
		"""
		set_fields = update.get("$set", {})
		if not set_fields:
			return 0
		from secator.utils import append_ndjson, atomic_json, read_json
		count = 0
		for d in self._report_dirs():
			ndjson = d / 'results.ndjson'
			if ndjson.exists():
				# Collapse to the latest record per _uuid (matching read-time dedup), then
				# append an updated copy of each match so it wins on the next read.
				latest, order = {}, []
				try:
					with open(ndjson, 'r') as f:
						for line in f:
							line = line.strip()
							if not line:
								continue
							try:
								rec = orjson.loads(line)
							except json.JSONDecodeError:
								continue  # torn final line after a crash -> skip
							if not isinstance(rec, dict):
								continue
							key = rec.get('_uuid') or id(rec)
							if key not in latest:
								order.append(key)
							latest[key] = rec
				except IOError as e:
					debug(f'Error reading {ndjson}: {e}', sub='query.json')
					continue
				for key in order:
					rec = latest[key]
					if match_query(rec, query):
						_apply_set(rec, set_fields)
						append_ndjson(ndjson, orjson.dumps(rec, default=str).decode())
						count += 1
				continue
			# Legacy: rewrite the bucketed report.json in place.
			report = d / 'report.json'
			if not report.exists():
				continue
			data = read_json(report)
			if not data:
				continue
			buckets = data.get('results', {})
			if not any(match_query(it, query) for b in buckets.values() if isinstance(b, list) for it in b):
				continue
			with atomic_json(report, default=lambda: {'info': {}, 'results': {}}) as dd:
				for bucket in dd.get('results', {}).values():
					if isinstance(bucket, list):
						for item in bucket:
							if match_query(item, query):
								_apply_set(item, set_fields)
								count += 1
		return count

	def _execute_create_note(self, note: dict) -> int:
		"""Append the note to a workspace-level ``notes.ndjson`` (append-only, like the
		findings store). Notes live beside the runner report dirs, not inside one, so they
		aren't scoped to a single run — a note annotates a finding identity across re-scans.
		"""
		try:
			from secator.utils import append_ndjson
			ws = self._get_workspace_path()
			ws.mkdir(parents=True, exist_ok=True)
			append_ndjson(ws / 'notes.ndjson', orjson.dumps(note, default=str).decode())
			return 1
		except Exception as e:
			debug(f'JSON create_note failed: {e}', sub='query.json')
			return 0

	def list_workspaces(self):
		"""List workspaces from local reports directory."""
		workspaces = []
		if self.reports_dir.exists():
			for child in sorted(self.reports_dir.iterdir()):
				if child.is_dir():
					workspaces.append({
						'workspace_id': child.name,
						'workspace_name': child.name,
						'path': str(child),
					})
		return workspaces

	def list_notes(self):
		"""Notes of the workspace from its ``notes.ndjson``."""
		path = self._get_workspace_path() / 'notes.ndjson'
		if not path.exists():
			return []
		with open(path, 'rb') as f:
			return [orjson.loads(line) for line in f if line.strip()]

	def get_workspace(self, workspace_id: str):
		"""Get workspace info from local filesystem."""
		workspace_path = self.reports_dir / get_workspace_folder_name(workspace_id, self.reports_dir)
		if workspace_path.exists():
			return {'workspace_id': workspace_id, 'workspace_name': workspace_id, 'path': str(workspace_path)}
		return None

	def get_runner(self, runner_id: str, runner_type: str):
		"""Get a single runner by id from the live JSON driver's report files.

		Each runner's info block is rewritten live (on_init/on_start/on_interval/on_end) into
		``report.json`` (root runner) or ``report_<fqn>.json`` (child runner, in its parent's
		folder). Match the id against the persisted context ids; scan the run-scoped dir when
		``context['report_dir']`` is set, else the workspace's runner dirs, newest first."""
		rtype = (runner_type or '').rstrip('s')
		if rtype not in ('task', 'workflow', 'scan'):
			return None
		keys = (f'{rtype}_chunk_id', f'{rtype}_id')
		dirs = sorted(self._report_dirs(), key=lambda d: d.stat().st_mtime, reverse=True)
		for d in dirs:
			for path in sorted(d.glob('report*.json')):  # a runner's own report.json before its chunks'
				try:
					with open(path, 'r') as f:
						info = json.load(f).get('info', {})
				except Exception as e:
					debug(f'failed to load runner report {path}: {e}', sub='query.json')
					continue
				ctx = info.get('context') or {}
				if (info.get('config') or {}).get('type', rtype) == rtype and runner_id in (ctx.get(keys[0]), ctx.get(keys[1])):
					info['_id'] = runner_id
					info['_type'] = f'{rtype}s'
					info['_path'] = str(path)
					return info
		return None

	def list_runners(self, workspace_id: Optional[str] = None, runner_type: Optional[str] = None,
					 has_parent: Optional[bool] = None, order: str = 'asc'):
		"""List runners from local report JSON files.

		has_parent: when not None, only return runners matching that parent relationship
		(False = outermost runners only, True = nested children only).
		order: 'asc' (default) = oldest first, most recent last; 'desc' = most recent first.
		"""
		validate_runner_order(order)
		from secator.utils import list_reports, get_info_from_report_path
		# Child runners are stored as report_<name>.json in their root runner's dir, so their
		# runner type is read from their own info, not from the dir.
		children = has_parent is not False
		paths = list_reports(workspace=workspace_id, type=None if children else runner_type, children=children)
		runners = []
		for path in paths:
			try:
				path_info = get_info_from_report_path(path)
				with open(path, 'r') as f:
					data = json.load(f)
				info = data.get('info', {})
				if path.name != 'report.json' and 'context' not in info:
					continue  # a report_*.json that holds no runner
				if has_parent is not None and info.get('has_parent', False) != has_parent:
					continue
				rtype = (info.get('config') or {}).get('type') or path_info.get('type', '').removesuffix('s')
				if runner_type and rtype != runner_type.removesuffix('s'):
					continue
				info['_type'] = f'{rtype}s' if rtype else ''
				info['_id'] = path_info.get('type', '') + '/' + path_info.get('id', '')
				if path.name != 'report.json':  # a child runner: <root type>/<root id>/<child name>
					info['_id'] += '/' + path.stem.removeprefix('report_')
				info['_workspace'] = path_info.get('workspace', '')
				info['_path'] = str(path)
				runners.append(info)
			except Exception as e:
				debug(f'failed to load runner report {path}: {e}', sub='query.json')
				continue
		# In the requested order (default oldest first); a report without timestamps falls back to its file mtime.
		return sort_runners_chronologically(runners, fallback=lambda r: Path(r['_path']).stat().st_mtime, order=order)
