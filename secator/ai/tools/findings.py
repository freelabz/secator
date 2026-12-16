"""Tools on workspace findings: query_workspace, add_finding, update_finding, add_note."""
import copy
import json
import re
from dataclasses import MISSING, fields
from datetime import datetime, timezone

from secator.ai.prompts import AI_MAX_RESULTS
from secator.ai.tools.base import (
	BaseTool, ToolError, _DESCRIPTION_SCHEMA, _function, _param, result_context)
from secator.config import CONFIG
from secator.output_types import Ai, Error, Info, OutputType, FINDING_TYPES, OUTPUT_TYPES
from secator.utils import debug, to_datetime

_NO_FINDING = "No finding found with _uuid={} in this workspace. Re-check the `_uuid` from query_workspace results."
# Identity, routing and scope of a finding: no update writes them.
_FINDING_IMMUTABLE_FIELDS = {"_uuid", "_type", "_id", "_context", "id"}
# Fields add_finding / update_finding never take from the model: the scope lives on `_context`, a verdict is
# only set by the mark_vuln_* tools (which require their proof), the sort keys are derived from other fields.
_AGENT_READONLY_FIELDS = frozenset({
	"workspace_id", "verified", "verified_by", "verified_at", "fixed_at", "status", "is_false_positive",
	"is_acknowledged", "verdict", "confidence_nb", "severity_nb"})
_CONFIDENCE_NB = {"high": 1, "medium": 2, "low": 3}
# Operators that evaluate code or arbitrary expressions on every document.
_FORBIDDEN_QUERY_OPERATORS = frozenset({"$where", "$expr", "$function", "$accumulator"})
_MAX_QUERY_REGEX = 2048
_FINDING_CLASSES = {cls.get_name(): cls for cls in FINDING_TYPES}
# `ai` is the conversation's own record: editing it would rewrite the transcript.
_FINDING_TYPE_NAMES = frozenset(_FINDING_CLASSES) - {"ai"}
# The fields a type has no default for: add_finding names them up front, so a first call carries them.
_REQUIRED_FIELDS = {
	name: [f.name for f in fields(cls)
	       if not f.name.startswith("_") and f.default is MISSING and f.default_factory is MISSING]
	for name, cls in _FINDING_CLASSES.items()}


def _fields_hint(name, optional=3):
	"""``port*, ip*, host, cpes``: a type's required fields (``*``), then a few of the fields it displays."""
	shown = [f for f in _FINDING_CLASSES[name]._table_fields if f not in _REQUIRED_FIELDS[name]
	         and f not in _AGENT_READONLY_FIELDS and f not in ("extra_data", "tags") and not f.endswith("_path")]
	return ", ".join([f"{f}*" for f in _REQUIRED_FIELDS[name]] + shown[:optional])


# The fields that tell two findings of a type apart: a note keyed on them outlives the `_uuid` of one scan.
_NOTE_IDENTITY_FIELDS = {
	name: [f.name for f in fields(cls) if f.compare and not f.name.startswith("_")]
	for name, cls in _FINDING_CLASSES.items()}
_ANNOTATIONS = {"bool": bool, "int": int, "float": float, "str": str, "list": list, "dict": dict, "datetime": datetime}


# --- store access ---------------------------------------------------------------------------------------------

def _lookup_finding(ctx, uuid):
	"""The workspace finding with this ``_uuid``, hidden ones (false positives) included, or None."""
	return (ctx.get_query_engine().search({"_uuid": uuid}, limit=1, scope_only=True) or [None])[0]


def _run_item_update_hooks(ctx, item, phase):
	"""Run the ``on_item_update`` hooks of a phase on an item; returns the item they leave."""
	if not ctx.run_item_update_hooks or item is None:
		return item
	try:
		result = ctx.run_item_update_hooks(item, phase=phase)
	except Exception as e:  # the store write is what counts: a failing hook does not undo it
		debug(f"on_item_update {phase} hooks failed: {e}", sub="ai")
		return item
	return result if isinstance(result, OutputType) else item


def _changed_fields(new, old):
	"""``$set`` turning ``old`` into ``new``; a dict that only gained or changed keys is set key by key."""
	changed = {}
	for key, value in new.items():
		previous = old.get(key)
		if value == previous:
			continue
		if isinstance(value, dict) and isinstance(previous, dict) and previous.keys() <= value.keys():
			changed.update({f"{key}.{k}": v for k, v in value.items() if k not in previous or previous[k] != v})
		else:
			changed[key] = value
	return changed


def _apply_finding_update(ctx, query, update, doc=None):
	"""``$set`` ``update`` on the finding ``query`` matches, through the ``on_item_update`` hooks; the new doc or None."""
	from secator.output_types._base import load_output_types
	from secator.query.json import _apply_set
	engine = ctx.get_query_engine()
	if doc is None:
		doc = (engine.search(query, limit=1, scope_only=True) or [None])[0]
	if doc is None:
		return None
	patched = copy.deepcopy(doc)
	_apply_set(patched, update)
	try:
		item = next(load_output_types([copy.deepcopy(patched)]), None)
	except Exception as e:  # a doc that does not load as a finding still gets the requested $set
		debug(f"could not rebuild finding from {query}: {e}", sub="ai")
		item = None
	changes = dict(update)
	if item is not None:
		# The write also carries what the rebuild derives (`severity_nb`) and what the pre hooks changed.
		rebuilt = copy.deepcopy(item.toDict())
		item = _run_item_update_hooks(ctx, item, "pre")
		changes.update(_changed_fields({k: v for k, v in rebuilt.items() if k in patched}, patched))
		changes.update(_changed_fields(item.toDict(), rebuilt))
	changes = {k: v for k, v in changes.items() if k.split(".", 1)[0] not in _FINDING_IMMUTABLE_FIELDS}
	# A store rejects an object and one of its dotted keys in the same $set: the object already carries them.
	changes = {k: v for k, v in changes.items() if "." not in k or k.split(".", 1)[0] not in changes}
	if not engine.update(query, {"$set": changes}):
		return None
	_apply_set(patched, changes)
	_run_item_update_hooks(ctx, item, "post")
	return patched


# --- field guards and coercion --------------------------------------------------------------------------------

def _drop_readonly_fields(data):
	"""A finding write without the fields a model must not set: framework (``_``), ``*_path``, verdict and derived."""
	# These writes go straight to the store: a `*_path` field would make a client serve a file of the
	# worker, a `_` field would forge identity, scope or provenance.
	return {k: v for k, v in data.items()
	        if not str(k).startswith("_") and not str(k).endswith("_path") and k not in _AGENT_READONLY_FIELDS}


def _merge_extra_data(update, extra_data):
	"""Add ``extra_data`` to a ``$set`` key by key, so the keys already stored survive."""
	if isinstance(extra_data, dict):
		update.update({f"extra_data.{k}": v for k, v in extra_data.items()
		               if str(k) and "." not in str(k) and not str(k).startswith("$")})


def _coerce_bool(value):
	"""A boolean the model sent loosely typed, or None when it is not one (``bool("false")`` would be True)."""
	if isinstance(value, (bool, int, float)) and value in (0, 1):
		return bool(value)
	text = value.strip().lower() if isinstance(value, str) else None
	return True if text in ("true", "1", "yes", "y", "on") else False if text in ("false", "0", "no", "n", "off") else None


def _resolve_field_type(f):
	"""Builtin type a dataclass field declares (``List[str]`` is ``list``), or None."""
	if isinstance(f.type, str):
		return _ANNOTATIONS.get(f.type.split("[", 1)[0].strip().lower())
	return f.type if isinstance(f.type, type) else getattr(f.type, "__origin__", None)


def _parsed(parse, value):
	"""``parse(value)``, or the value when it does not parse."""
	try:
		return parse(value)
	except ValueError:
		return value


def _to_list(value):
	"""A JSON array sent as a string, as a list."""
	return _parsed(json.loads, value) if isinstance(value, str) and value.strip().startswith("[") else value


def _to_str(value):
	"""The first of several values packed into a scalar field; a list of anything but strings is left to validation."""
	values = _to_list(value)
	if not isinstance(values, list) or (values and not isinstance(values[0], str)):
		return value
	return values[0] if values else ""


def _to_bool(value):
	if isinstance(value, int):
		return bool(value)
	text = value.strip().lower() if isinstance(value, str) else None
	return True if text in ("true", "1", "yes", "on") else False if text in ("false", "0", "no", "off", "") else value


def _to_int(value):
	"""A whole number sent as a string or a float, as an int."""
	number = _parsed(int, value) if isinstance(value, str) else value
	number = _parsed(float, number) if isinstance(number, str) else number
	return int(number) if isinstance(number, float) and number.is_integer() else value if isinstance(number, float) \
		else number


def _to_float(value):
	return _parsed(float, value) if isinstance(value, (int, str)) and not isinstance(value, bool) else value


# A datetime comes as an ISO 8601 string, an epoch or `{"$date": ...}`; what does not parse is left to validation.
_COERCERS = {str: _to_str, bool: _to_bool, int: _to_int, float: _to_float, list: _to_list,
             datetime: lambda value: to_datetime(value) or value}


def _coerce_finding_fields(cls, data):
	"""Values a model sent with an obviously wrong type, in the type the finding's field declares."""
	types = {f.name: _resolve_field_type(f) for f in fields(cls)}
	for key, value in data.items():
		coerce = _COERCERS.get(types.get(key))
		if coerce and value is not None and not key.startswith("_"):
			data[key] = coerce(value)
	return data


# --- query_workspace --------------------------------------------------------------------------------------------

def loads_lenient(text):
	"""``json.loads`` that ignores what follows a complete top-level object or array."""
	try:
		return json.loads(text)
	except json.JSONDecodeError:
		text = text.strip()
		if text[:1] not in ("{", "["):
			raise
		return json.JSONDecoder().raw_decode(text)[0]


def _validate_query_operators(node):
	"""Why a query cannot run (a forbidden operator, an over-long regex), or None."""
	if isinstance(node, list):
		return next(filter(None, map(_validate_query_operators, node)), None)
	if not isinstance(node, dict):
		return None
	for key, value in node.items():
		if key in _FORBIDDEN_QUERY_OPERATORS:
			return (f"query operator {key} is not allowed. Use plain field filters "
			        "($in/$regex/$gt/$lt/etc.) on finding fields.")
		if key == "$regex" and isinstance(value, str) and len(value) > _MAX_QUERY_REGEX:
			return f"$regex is too long ({len(value)} chars, max {_MAX_QUERY_REGEX})."
		error = _validate_query_operators(value)
		if error:
			return error
	return None


# Response headers of a url row the model reads: the ones that tell the server, its stack, its auth and its
# security posture. The rest (dates, caches, lengths, tracing ids) only fill the context.
_MEANINGFUL_HEADERS = frozenset({
	"server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via", "set-cookie",
	"www-authenticate", "location", "content-security-policy", "strict-transport-security", "x-frame-options"})
_MEANINGFUL_HEADER_PREFIXES = ("access-control-",)
_COOKIE_VALUE_RE = re.compile(r"^([^=;]+)=[^;]*")


def _cookie_without_value(cookie):
	"""A Set-Cookie header with its value cut: the name and the flags tell the model what it needs."""
	return _COOKIE_VALUE_RE.sub(r"\1=…", str(cookie).strip())


def meaningful_headers(headers):
	"""The response headers worth the model's context (see ``_MEANINGFUL_HEADERS``), cookie values cut."""
	if not isinstance(headers, dict):
		return headers
	kept = {}
	for name, value in headers.items():
		key = str(name).lower().replace("_", "-")
		if key not in _MEANINGFUL_HEADERS and not key.startswith(_MEANINGFUL_HEADER_PREFIXES):
			continue
		if key == "set-cookie":
			value = [_cookie_without_value(v) for v in value] if isinstance(value, list) else _cookie_without_value(value)
		kept[name] = value
	return kept


def identity_fields(cls):
	"""The fields that name a finding of ``cls``: those of its group key (``'{host}:{port}'`` names two)."""
	names = []
	for part in cls._group_by:
		for name in (part if isinstance(part, tuple) else (part,)):
			names += re.findall(r"{(\w+)}", name) or [name]
	return list(dict.fromkeys(names))


def compact_row(result):
	"""A finding as its type, `_uuid`, table fields and identity fields, for a compact listing."""
	cls = _FINDING_CLASSES.get(result.get("_type"))
	if cls is None:
		return result
	keys = ("_type", "_uuid", "_context", *cls._table_fields, *identity_fields(cls))
	return {key: result[key] for key in dict.fromkeys(keys) if key in result}


def _single_row(result):
	"""A finding of a type without a group key, as its own group."""
	uuid = result.get("_uuid") or ""
	result.update(_group_key=uuid, _group_count=1, _group_uuids=[uuid] if uuid else [],
	              _group_members={str(result.get("_source") or ""): [uuid]} if uuid else {})
	return result


def _union_live_results(persisted, live, query, limit):
	"""Stored results plus the findings of this run that match the query and are not stored yet."""
	from secator.query._base import is_internal_doc
	from secator.query.json import match_query
	persisted = [r for r in persisted if not is_internal_doc(r)]
	if not live:
		return persisted
	seen = {r.get("_uuid") for r in persisted}
	for result in live:  # an item of a call running next to this one is still an object
		result = result.toDict() if isinstance(result, OutputType) else result
		uuid = result.get("_uuid")
		# A re-read (a job check, a query) is a copy for the model: never stored, and maybe of an item not yet
		# completed, without its `_uuid`.
		copy = (result.get("_context") or {}).get("ai_query_result")
		if copy or is_internal_doc(result) or not match_query(result, query) or (uuid and uuid in seen):
			continue
		persisted.append(result)
		seen.add(uuid)
	return persisted[:limit] if limit else persisted


def _integer(value, default):
	return int(value) if isinstance(value, (int, float)) else default


class QueryWorkspace(BaseTool):
	name = "query_workspace"
	action = "query"
	auto_allow = True
	untrusted = True
	keep_uuid = True
	truncation_hint = ('\nToo many results — re-run query_workspace with a NARROWER query (add/tighten a field '
	                   'filter or scope to a single runner via `_context.<type>_id`).')
	schema = _function("query_workspace", (
		"Query the workspace database for stored security findings using MongoDB-style queries. "
		"Example (good): query_workspace(query={'_type':'vulnerability','severity':{'$in':['high','critical']}}, "
		"description='Review high/critical vulns'). "
		"Bad: query_workspace() — no query; query_workspace(query={}) — unscoped, returns noise."
	), {
		"query": _param("object", "MongoDB-style query object (e.g. {\"_type\": \"vulnerability\", "
		                          "\"severity\": {\"$in\": [\"critical\", \"high\"]}})."),
		"description": _DESCRIPTION_SCHEMA,
		"limit": _param("integer", "Maximum number of results to return.", default=100),
		"offset": _param("integer", (
			"Skip the first N results; use with limit to page through large result sets. "
			"When a full page is returned, the response says the next offset to use."), default=0),
		"group": _param("boolean", (
			"Return one row per entity instead of every finding: the duplicates of a "
			"finding across runs and tools collapse into one row. Requires a single _type. Keys: "
			"port->host:port (ip:port), url->url, ip->ip, subdomain->host, domain->domain, "
			"certificate->host+fingerprint, record->host+type+name, user_account->site_name+username, "
			"technology->product:version, vulnerability->id (name), tag->category+name+value, "
			"exploit->name; exploit_attempt is one row per attempt. Each row has _group_key, "
			"_group_count, _group_uuids (EVERY member's _uuid) and _group_members ({value: [_uuids]}, "
			"values: matched_at for vulnerability/exploit, match for technology/tag, host for ip, "
			"else _source)."), default=False),
		"include_duplicates": _param("boolean", (
			"Duplicates (extra copies of a finding, listed in its `_related` and sharing its identity) are "
			"hidden by default, so a page may hold fewer rows than limit. Notes and updates on the main "
			"finding cover its duplicates. Set true to list them too."), default=False),
		**({"full": _param("boolean", (
			"Rows are compact (type, _uuid, table and identity fields). Set true to get every field of each "
			"row."), default=False)} if CONFIG.addons.ai.compact_query_rows else {}),
	}, ["query", "description"])

	def empty_result(self, call):
		message = "No findings match this query."
		if call.get("offset"):
			message = f"No findings match this query at offset {call['offset']}."
		return json.dumps({"task": self.name, "status": "success", "count": 0, "results": [], "message": message},
		                  separators=(',', ':'))

	def page_hint(self, call, items, total):
		shown = sum(1 for item in items if (item.get("_context") or {}).get("ai_query_result"))
		if call.get("group"):
			return (f"Showing {shown} grouped rows: the rest did not fit. Narrow the query (a field filter, one "
			        "runner via `_context.<type>_id`) or lower the limit.")
		offset = max(_integer(call.get("offset"), 0), 0)
		return (f"Showing {shown} rows: the rest did not fit. Re-query with offset={offset + shown} for the next "
		        "rows (or narrow the query).")

	def run(self, call, ctx):
		from secator.query.utils import group_findings
		query = call.get("query", {})
		if isinstance(query, str):  # what the boundary could not parse: a model at times appends a brace or prose
			try:
				query = loads_lenient(query)
			except json.JSONDecodeError:
				raise ToolError('query must be a JSON object (e.g. {"_type": "vulnerability"}); '
				                f'got an unparseable string: {query[:120]!r}')
		if not isinstance(query, dict):
			raise ToolError(f"query must be a JSON object; got {type(query).__name__}.")
		error = _validate_query_operators(query)
		if error:
			raise ToolError(error)
		limit = _integer(call.get("limit"), AI_MAX_RESULTS)
		offset = max(_integer(call.get("offset"), 0), 0)
		group = bool(call.get("group", False))
		engine = ctx.get_query_engine()
		# The local driver answers from this run's own findings; any other needs a workspace to read.
		is_local = engine.backend.name == "json"
		if not is_local and not ctx.context.get("workspace_id"):
			raise ToolError("No workspace available for query", "warning")
		group_cls = next((cls for cls in OUTPUT_TYPES if group and cls.get_name() == query.get("_type")), None)
		if group and group_cls is None:
			raise ToolError("group=True requires the query to target exactly one _type "
			                "(e.g. query={'_type': 'vulnerability'}); set a single _type and retry.")
		if group and not group_cls._group_by and (group_cls is Ai or group_cls not in FINDING_TYPES):
			raise ToolError(f"group=True is not supported for {group_cls.get_name()} (no group key).")
		description = str(call.description).strip()
		described = {"description": description} if description else {}
		try:
			shown = json.dumps(query, separators=(',', ':'))
			results = engine.search(query, limit=limit, offset=offset)
			if is_local:  # this driver writes at the end of the run
				results = _union_live_results(results, ctx.results or [], query, limit)
			page = len(results)
			if not call.get("include_duplicates"):  # flagged duplicates only; findings without the flag are kept
				results = [r for r in results
				           if not ((r.get("_context") if isinstance(r, dict) else r._context) or {}).get("workspace_duplicate")]
			if group and group_cls._group_by:
				results = group_findings(results, list(group_cls._group_by), group_cls._group_aggregate, with_members=True)
			elif group:
				results = [_single_row(result) for result in results]
			yield Ai(content=shown, ai_type="query", extra_data={
				"results": len(results), "limit": limit, "offset": offset, **({"group": True} if group else {}), **described})
			if limit > 0 and page == limit:
				total = engine.count(query)
				if total > offset + page:
					note = (f"Showing results {offset}-{offset + page} of {total}. "
					        f"Re-query with offset={offset + limit} for the next page.")
					if group:
						note += " (group=True summarizes each fetched page; re-group each page.)"
					yield Info(message=note, _context={**result_context(call, ctx), "content": True})
			compact = CONFIG.addons.ai.compact_query_rows and not call.get("full") and not group
			if compact and results:
				yield Info(message="Rows are compact: re-run with full=true for every field.",
				           _context={**result_context(call, ctx), "content": True})
			context = {**result_context(call, ctx), "ai_query_result": True}
			for result in results:
				result = result.toDict() if isinstance(result, OutputType) else dict(result)
				if result.get("_type") == "url" and result.get("response_headers"):
					result["response_headers"] = meaningful_headers(result["response_headers"])
				result["_context"] = {**(result.get("_context") or {}), **context}
				yield compact_row(result) if compact else result
		except Exception as e:
			yield Ai(content=str(query), ai_type="query", extra_data={"results": "failed", "limit": limit, **described})
			yield Error.from_exception(e)


class AddFinding(BaseTool):
	name = "add_finding"
	auto_allow = True
	schema = _function("add_finding", (
		"Add a security finding to the workspace (e.g. vulnerability, exploit, url). "
		"Put the finding's data inside `fields` (NOT as top-level args). "
		"Example (good): add_finding(_type='vulnerability', fields={'name': 'SQLi in login', "
		"'matched_at': 'http://x/login', 'severity': 'high'}). "
		"Bad: add_finding(_type='vulnerability', name='x') — name/matched_at/... must go inside `fields`."
	), {
		"_type": _param("string", "The finding type, then its main `fields` (* = required): " + "; ".join(
			f"{name}: {_fields_hint(name)}" for name in _FINDING_CLASSES
			if name in _FINDING_TYPE_NAMES - {"exploit_attempt"}) + "."),
		"fields": _param("object", (
			"The finding's fields for this `_type` (fields vary by type, so put ALL of them "
			"here, e.g. {\"name\": \"SQLi in login\", \"matched_at\": \"http://x/login\", "
			"\"severity\": \"high\"}). MUST be a nested object — passing these as top-level args "
			"makes strict function-calling providers drop them. List fields must be JSON arrays; "
			"`extra_data` must be an object; datetime fields (e.g. a certificate's not_after) take "
			"an ISO 8601 string, e.g. \"2026-01-31T12:00:00Z\"."), additionalProperties=True),
	}, ["_type", "fields"], additionalProperties=True)

	def run(self, call, ctx):
		finding_type = call.get("_type", "")
		# An attempt carries a verdict: only the mark_vuln_* tools record one, with the proof they require.
		if finding_type == "exploit_attempt":
			raise ToolError(
				"Cannot add an exploit_attempt directly — use mark_vuln_exploit_in_progress when you start, "
				"then mark_vuln_exploited (success) or mark_vuln_exploit_failed (failed/partial): they record "
				"the attempt and derive the vulnerability's status.")
		# The fields come nested under `fields`; what a model put next to it is merged in, `fields` wins.
		nested = call.get("fields")
		data = {k: v for k, v in call.items() if k not in ("_type", "fields")}
		data = _drop_readonly_fields({**data, **nested} if isinstance(nested, dict) else data)
		cls = _FINDING_CLASSES.get(finding_type)
		if not cls:
			raise ToolError(f"Unknown finding type: {finding_type}", "warning")
		for f in fields(cls):  # an object or a list a model sent as a JSON string
			if isinstance(data.get(f.name), str) and _resolve_field_type(f) in (dict, list):
				try:
					data[f.name] = json.loads(data[f.name])
				except json.JSONDecodeError:
					pass
		known = {f.name for f in fields(cls)}
		unknown = {k: v for k, v in data.items() if k not in known}
		if unknown:  # kept in extra_data, so nothing the model reported is lost
			extra = data.get("extra_data", {})
			data = {k: v for k, v in data.items() if k in known}
			data["extra_data"] = {**({} if isinstance(extra, str) else extra), **unknown}
		# The scope is set here, never by the model: the finding belongs to this run's workspace.
		data["_context"] = result_context(call, ctx)
		data = _coerce_finding_fields(cls, data)
		missing = [f"{f}*" for f in _REQUIRED_FIELDS[finding_type] if f not in data]
		errors = ([f"missing {', '.join(missing)}"] if missing else []) + cls.validate_fields(data)
		required = f"Required: {', '.join(f'{f}*' for f in _REQUIRED_FIELDS[finding_type])}."
		if errors:
			raise ToolError(f"{finding_type}: {'; '.join(errors)}. {required}")
		try:
			finding = cls(**data)
			card = Ai(content=str(finding), ai_type="add_finding", extra_data={"finding": finding.toDict()})
		except Exception as e:
			raise ToolError(f"Failed to create {finding_type}: {e}. {required}")
		yield card
		yield finding


class UpdateFinding(BaseTool):
	name = "update_finding"
	auto_allow = True
	schema = _function("update_finding", (
		"Update fields on an EXISTING finding (any type) identified by the `_uuid` you saw in "
		"query_workspace results — e.g. fix a severity, add tags/cves, or enrich extra_data. Only the "
		"fields you pass are changed; everything else is left intact. For a vulnerability's exploited "
		"or false-positive verdict, use mark_vuln_exploited / mark_vuln_false_positive instead."
	), {
		"_uuid": _param("string", "The `_uuid` of the finding to update (from query_workspace results)."),
		"fields": _param("object", (
			"Top-level finding fields to set (e.g. {\"severity\": \"high\", \"tags\": [\"xss\"]}). "
			"Immutable keys (_uuid, _type, _id, _context, id) are ignored. List fields must be JSON arrays. "
			"Datetime fields (e.g. a certificate's not_before/not_after, a domain's expiration_date) "
			"take an ISO 8601 string, e.g. \"2026-01-31T12:00:00Z\"."), additionalProperties=True),
		"extra_data": _param("object", "Structured context merged into the finding's extra_data (existing keys "
		                               "preserved).", additionalProperties=True),
	}, ["_uuid"])

	def run(self, call, ctx):
		uuid = str(call.get("_uuid") or "").strip()
		if not uuid:
			raise ToolError("update_finding requires the finding `_uuid` (from query_workspace results).")
		# A string here is one the boundary could not parse: it carries nothing.
		fields, extra_data = ({} if isinstance(value, str) else value or {}
		                      for value in (call.get("fields"), call.get("extra_data")))
		if not isinstance(fields, dict) or not isinstance(extra_data, dict):
			raise ToolError("update_finding `fields` and `extra_data` must be JSON objects.")
		existing = _lookup_finding(ctx, uuid)
		if not existing:
			raise ToolError(_NO_FINDING.format(uuid))
		etype = str(existing.get("_type", "")).lower()
		if etype == "target":
			raise ToolError("Refusing to update a 'target' finding (scope integrity).")
		if etype == "exploit_attempt":  # a vulnerability's status is derived from its attempts
			raise ToolError("Refusing to update an 'exploit_attempt' — attempts are append-only history. Record a "
			                "new attempt via mark_vuln_exploited / mark_vuln_exploit_failed.")
		if etype not in _FINDING_TYPE_NAMES:
			raise ToolError(f"Refusing to update a non-finding record (_type={etype!r}).")
		cls = _FINDING_CLASSES[etype]
		cls_fields = cls.__dataclass_fields__
		# The one verdict field taken here: hiding (or showing again) a finding that is not a vulnerability,
		# which has no dedicated tool. `status` is data on those types and is left alone.
		verdict = {}
		if etype != "vulnerability" and "is_false_positive" in fields:
			if "is_false_positive" not in cls_fields:
				raise ToolError(f"{etype} findings have no is_false_positive field; downgrade its `confidence` "
				                "instead or leave it.")
			verdict["is_false_positive"] = _coerce_bool(fields.pop("is_false_positive"))
			if verdict["is_false_positive"] is None:
				raise ToolError("is_false_positive must be a boolean (true or false).")
			if verdict["is_false_positive"] and "verified" in cls_fields:
				verdict["verified"] = False
		requested = sorted(str(k) for k in fields if not str(k).startswith("$"))
		fields = _drop_readonly_fields(fields)
		# `extra_data` inside `fields` merges key by key like the argument of that name, which wins.
		fields_extra = fields.pop("extra_data", None)
		if isinstance(fields_extra, dict):
			extra_data = {**fields_extra, **extra_data}
		fields = _coerce_finding_fields(cls, fields)
		errors = cls.validate_fields(fields)
		if errors:
			raise ToolError(f"Invalid {etype} fields: {'; '.join(errors)}")
		update = {k: v for k, v in fields.items()
		          if k not in _FINDING_IMMUTABLE_FIELDS and not k.startswith("$") and "." not in k}
		_merge_extra_data(update, extra_data)
		confidence_nb = _CONFIDENCE_NB.get(str(update.get("confidence")).lower())
		if confidence_nb and "confidence_nb" in cls_fields:
			update["confidence_nb"] = confidence_nb
		update.update(verdict)
		if not update and requested:
			raise ToolError(
				f"update_finding: none of {requested} can be set here. Verdict fields "
				"(verified/status/is_false_positive) are set via mark_vuln_exploited / "
				"mark_vuln_false_positive / mark_vuln_exploit_failed; confidence_nb/severity_nb are "
				"server-derived; *_path and framework (_-prefixed) fields are read-only. Pass editable "
				"content (e.g. name, description, severity) or notes under `extra_data` instead.")
		if not update:
			raise ToolError("update_finding: nothing to update (pass `fields` and/or `extra_data`).")
		try:
			updated = _apply_finding_update(ctx, {"_uuid": uuid}, update, doc=existing)
		except Exception as e:
			raise ToolError(f"Failed to update finding: {e}")
		if not updated:
			raise ToolError(f"No finding updated for _uuid={uuid}.")
		# The values before the call, so readers of the action can show the change; `finding` is the doc after it.
		previous = {key: (existing.get("extra_data") or {}).get(key[len("extra_data."):])
		            if key.startswith("extra_data.") else existing.get(key) for key in sorted(update)}
		yield Ai(content=f"Updated finding {uuid} ({', '.join(sorted(update))}).", ai_type="update_finding",
		         extra_data={"finding": updated, "previous": previous})


def _note_stringify(value):
	"""An identity value as the string a note's ``target_key`` stores, the same in every notes store."""
	if isinstance(value, bool):
		return "true" if value else "false"
	return "" if value is None else str(value)


def _note_label(target_type, target, uuid):
	"""Readable name of an annotated finding: ``host:port``, ``product version``, a name, else a short ``_uuid``."""
	def get(key):
		value = target.get(key)
		return str(value).strip() if value not in (None, "") and not isinstance(value, (dict, list)) else ""
	label = ""
	if target_type == "port" and get("port") and (get("host") or get("ip")):
		label = f"{get('host') or get('ip')}:{get('port')}"
	elif target_type == "technology":
		label = " ".join(filter(None, (get("product"), get("version"))))
	elif target_type == "user_account":
		label = " @ ".join(filter(None, (get("username"), get("site_name"))))
	label = label or next(filter(None, map(get, ("name", "url", "ip", "host", "domain", "matched_at", "match"))), "")
	return label or (f"{uuid[:8]}…" if len(uuid) > 8 else uuid)


class AddNote(BaseTool):
	name = "add_note"
	auto_allow = True
	schema = _function("add_note", (
		"Attach a NOTE (an append-only annotation) to an EXISTING finding, identified by the `_uuid` "
		"from query_workspace results. Use it to record WHY you reached a conclusion, what you observed, "
		"or what changed on a finding between runs — without modifying the finding itself. The note is "
		"stored separately and keyed to the finding's stable identity, so it stays attached even after a "
		"re-scan. Give a clear `body`; when you are recording that specific fields CHANGED, also pass "
		"`changes` so the delta is structured. For a false-positive / exploited verdict use the dedicated "
		"mark_vuln_* tools instead — a note does not change status."
	), {
		"_uuid": _param("string", "The `_uuid` of the finding to annotate (from query_workspace results)."),
		"body": _param("string", "The note text (plain English / markdown). Required."),
		"changes": _param("array", (
			"Optional structured list of field changes to record alongside the note, one entry per "
			"changed field: {\"field\": \"<name>\", \"old\": <before>, \"new\": <after>}."
		), items={"type": "object", "properties": {
			"field": _param("string", "The finding field that changed."),
			"old": {"description": "The previous value."},
			"new": {"description": "The new value."}}, "required": ["field"]}),
	}, ["_uuid", "body"])

	def run(self, call, ctx):
		uuid = str(call.get("_uuid") or "").strip()
		body = str(call.get("body") or "").strip()
		changes = call.get("changes")
		if not uuid:
			raise ToolError("add_note requires the finding `_uuid` (from query_workspace results).")
		if not body:
			raise ToolError("add_note requires a non-empty `body`.")
		if isinstance(changes, str):  # what the boundary could not parse
			raise ToolError("add_note `changes` must be valid JSON (a list of {field, old, new} objects).")
		if changes is not None and not (isinstance(changes, list) and all(
				isinstance(change, dict) and str(change.get("field") or "").strip() for change in changes)):
			raise ToolError("add_note `changes` must be a list of {field, old, new} objects "
			                "(each with a non-empty `field`).")
		target = _lookup_finding(ctx, uuid)
		if not target:
			raise ToolError(_NO_FINDING.format(uuid))
		target_type = str(target.get("_type") or "").strip()
		if not _NOTE_IDENTITY_FIELDS.get(target_type):
			raise ToolError(f"Cannot attach a note to a '{target_type}' finding (no stable identity).")
		target_key = {name: _note_stringify(target.get(name)) for name in _NOTE_IDENTITY_FIELDS[target_type]}
		try:
			written = ctx.get_query_engine().create_note({
				"target_type": target_type, "target_key": target_key, "body": body, "changes": changes or [],
				"author_id": "ai", "author_email": "", "created_at": datetime.now(timezone.utc), "edited_at": None,
				"_context": {"workspace_id": ctx.context.get("workspace_id", "")}})
		except Exception as e:
			raise ToolError(f"add_note failed to persist: {e}")
		if not written:
			raise ToolError("add_note could not persist the note (the active driver has no notes store).")
		yield Ai(content=f"Note added to {target_type} {_note_label(target_type, target, uuid)}", ai_type="add_note",
		         extra_data={"target_type": target_type, "target_key": target_key, "finding_uuid": uuid, "body": body,
		                     "changes": changes or []})
