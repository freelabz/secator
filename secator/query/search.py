"""Search terms for queries: free text plus ``field:value`` qualifiers.

The query language accepts two forms, picked per query string:

- an **expression** (``vulnerability.cvss_score > 7 && ...``), translated by
	:func:`secator.query.utils.python_expr_to_mongo` exactly as before;
- **search terms**, separated by spaces and ANDed::

	nginx                 a text field starts with "nginx" (case-insensitive)
	"admin panel"         quoted phrase
	host:api              the field starts with "api"
	severity:high,crit    either value
	host:*.example.com    ``*`` matches anything
	cvss_score:>=7        compare numbers and dates (> >= < <=)
	-severity:info        exclude (also -word)
	has:cves              the field is set
	type:url              finding type
	after:2026-11-01      found after a date or a duration (after:7d); also before:

Both translate to the driver-agnostic query dict, using only operators every
backend implements the same way (``$regex``, ``$in``, comparisons, ``$not``).
"""

import difflib
import re
from datetime import datetime, timezone

from secator.query.utils import (
	_TRUTHY, _has_in_op_outside_quotes, _loose_neg, _normalize_logical_ops, python_expr_to_mongo)

# Fields bare text is matched against, per type. PII-bearing fields (a tag's
# value, an account's email) are deliberately not searched by bare text.
TEXT_FIELDS = {
	'vulnerability': ['name', 'id', 'matched_at'],
	'exploit': ['name', 'id', 'matched_at', 'cves'],
	'exploit_attempt': ['name', 'matched_at', 'vuln_name'],
	'port': ['host', 'ip', 'service_name'],
	'url': ['url', 'host', 'title'],
	'subdomain': ['host'],
	'domain': ['domain'],
	'ip': ['ip', 'host'],
	'technology': ['product', 'vendor', 'version'],
	'tag': ['name', 'match'],
	'record': ['name', 'host'],
	'certificate': ['subject_cn', 'subject_an', 'host'],
	'user_account': ['username', 'site_name'],
	'target': ['name'],
	'runner': ['name', 'targets'],
}
RUNNER_TYPES = ('runner', 'task', 'workflow', 'scan')
RUNNER_FIELDS = {
	'name': str, 'targets': list, 'status': str, 'profiles': list,
	'elapsed': float, 'start_time': datetime, 'end_time': datetime,
}
# Short names; an alias maps to the first of its fields the scope has (all of
# them, ORed, when the scope has several).
ALIASES = {
	'sev': ['severity'],
	'cve': ['cves', 'id'],
	'cvss': ['cvss_score'],
	'tag': ['tags'],
	'source': ['_source'],
	'service': ['service_name'],
}
SPECIAL = ('type', 'has', 'after', 'before')

_QUALIFIER_RE = re.compile(r'^([A-Za-z_][\w.]*):(.*)$', re.DOTALL)
_COMPARE_RE = re.compile(r'^(>=|<=|>|<)(.*)$')
_DURATION_RE = re.compile(r'^\d+\s*[a-z]+$', re.IGNORECASE)
_COMPARE_OPS = {'>': '$gt', '>=': '$gte', '<': '$lt', '<=': '$lte'}
_NEGATED_OPS = {'$gt': '$lte', '$gte': '$lt', '$lt': '$gte', '$lte': '$gt'}
# Expression operators outside quotes mark the expression form. `<`/`>` only
# count after a field name (`cvss_score > 7`), not after a qualifier colon.
_EXPR_RE = re.compile(r'==|!=|~=|&&|\|\||[\w\]]\s*[<>]')
_DOTTED_RE = re.compile(r'^(not\s+)?[A-Za-z_]\w*(\.\w+)+$')


class QuerySyntaxError(ValueError):
	"""A search string that cannot be translated (the message says why)."""


def _scope(_type):
	"""Return (name, {field: type}, text fields) for a finding type, runners, or every finding type."""
	from secator.output_types import FINDING_TYPES, OUTPUT_TYPES
	if _type in RUNNER_TYPES:
		return 'runner', dict(RUNNER_FIELDS), TEXT_FIELDS['runner']
	if _type:
		cls = next((c for c in OUTPUT_TYPES if c.get_name() == _type), None)
		if cls is None:
			raise QuerySyntaxError(f'Unknown type "{_type}"')
		return _type, {**cls.field_types(), '_source': str}, TEXT_FIELDS.get(_type, [])
	types = {cls.get_name(): cls for cls in FINDING_TYPES}
	fields = {}
	for cls in FINDING_TYPES:
		for name, typ in cls.field_types().items():
			fields.setdefault(name, typ)
	fields['_source'] = str  # the tool that found it, on every finding
	fields.pop('type', None)  # `type:` is the finding type here (a record's own `type` needs type:record)
	text = list(dict.fromkeys(f for name in types for f in TEXT_FIELDS.get(name, [])))
	return '', fields, text


def _split(q):
	"""Split on whitespace, keeping double-quoted runs (also after `field:`) together."""
	tokens, cur, quoted = [], [], False
	for ch in q:
		if ch == '"':
			quoted = not quoted
		if ch.isspace() and not quoted:
			if cur:
				tokens.append(''.join(cur))
				cur = []
			continue
		cur.append(ch)
	if quoted:
		raise QuerySyntaxError(f'Unterminated quote in search: {q.strip()}')
	if cur:
		tokens.append(''.join(cur))
	return tokens


def _values(raw):
	"""Comma-separated values of a qualifier (commas inside quotes are kept)."""
	out, cur, quoted = [], [], False
	for ch in raw:
		if ch == '"':
			quoted = not quoted
			continue
		if ch == ',' and not quoted:
			out.append(''.join(cur))
			cur = []
			continue
		cur.append(ch)
	out.append(''.join(cur))
	return [v for v in out if v]


MAX_WILDCARDS = 3


def _prefix_regex(values):
	"""Case-insensitive regex anchored at the start: `*` is a wildcard, the rest is literal."""
	values = [re.sub(r'\*+', '*', v) for v in values]
	if any(v.count('*') > MAX_WILDCARDS for v in values):
		# Each `*` is a `.*`: many of them backtrack badly on Python's regex engine.
		raise QuerySyntaxError(f'At most {MAX_WILDCARDS} * per value')
	alts = ['.*'.join(re.escape(part) for part in v.rstrip('*').split('*')) for v in values]
	body = alts[0] if len(alts) == 1 else '(?:' + '|'.join(alts) + ')'
	return '(?i)^' + body


def _number(field, value):
	try:
		return int(value)
	except ValueError:
		try:
			return float(value)
		except ValueError:
			raise QuerySyntaxError(f'"{field}" is a number, got "{value}"') from None


def _date(field, value):
	"""An ISO date/time, or a duration back from now (`7d`, `2h`)."""
	if _DURATION_RE.match(value):
		from secator.utils import human_to_timedelta
		try:
			delta = human_to_timedelta(value.replace(' ', ''))
			if delta:
				return datetime.now(timezone.utc) - delta
		except (OverflowError, ValueError):
			raise QuerySyntaxError(f'"{field}" is out of range: "{value}"') from None
	try:
		dt = datetime.fromisoformat(value)
	except ValueError:
		raise QuerySyntaxError(f'"{field}" needs a date like 2026-11-01 or a duration like 7d, got "{value}"') from None
	return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _condition(field, typ, raw, negated):
	"""The {field: condition} clause of one qualifier on one field."""
	if raw and not raw.strip('*'):
		return _has(field, typ, negated)
	m = _COMPARE_RE.match(raw)
	if m:
		if typ not in (int, float, datetime):
			raise QuerySyntaxError(f'"{field}" cannot be compared with {m.group(1)}: only numbers and dates can')
		op = _COMPARE_OPS[m.group(1)]
		value = _date(field, m.group(2)) if typ is datetime else _number(field, m.group(2))
		return {field: {_NEGATED_OPS[op] if negated else op: value}}
	values = _values(raw)
	if not values:
		raise QuerySyntaxError(f'Missing value after "{field}:"')
	if typ in (int, float):
		nums = [_number(field, v) for v in values]
		cond = {'$in': nums} if len(nums) > 1 else nums[0]
	elif typ is bool:
		bools = {'true': True, 'yes': True, 'false': False, 'no': False}
		if len(values) > 1 or values[0].lower() not in bools:
			raise QuerySyntaxError(f'"{field}" is true or false, got "{raw}"')
		cond = bools[values[0].lower()]
	elif typ is datetime:
		raise QuerySyntaxError(f'"{field}" is a date: compare it, e.g. {field}:>=2026-11-01')
	else:
		regex = {'$regex': _prefix_regex(values)}
		# Like `!~=`: an excluded value also drops results without the field.
		return {field: _loose_neg(None, {'$not': regex}) if negated else regex}
	if negated:
		neg = {'$nin': cond['$in']} if isinstance(cond, dict) else {'$ne': cond}
		return {field: _loose_neg(None, neg)}
	return {field: cond}


def _has(field, typ, negated):
	"""Field is set: a non-empty string (or list element) for text, a truthy value otherwise."""
	if typ in (str, list):
		cond = {'$regex': '.'}
		return {field: {'$not': cond} if negated else cond}
	if negated:
		raise QuerySyntaxError(f'-has: is only supported on text fields, not "{field}"')
	return {field: dict(_TRUTHY)}


def _resolve(name, fields):
	"""Fields a qualifier name targets: itself, an alias, or a dotted path under a known field."""
	if name in fields:
		return [name]
	if name in ALIASES:
		hit = [f for f in ALIASES[name] if f in fields]
		if hit:
			return hit
	if '.' in name and name.split('.')[0] in fields:
		return [name]
	return None


def _any(clauses):
	return clauses[0] if len(clauses) == 1 else {'$or': clauses}


def _all(clauses):
	return clauses[0] if len(clauses) == 1 else {'$and': clauses}


def _special(name, raw, negated, scope_name, fields):
	if name == 'type':
		from secator.output_types import FINDING_TYPES
		known = [cls.get_name() for cls in FINDING_TYPES]
		values = _values(raw)
		if not values:
			raise QuerySyntaxError('Missing value after "type:"')
		for v in values:
			if v not in known:
				close = difflib.get_close_matches(v, known, n=1)
				raise QuerySyntaxError(f'Unknown type "{v}"' + (f'. Did you mean "{close[0]}"?' if close else ''))
		if negated:
			return {'_type': {'$nin': values}}
		return {'_type': values[0] if len(values) == 1 else {'$in': values}}
	if name == 'has':
		targets = _resolve(raw, fields)
		if not targets:
			raise _unknown(raw, scope_name, fields)
		return _all([_has(f, fields.get(f, str), negated) for f in targets]) if negated else \
			_any([_has(f, fields.get(f, str), negated) for f in targets])
	# after: / before: the finding's time (an epoch number), or a run's start time.
	when = _date(name, raw)
	op = '$gte' if name == 'after' else '$lt'
	if negated:
		op = _NEGATED_OPS[op]
	if scope_name == 'runner':
		return {'start_time': {op: when}}
	return {'_timestamp': {op: when.timestamp()}}


def _unknown(name, scope_name, fields):
	choices = list(fields) + list(ALIASES) + list(SPECIAL)
	close = difflib.get_close_matches(name, choices, n=1)
	where = f' for {scope_name}' if scope_name else ''
	return QuerySyntaxError(f'Unknown field "{name}"{where}' + (f'. Did you mean "{close[0]}"?' if close else ''))


def is_expression(q):
	"""True when `q` uses the expression form (operators, `type.field`, JSON) rather than search terms."""
	s = q.strip()
	if s.startswith('{') or _DOTTED_RE.match(s) or _has_in_op_outside_quotes(s):
		return True
	unquoted = re.sub(r'"[^"]*"|\'[^\']*\'', '', s)
	# `field:a>b` is a qualifier, not a comparison: leave qualifiers out of the operator check.
	if _EXPR_RE.search(' '.join(t for t in unquoted.split() if not _QUALIFIER_RE.match(t.lstrip('-')))):
		return True
	# `url or vulnerability`, `subdomain.verified and not url.alive`: word operators between
	# type names and dotted paths (plain words around and/or stay text).
	if re.search(r'\s(and|or)\s', unquoted, re.IGNORECASE):
		from secator.output_types import OUTPUT_TYPES
		types = {cls.get_name() for cls in OUTPUT_TYPES}
		operands = re.split(r'&&|\|\|', _normalize_logical_ops(s))
		return all(o.strip(' ()') in types or _DOTTED_RE.match(o.strip(' ()')) for o in operands)
	return False


def search_to_query(q, _type=None):
	"""Translate a query string into a driver-agnostic query dict.

	Args:
		q (str): search terms (see module doc) or an expression.
		_type (str | None): the finding type the query runs on, `runner` (or task/workflow/scan)
			for runners, or None for every finding type. It picks the fields that bare text is
			matched against and the fields a qualifier may name; it is NOT added to the query.

	Returns:
		dict: the query ({} for an empty string).

	Raises:
		QuerySyntaxError: the string cannot be translated (unknown field, bad value, ...).
	"""
	if not q or not q.strip():
		return {}
	if is_expression(q):
		try:
			return python_expr_to_mongo(q)
		except ValueError as e:
			raise QuerySyntaxError(str(e)) from None
	scope_name, fields, text_fields = _scope(_type)
	tokens = _split(q)
	# A lone finding type name keeps meaning "that type", as it always has.
	if len(tokens) == 1 and not _type and _is_type_name(tokens[0]):
		return {'_type': tokens[0]}
	clauses = []
	for tok in tokens:
		negated = len(tok) > 1 and tok.startswith('-')
		body = tok[1:] if negated else tok
		m = _QUALIFIER_RE.match(body)
		if m and not m.group(2).startswith('//'):
			name, raw = m.groups()
			if name in SPECIAL and not (name == 'type' and 'type' in fields):
				if not raw:
					raise QuerySyntaxError(f'Missing value after "{name}:"')
				clauses.append(_special(name, raw, negated, scope_name, fields))
				continue
			targets = _resolve(name, fields)
			if targets:
				if not raw:
					raise QuerySyntaxError(f'Missing value after "{name}:"')
				parts = [_condition(f, fields.get(f, str), raw, negated) for f in targets]
				clauses.append(_all(parts) if negated else _any(parts))
				continue
			if '.' not in name:
				raise _unknown(name, scope_name, fields)
			# `example.com:8080`: not a field, so plain text.
		text = body.replace('"', '')
		if not text:
			continue
		if not text_fields:
			raise QuerySyntaxError(f'Text is not searched on {scope_name} results: use field:value')
		regex = {'$regex': _prefix_regex([text])}
		if negated:
			clauses.append(_all([{f: {'$not': regex}} for f in text_fields]))
		else:
			clauses.append(_any([{f: regex} for f in text_fields]))
	return _all(clauses) if clauses else {}


def _is_type_name(token):
	from secator.output_types import OUTPUT_TYPES
	return token in {cls.get_name() for cls in OUTPUT_TYPES}
