import fcntl
import os
import re

from secator.config import CONFIG
from secator.output_types import Error, Warning
from secator.query.ast import substitute_ctx_constants
from secator.scope import as_scope_list, host_in_scope
from secator.utils import deduplicate, debug


def get_task_overrides(task_name, runner_type='task'):
	"""Return ``tasks.overrides.<task_name>`` (or ``workflows`` / ``scans``) as a plain dict (empty when unset).

	``CONFIG.tasks.overrides`` auto-vivifies missing keys to a truthy empty object, so it is
	normalized here before any lookup.
	"""
	overrides = getattr(CONFIG, f'{runner_type}s').overrides.get(task_name, {})
	if hasattr(overrides, 'toDict'):
		overrides = overrides.toDict()
	return overrides


def is_disabled(name, runner_type='task'):
	"""Whether config disables a task, workflow or scan (``<runner_type>s.overrides.<name>.disabled``).

	Args:
		name (str): Runner name; a variant suffix (``nmap/light``) is ignored.
		runner_type (str): 'task', 'workflow' or 'scan'.

	Returns:
		bool: True if disabled.
	"""
	return bool(get_task_overrides(str(name).split('/')[0], runner_type).get('disabled'))


def disabled_reason(name, runner_type='task'):
	"""The reason config gives for disabling a runner (``<runner_type>s.overrides.<name>.disabled_reason``), or None."""
	reason = get_task_overrides(str(name).split('/')[0], runner_type).get('disabled_reason')
	if isinstance(reason, (list, tuple)):  # an env value with commas is parsed as a list
		reason = ', '.join(str(r) for r in reason)
	return str(reason).strip() or None if reason else None


def disabled_message(runner_type='task', name=None):
	"""What a user, or the ai task, is told about a disabled task, workflow or scan: its configured reason, else a
	generic one."""
	return (disabled_reason(name, runner_type) if name else None) or (
		f'This {runner_type} was disabled for security or license reasons.')


def chunking_needed(count, sync, input_chunk_size, file_flag=None, is_chunk=False):
	"""Whether a task run on ``count`` targets is split into chunks.

	The single chunking rule, used by ``Command.needs_chunking`` / ``PythonRunner.needs_chunking``
	on a built runner and by ``would_chunk`` on a task class that is not built yet:

	- sync: several targets and no input-file flag (the command takes one target per run);
	- async: more targets than ``input_chunk_size`` (``-1`` or unset: never).

	A runner that is itself a chunk never chunks again.
	"""
	if is_chunk or count <= 1:
		return False
	if sync:
		return file_flag is None
	return bool(input_chunk_size) and input_chunk_size != -1 and count > input_chunk_size


def apply_task_overrides(target, task_name=None):
	"""Apply ``tasks.overrides.<task>.<attr>`` config overrides onto a task.

	The single mechanism for config-driven task attribute overrides. Shared by:

	- ``Command.__init__`` — applied to the task **instance** at runtime;
	- ``secator install tools`` — applied to the task **class** before
	  ``ToolInstaller.install`` reads ``install_cmd`` / ``install_version`` (the
	  installer never instantiates the task, which is why the runtime instance
	  loop alone never covered installs).

	``target`` may be a class or an instance; ``task_name`` defaults to its class
	name. Overrides are applied verbatim via ``setattr`` (no coercion) — exactly
	like every other override (``max_timeout``, ``profile``, ``input_chunk_size`` …).

	Args:
		target: The task class or instance to mutate.
		task_name (str, optional): Override lookup key; defaults to the class name.

	Returns:
		The same ``target`` (mutated), for convenience.
	"""
	name = task_name or (target.__name__ if isinstance(target, type) else target.__class__.__name__)
	for attr, value in get_task_overrides(name).items():
		setattr(target, attr, value)
	return target


def resolve_task_queue(task_cls, opts):
	"""Resolve the Celery queue (== task profile) for a task at dispatch time.

	A dynamic (callable) profile encodes the task author's per-run resource routing (e.g. katana
	headless -> extra_large) and always wins. A static profile is overridable via
	``tasks.overrides.<task>.profile`` so an operator can route a task to a dedicated queue (e.g.
	nmap -> a long-running pool via SECATOR_TASKS_OVERRIDES_NMAP_PROFILE) without code changes —
	while never being able to silently flatten a dynamic profile onto a single queue and send a
	heavy variant to a small pool.

	Args:
		task_cls (type): The task class (a Command subclass).
		opts (dict): Run options, passed to a dynamic profile callable.

	Returns:
		str: The queue name.
	"""
	if callable(task_cls.profile):
		return task_cls.profile(opts)
	override = get_task_overrides(task_cls.__name__).get('profile')
	return override if override else task_cls.profile


def _format_nested(template, data):
	"""Format a string template supporting nested dot notation like {extra_data.password}.

	Replaces {key} and {key.subkey} tokens by traversing nested dicts.
	Missing or non-traversable keys resolve to empty string.
	"""
	def replace_token(match):
		key = match.group(1)
		keys = key.split('.')
		value = data
		for k in keys:
			if isinstance(value, dict):
				value = value.get(k)
			else:
				value = None
			if value is None:
				break
		return str(value) if value is not None else ''
	return re.sub(r'\{([\w.]+)\}', replace_token, template)


def run_extractors(results, opts, inputs=None, ctx=None, dry_run=False):
	"""Run extractors and merge extracted values with option dict.

	Args:
		results (list): List of results.
		opts (dict): Options.
		inputs (list): Original inputs.
		ctx (dict): Context.
		dry_run (bool): Dry run.

	Returns:
		tuple: inputs, options, messages (Error/Warning items to surface).
	"""
	if inputs is None:
		inputs = []
	if ctx is None:
		ctx = {}
	if 'parent_scope' not in ctx:
		ctx['parent_scope'] = opts.get('parent_scope')
	if 'node_chain_start' not in ctx:
		ctx['node_chain_start'] = opts.get('node_chain_start', False)
	parent_scope = ctx.get('parent_scope')
	extractors = {k: v for k, v in opts.items() if k.endswith('_')}
	if dry_run:
		input_extractors = {k: v for k, v in extractors.items() if k.rstrip('_') == 'targets'}
		opts_extractors = {k: v for k, v in extractors.items() if k.rstrip('_') != 'targets'}
		if input_extractors:
			dry_inputs = [" && ".join([fmt_extractor(v) for k, val in input_extractors.items() for v in val])]
		else:
			dry_inputs = inputs
		if opts_extractors:
			dry_opts = {k.rstrip('_'): [" && ".join([fmt_extractor(v) for v in val])] for k, val in opts_extractors.items()}
		else:
			dry_opts = {}
		inputs = dry_inputs
		opts.update(dry_opts)
		return inputs, opts, []

	messages = []
	computed_inputs = []
	input_extractors = False
	computed_opts = {}

	for key, val in extractors.items():
		key = key.rstrip('_')
		ctx['key'] = key
		values, err = extract_from_results(results, val, ctx=ctx)
		messages.extend(err)
		if key == 'targets':
			input_extractors = True
			targets = deduplicate(values)
			computed_inputs.extend(targets)
		else:
			computed_opt = deduplicate(values)
			if computed_opt:
				computed_opts[key] = computed_opt
				opts[key] = computed_opts[key]
	if input_extractors:
		debug('computed_inputs', obj=computed_inputs, sub='extractors')
		inputs = computed_inputs
	elif parent_scope and not opts.get('chunk'):
		# Scoped target fallback: query scope-tagged Targets via the same engine (backend
		# does the filtering) instead of scanning the full in-memory fan-in.
		scoped_targets = process_extractor(results, {'type': 'target', 'field': 'name'}, ctx=ctx)
		combined = deduplicate(scoped_targets)
		if combined:
			debug('using scope-tagged targets as inputs', obj=combined, sub='extractors')
			inputs = combined
	# Enforce a generic target-scope allow/deny list on the resolved inputs. This is the
	# single fan-in choke point every runner's inputs flow through (user-supplied AND
	# dynamically discovered, e.g. subdomain_recon -> host_recon), so filtering here drops
	# out-of-scope discovered targets before any downstream task acts on them. The API derives
	# in_scope/out_of_scope from the run's authorized scope (mandate) and passes them as plain
	# run-options; core stays authorization-agnostic. See secator/scope.py.
	in_scope = as_scope_list(opts.get('in_scope'))
	out_of_scope = as_scope_list(opts.get('out_of_scope'))
	if inputs and (in_scope or out_of_scope):
		kept = [t for t in inputs if host_in_scope(t, in_scope, out_of_scope)]
		dropped = [t for t in inputs if t not in kept]
		if dropped:
			debug(f'dropped {len(dropped)} out-of-scope target(s): {dropped}', sub='scope')
			shown = ', '.join(dropped[:10]) + (f' (+{len(dropped) - 10} more)' if len(dropped) > 10 else '')
			messages.append(Warning(message=f'Dropped {len(dropped)} out-of-scope target(s): {shown}'))
		inputs = kept
	if computed_opts:
		debug('computed_opts', obj=computed_opts, sub='extractors')
	return inputs, opts, messages


def fmt_extractor(extractor):
	"""Format extractor.

	Args:
		extractor (dict / str): extractor definition.

	Returns:
		str: formatted extractor.
	"""
	parsed_extractor = parse_extractor(extractor)
	if not parsed_extractor:
		return '<DYNAMIC[INVALID_EXTRACTOR]>'
	_type, _field, _condition, _group_by = parsed_extractor
	s = f'{_type}.{_field}'
	if _condition:
		_condition = _condition.replace("'", '').replace('"', '')
		s = f'{s} if {_condition}'
	if _group_by:
		s = f'{s} group_by {_group_by}'
	return f'<DYNAMIC({s})>'


def extract_from_results(results, extractors, ctx=None):
	"""Extract sub extractors from list of results dict.

	Args:
		results (list): List of dict.
		extractors (list): List of extractors to extract from.
		ctx (dict, optional): Context.

	Returns:
		tuple: List of extracted results (flat), list of errors.
	"""
	if ctx is None:
		ctx = {}
	all_results = []
	errors = []
	key = ctx.get('key', 'unknown')
	ancestor_id = ctx.get('ancestor_id', None)
	if not isinstance(extractors, list):
		extractors = [extractors]
	for extractor in extractors:
		try:
			extractor_results = process_extractor(results, extractor, ctx=ctx)
			msg = f'extracted [bold]{len(extractor_results)}[/] / [bold]{len(results)}[/] for key [bold]{key}[/] with extractor [bold]{fmt_extractor(extractor)}[/]'  # noqa: E501
			if ancestor_id:
				msg = f'{msg} ([bold]ancestor_id[/]: {ancestor_id})'
			debug(msg, sub='extractors')
			all_results.extend(extractor_results)
		except Exception as e:
			error = Error.from_exception(e)
			errors.append(error)
	if key == 'targets':
		ctx['targets'] = all_results
	return all_results, errors


def parse_extractor(extractor):
	"""Parse extractor.

	Args:
		extractor (dict / str): extractor definition.

	Returns:
		tuple|None: type, field, condition, group_by or None if invalid.
	"""
	# Parse extractor, it can be a dict or a string (shortcut)
	if isinstance(extractor, dict):
		_type = extractor['type']
		_field = extractor.get('field')
		_condition = extractor.get('condition')
		_group_by = extractor.get('group_by')
	else:
		parts = tuple(extractor.split('.'))
		if len(parts) == 2:
			_type = parts[0]
			_field = parts[1]
			_condition = None
			_group_by = None
		else:
			return None
	return _type, _field, _condition, _group_by


def run_scope_query(ctx):
	"""Bound a query to the current run via the top-most present ancestry id (scan > workflow >
	task). Each store driver mints its {type}_id at on_init (native format) and stamps it into
	context, so descendants inherit it and findings carry it — uniform across all drivers, local
	json included. Without it, store backends leak across runs in a shared workspace."""
	for level in ('scan', 'workflow', 'task'):
		rid = ctx.get(f'{level}_id')
		if rid:
			return {f'_context.{level}_id': str(rid)}
	return {}


def build_extractor_query(extractor, ctx):
	"""Translate an extractor (type + condition) into a Mongo-style query dict, or None when a
	constant gate makes it yield nothing."""
	from secator.query.utils import python_expr_to_mongo
	parsed = parse_extractor(extractor)
	if not parsed:
		return None
	_type, _field, _condition, _group_by = parsed
	query = {'_type': _type}
	residual = substitute_ctx_constants(_condition, ctx)
	if residual is None:
		return None
	if residual:
		# python_expr_to_mongo treats `item.` as neutral (no _type), so force the extractor's
		# declared type afterwards — it is authoritative over any prefix in the condition.
		query.update(python_expr_to_mongo(residual))
		query['_type'] = _type
	query.update(run_scope_query(ctx))
	# Additional narrowing the old per-item eval applied within the run.
	parent_scope = ctx.get('parent_scope')
	ancestor_id = ctx.get('ancestor_id')
	# `scope_producer` marks the mark_runner_started pass that RESOLVES a workflow's own
	# targets_ in order to emit the scope-tagged Targets (see secator/celery.py). That pass must
	# query the UPSTREAM targets — filtering by `parent_scope` here would look for the very scope
	# it is about to create, always yield nothing, and leave every task in the workflow with no
	# inputs (freelabz/secator#1328). Consumers (task extractors) still filter by the scope.
	if _type == 'target' and parent_scope and not ctx.get('scope_producer', False):
		query['_context.scope'] = parent_scope
	elif ancestor_id and not ctx.get('node_chain_start', False):
		query['_context.ancestor_id'] = str(ancestor_id)
	return query


def process_extractor(results, extractor, ctx=None):
	"""Process an extractor against the run's store.

	Streams the matched findings from the store — the fan-in is never materialized (peak memory is
	O(extracted), not O(N findings)) — and returns either the raw findings or, when the extractor
	declares a ``field``, the formatted (and optionally grouped) field values.

	Args:
		results (list): legacy positional kept for call-site compatibility; findings live in the
			store now, so it is only returned verbatim when the extractor can't be parsed.
		extractor (dict / str): extractor definition.
		ctx (dict): run context (drivers, workspace, report_dir, run-scope ids).

	Returns:
		list: extracted results (findings, or formatted field values).
	"""
	if ctx is None:
		ctx = {}
	key = ctx.get('key')
	parsed_extractor = parse_extractor(extractor)
	if not parsed_extractor:
		return results
	_type, _field, _condition, _group_by = parsed_extractor

	query = build_extractor_query(extractor, ctx)
	if query is None:
		return []

	from secator.query import QueryEngine
	engine = QueryEngine(ctx.get('workspace_id'), context={
		'drivers': ctx.get('drivers', []),
		'workspace_name': ctx.get('workspace_name'),
		'report_dir': ctx.get('report_dir'),
	})

	def _matched():
		# Stream the store cursor one finding at a time — DB backends push the filter down, the local
		# backend reads the run's report.json/ndjson; findings come back as raw dicts.
		for batch in engine.iterate(query):
			for item in batch:
				yield item

	if not _field:
		results = list(_matched())
		debug(f'extracted {len(results)} results (key: {key}) via query {query}', sub='extractor')
		return results

	already_formatted = '{' in _field and '}' in _field
	_field = '{' + _field + '}' if not already_formatted else _field
	if _group_by:
		already_formatted_gb = '{' in _group_by and '}' in _group_by
		_group_by = '{' + _group_by + '}' if not already_formatted_gb else _group_by
		groups = {}
		for item in _matched():
			group_key = _format_nested(_group_by, item)
			value = _format_nested(_field, item)
			if not group_key or not value:
				continue
			prefix = value.split('~')[0] if '~' in value else value
			if not prefix:
				continue
			bucket = groups.setdefault(group_key, [])
			if prefix not in bucket:
				bucket.append(prefix)
		results = [','.join(hosts) + '~' + group_key for group_key, hosts in groups.items()]
	else:
		results = [v for v in (_format_nested(_field, item) for item in _matched()) if v]
	debug(f'extracted {len(results)} results (key: {key}) via query {query}', sub='extractor')
	return results


def get_task_folder_id(path):
	"""Atomically claim the next integer folder id under `path`.

	Was: ``scandir(path)`` + ``max()+1`` on every call — O(folders), i.e. O(N^2) across a
	chunked run of N tasks (each new task rescans every prior task's folder), and RACY under
	the gevent worker: 100 concurrent chunks all read the same ``max+1`` and then
	``mkdir(exist_ok=True)`` the SAME folder, clobbering each other's ``report.json``.

	Now: a ``.next_id`` counter file guarded by an exclusive ``flock``, seeded once from the
	existing integer folders (back-compat with runs created before this change). O(1) per call
	and safe across greenlets AND processes (server prefork workers share the reports volume).

	ponytail: flock briefly blocks the gevent hub, but the critical section is a few-byte
	read/write (microseconds); move the counter to the broker/DB only if it ever shows in a profile.
	"""
	os.makedirs(path, exist_ok=True)
	counter = os.path.join(path, '.next_id')
	fd = os.open(counter, os.O_RDWR | os.O_CREAT, 0o644)
	try:
		fcntl.flock(fd, fcntl.LOCK_EX)
		raw = os.read(fd, 32).decode().strip()
		if raw.isdigit():
			nxt = int(raw)
		else:
			# One-time seed from existing integer-named folders (folders predating .next_id).
			existing = [int(f.name) for f in os.scandir(path) if f.is_dir() and f.name.isdigit()]
			nxt = (max(existing) + 1) if existing else 0
		os.lseek(fd, 0, os.SEEK_SET)
		os.ftruncate(fd, 0)
		os.write(fd, str(nxt + 1).encode())
		return nxt
	finally:
		fcntl.flock(fd, fcntl.LOCK_UN)
		os.close(fd)
