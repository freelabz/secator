import gc
import json
import logging
import os
import sys
import textwrap
import uuid

from datetime import datetime, timezone
from pathlib import Path
from time import time

from dotmap import DotMap
from rich.errors import MarkupError as RichMarkupError
import humanize
from celery.result import allow_join_result

from secator.definitions import ADDONS_ENABLED, PATH, STATE_COLORS, STRING
from secator.celery_utils import CeleryData
from secator.config import CONFIG
from secator.output_types import (
	FINDING_TYPES, OutputType, Progress, Info, Warning, Error, Target, State, is_output_type,
)
from secator.report import Report
from secator.rich import console, console_stdout, live_is_active
from secator.runners._helpers import disabled_message, get_task_folder_id, is_disabled, run_extractors
from secator.runners._pipeline import STOP_GRACE, Pipeline, ask
from secator.scope import as_scope_list, host_in_scope
from secator.query import QueryEngine
from secator.query._stream import StreamView
from secator.utils import debug, import_dynamic, should_update, autodetect_type, get_workspace_folder_name
from secator.tree import build_runner_tree, prune_runner_tree
from secator.loader import get_configs_by_type, get_hook_driver, get_hook_phase, hook_sort_key


logger = logging.getLogger(__name__)

HOOKS = [
	'before_init',
	'on_build',
	'on_init',
	'on_start',
	'on_end',
	'on_run_end',
	'on_item_pre_convert',
	'on_item',
	'on_items',
	'on_item_update',
	'on_duplicate',
	'on_interval',
]

VALIDATORS = ['validate_input', 'validate_item']

# Placeholder substituted for option values flagged ``sensitive: True`` in any
# serialized/printed runner state (see Runner.sensitive_opt_names).
REDACTED_OPT_VALUE = '[REDACTED]'


def format_runner_name(runner):
	"""Format runner name."""
	colors = {
		'task': 'bold gold3',
		'workflow': 'bold dark_orange3',
		'scan': 'bold red',
	}
	return f'[{colors[runner.config.type]}]{runner.unique_name}[/]'


class Runner:
	"""Runner class.

	Args:
		config (secator.config.TemplateLoader): Runner config.
		inputs (List[str]): List of inputs to run task on.
		results (List[OutputType]): List of results to re-use.
		run_opts (dict[str]): Run options.
		hooks (dict[str, List[Callable]]): User hooks to register.
		validators (dict): User validators to register.
		context (dict): Runner context.

	Yields:
		OutputType: Output types.
	"""

	# Input field (mostly for tests and CLI)
	input_types = []

	# Whether the runner's inputs are real targets that should be persisted as
	# Target findings. True for every real task; the built-in `command` task sets
	# this False because its "inputs" are raw shell commands, not targets (else
	# they pollute the workspace target list).
	enable_targets = True

	# Output types
	output_types = []

	# Default inputs
	default_inputs = None

	# Default exporters
	default_exporters = []

	# Profiles
	profiles = []

	# Run hooks
	enable_hooks = True

	# Run validators
	enable_validators = True

	# On stop, end the yielder at its next item. Off when the yielder ends on its own once stopped
	# (a command whose process is killed, a Celery poll), so its last items are still read.
	stops_at_next_item = False

	# Run duplicate check
	enable_duplicate_check = True

	# Opt-in: tasks that flood out-of-scope findings set this True to drop them in add_result.
	output_scope_filter = False

	# Worker-loss redeliveries allowed before a task run by run_command is abandoned (-1: no cap).
	max_retries = CONFIG.celery.task_max_retries

	def __init__(self, config, inputs=[], results=[], run_opts={}, hooks={}, validators={}, context={}):
		# Runner config
		self.serialize_config = run_opts.get('serialize_config', True)
		# _process_config fails fast (clear ValueError) on an empty/missing template, so by
		# here self.config.name is a valid non-empty string regardless of any run_opts override.
		self.config = self._process_config(config)
		self.name = run_opts.get('name', self.config.name)
		self.description = run_opts.get('description', self.config.description or '')
		self.workspace_name = context.get('workspace_name', CONFIG.workspaces.current or 'default')
		self.run_opts = run_opts.copy()
		self.sync = run_opts.get('sync', True)
		self.context = context
		# Output-side scope guard state (see _out_of_scope); read from run_opts at check time.
		self._scope_raw = None
		self._scope_in = []
		self._scope_out = []
		self._scope_dropped = 0
		# Mint the run-scope {type}_id before any add_result so every finding carries the scope key.
		key = f'{self.config.type}_id'
		if not self.context.get(key):
			self.context[key] = str(uuid.uuid4())
		# workspace_id defaults to workspace_name (store folder / query scope)
		if not self.context.get('workspace_id'):
			self.context['workspace_id'] = self.workspace_name

		# Runner state
		self.uuids = set()
		self.results_count = 0
		self.threads = []
		self.hooks_ran = set()
		self.output = ''
		self.started = False
		self.done = False
		self._final_errors = None  # memoized aggregator errors (composite/chunked-parent store read)
		self._own_errors = []          # in-memory mirror of this leaf runner's own emitted errors
		self._own_findings_count = 0   # in-memory count of this leaf runner's own emitted findings
		self.start_time = datetime.fromtimestamp(time(), timezone.utc)
		self.end_time = None
		self.last_updated_db = None
		self.last_updated_celery = None
		self.last_updated_progress = None
		self.progress = 0
		self.celery_result = None
		self.celery_ids_map = {}
		self.revoked = False
		self.skipped = False
		self.results_buffer = []
		self._pipeline = None  # the threads of the run, while __iter__ runs it
		self._hooks = hooks

		# Runner process options
		self.no_poll = self.run_opts.get('no_poll', False)
		self.no_live_updates = self.run_opts.get('no_live_updates', False)
		self.no_process = not self.run_opts.get('process', True)
		self.piped_input = self.run_opts.get('piped_input', False)
		self.piped_output = self.run_opts.get('piped_output', False)
		self.dry_run = self.run_opts.get('dry_run', False)
		self.has_parent = self.run_opts.get('has_parent', False)
		self.has_children = self.run_opts.get('has_children', False)
		self.caller = self.run_opts.get('caller', None)
		self.quiet = self.run_opts.get('quiet', False)
		self._reports_folder = self.run_opts.get('reports_folder', None)
		self.raise_on_error = self.run_opts.get('raise_on_error', False)

		# Runner toggles
		self.enable_duplicate_check = self.run_opts.get('enable_duplicate_check', self.enable_duplicate_check)
		self.enable_profiles = self.run_opts.get('enable_profiles', True)
		self.enable_reports = self.run_opts.get('enable_reports', not self.sync) and not self.dry_run and not self.no_process and not self.no_poll  # noqa: E501
		self.enable_hooks = self.run_opts.get('enable_hooks', True) and not self.dry_run and not self.no_process  # noqa: E501

		# Runner print opts
		self.print_item = self.run_opts.get('print_item', False) and not self.dry_run
		self.print_line = self.run_opts.get('print_line', False) and not self.quiet
		self.print_remote_info = self.run_opts.get('print_remote_info', False) and not self.piped_input and not self.piped_output  # noqa: E501
		self.print_start = self.run_opts.get('print_start', False) and not self.dry_run  # noqa: E501
		self.print_end = self.run_opts.get('print_end', False) and not self.dry_run  # noqa: E501
		self.print_target = self.run_opts.get('print_target', False) and not self.dry_run and not self.has_parent
		self.print_json = self.run_opts.get('print_json', False)
		self.print_raw = self.run_opts.get('print_raw', False) or (self.piped_output and not self.print_json)
		self.print_fmt = self.run_opts.get('fmt', '')
		self.print_stat = self.run_opts.get('print_stat', False)
		self.print_profiles = self.run_opts.get('print_profiles', False)
		self.print_reports_message = self.run_opts.get('print_reports_message', True)

		# Chunks
		self.chunk = self.run_opts.get('chunk', None)
		self.chunk_count = self.run_opts.get('chunk_count', None)
		self.unique_name = self.name.replace('/', '_')
		self.unique_name = f'{self.unique_name}_{self.chunk}' if self.chunk else self.unique_name

		# Opt aliases
		self.opt_aliases = []
		if self.config.node_id:
			self.opt_aliases.append(self.config.node_id.replace('.', '_'))
		if self.config.node_name:
			self.opt_aliases.append(self.config.node_name)
		self.opt_aliases.append(self.unique_name)

		# Begin initialization
		self.debug(f'begin initialization of {self.unique_name}', sub='init')

		# Hooks
		self.resolved_hooks = {name: [] for name in HOOKS + getattr(self, 'hooks', [])}
		self.debug('registering hooks', obj=list(self.resolved_hooks.keys()), sub='init')
		self.register_hooks(hooks)
		self._apply_context_drivers()

		# Validators
		self.resolved_validators = {name: [] for name in VALIDATORS + getattr(self, 'validators', [])}
		self.debug('registering validators', obj={'validators': list(self.resolved_validators.keys())}, sub='init')
		self.resolved_validators['validate_input'].append(self._validate_inputs)
		self.register_validators(validators)

		# Add prior results to runner results
		self.debug(f'adding {len(results)} prior results to runner', sub='init')
		for result in results:
			self.add_result(result, print=False, output=False, hooks=False, queue=not self.has_parent)

		# Determine inputs
		self.debug(f'resolving inputs with {len(self.dynamic_opts)} dynamic opts', obj=self.dynamic_opts, sub='init')
		self.inputs = [inputs] if not isinstance(inputs, list) else inputs
		self.inputs = list(dict.fromkeys(self.inputs))
		if self.caller != 'Task' and self.enable_targets:
			targets = [Target(name=target) for target in self.inputs]
			for target in targets:
				self.add_result(target, print=False, output=False)

		# Run extractors on results
		self._run_extractors()
		self._merge_opts_defaults()
		self.debug(f'inputs ({len(self.inputs)})', obj=self.inputs, sub='init')
		self.debug(f'run opts ({len(self.resolved_opts)})', obj=self.resolved_opts, sub='init')
		self.debug(f'print opts ({len(self.resolved_print_opts)})', obj=self.resolved_print_opts, sub='init')

		# Load profiles
		profiles_str = run_opts.get('profiles') or []
		self.debug('resolving profiles', obj={'profiles': profiles_str}, sub='init')
		self.profiles = self.resolve_profiles(profiles_str)

		# Determine exporters
		exporters_str = self.run_opts.get('output') or self.default_exporters
		self.debug('resolving exporters', obj={'exporters': exporters_str}, sub='init')
		self.exporters = self.resolve_exporters(exporters_str)

		# Profiler
		self.enable_pyinstrument = self.run_opts.get('enable_pyinstrument', False) and ADDONS_ENABLED['trace']
		if self.enable_pyinstrument:
			self.debug('enabling profiler', sub='init')
			from pyinstrument import Profiler

			self.profiler = Profiler(async_mode=False, interval=0.0001)
			try:
				self.profiler.start()
			except RuntimeError:
				self.enable_pyinstrument = False
				pass

		# Input post-process
		self.run_hooks('before_init', sub='init')

		# Check if input is valid
		self.inputs_valid = self.run_validators('validate_input', self.inputs, sub='init')

		# Print targets
		if self.print_target:
			targets = [Target(name=t) for t in self.inputs]
			pluralize = 'targets' if len(targets) > 1 else 'target'
			self._print(Info(message=f'Loaded {len(targets)} {pluralize} for {format_runner_name(self)}'), rich=True)
			for target in targets[:10]:
				self._print(f'      {repr(target)}', rich=True)
			if len(targets) > 10:
				self._print(f'      and {len(targets) - 10} more...', rich=True)

		# Run hooks
		self.run_hooks('on_init', sub='init')

	def _process_config(self, config):
		"""Process the configuration in different formats (dict, TemplateLoader, DotMap).

		Args:
			config (dict): The configuration to process.

		Returns:
			DotMap: The processed configuration.
		"""
		from secator.loader import TemplateLoader

		orig_type = type(config).__name__
		if isinstance(config, TemplateLoader):
			config = DotMap(config.toDict(serialize=self.serialize_config))
		elif isinstance(config, dict):
			config = DotMap(config)
		elif isinstance(config, DotMap):
			pass
		else:
			raise TypeError(f'Invalid configuration type: {type(config)}')
		# A missing template (e.g. TemplateLoader(name='workflows/does_not_exist')) loads as an
		# EMPTY DotMap, so `config.name` is a DotMap, not a string — and `self.name.replace(...)`
		# later would fail with the opaque `'TemplateLoader' object is not callable` ~80 lines in.
		# Fail fast with a clear message, validated on the CONFIG itself so a run_opts `name`
		# override can't mask a missing template (#1421).
		if not isinstance(config.name, str) or not config.name:
			raise ValueError(
				f'Runner template is empty or not found (no string `name`). The template likely '
				f'does not exist. Got config of type {orig_type}.')
		return config

	@property
	def sensitive_opt_names(self):
		"""Names of options flagged ``sensitive: True`` in their definition.

		Sensitive option values are redacted from any serialized/printed runner state
		(``toDict()``, debug echoes, the built command string) so a user-supplied secret
		(e.g. a BYO addon API key) never lands in the Mongo runner doc, the API response,
		``--driver api`` egress, or logs. The value still travels in-flight to the worker.

		Sources, unioned:
		- a direct task instance's own ``opts``/``meta_opts`` (Command / PythonRunner),
		- the task classes referenced by this runner's config tree (Task / Workflow / Scan,
		  which carry no ``opts`` of their own).
		"""
		from secator.loader import discover_tasks
		from secator.tree import build_runner_tree, get_flat_node_list
		names = set()

		def collect(holder):
			for attr in ('opts', 'meta_opts'):
				confs = getattr(holder, attr, None)
				if isinstance(confs, dict):
					names.update(k for k, v in confs.items() if isinstance(v, dict) and v.get('sensitive'))

		collect(self)  # a direct Command / PythonRunner instance carries its own opts
		task_classes = {cls.__name__: cls for cls in discover_tasks()}
		for node in get_flat_node_list(build_runner_tree(self.config)):
			cls = task_classes.get(node.name.split('/')[0]) if node.type == 'task' else None
			if cls:
				collect(cls)
		return names

	@property
	def resolved_opts(self):
		opts = {k: v for k, v in self.run_opts.items() if v is not None and not k.startswith('print_') and not k.endswith('_') and k != 'env'}  # noqa: E501
		sensitive = self.sensitive_opt_names
		if sensitive:
			opts = {k: (REDACTED_OPT_VALUE if (k in sensitive and v) else v) for k, v in opts.items()}
		return opts

	@property
	def resolved_print_opts(self):
		return {k: v for k, v in self.__dict__.items() if k.startswith('print_') if v}

	@property
	def dynamic_opts(self):
		return {k: v for k, v in self.run_opts.items() if k.endswith('_')}

	@property
	def fqn(self):
		"""Fully qualified name. Uses node_id when inside a workflow/scan to avoid conflicts."""
		if self.config.node_id:
			base = self.config.node_id.replace('.', '_').replace('/', '_')
		else:
			base = self.name.replace('/', '_')
		return f'{base}_{self.chunk}' if self.chunk else base

	@property
	def elapsed(self):
		if self.done:
			return self.end_time - self.start_time
		return datetime.fromtimestamp(time(), timezone.utc) - self.start_time

	@property
	def elapsed_human(self):
		return humanize.naturaldelta(self.elapsed)

	def _view(self, _type=None):
		"""Return a StreamView of this runner's own results, scoped by its {type}_id and optionally
		filtered to one or more output types. Backs every result property (results, findings, etc.)."""
		names = None if _type is None else (_type if isinstance(_type, list) else [_type])
		context = {**self.context, 'workspace_name': self.workspace_name}
		# Hot path: scope to this runner's own report.json (fan-in already re-tags every descendant finding
		# under its {type}_id); scanning the whole workspace per-access blocked the gevent hub (~100x slower).
		# `report show` / cross-run aggregation keeps the full scan (no report_dir hint).
		context['report_dir'] = str(self.reports_folder)
		engine = QueryEngine(self.context.get('workspace_id'), context=context)
		query = {f'_context.{self.config.type}_id': self.context.get(f'{self.config.type}_id')}
		if names is not None:
			query['_type'] = {'$in': names} if isinstance(_type, list) else _type
		return StreamView(engine, query)

	@property
	def results(self):
		return self._view()

	@property
	def targets(self):
		return self._view('target')

	@property
	def infos(self):
		return self._view('info')

	@property
	def warnings(self):
		return self._view('warning')

	@property
	def findings(self):
		return self._view([t.get_name() for t in FINDING_TYPES])

	@property
	def findings_count(self):
		# Leaf emitter: own findings count is mirrored in memory (no store read). Aggregators
		# (workflow / scan / chunked-parent) count their subtree from the store view.
		if self._is_leaf_emitter:
			return self._own_findings_count
		return len(self.findings)

	def _is_own_source(self, source):
		"""Return True when *source* was generated by this runner or one of its chunks.

		Accepts exact match (e.g. "nmap") and numeric chunk suffixes (e.g. "nmap_1",
		"nmap_2") while correctly rejecting same-prefix siblings like "nmap_light".
		"""
		if source == self.unique_name:
			return True
		prefix = self.unique_name + '_'
		return source.startswith(prefix) and source[len(prefix) :].isdigit()

	def _owns_error(self, r):
		"""Whether Error *r* was produced within this runner's own subtree.

		- task: only errors from its own source (incl. its chunks).
		- workflow: only its own subtree's errors (its tasks carry
		  ``_context['ancestor_id'] == <workflow config name>``; a workflow-level error carries
		  the workflow's own ``_source``) — so a later workflow in a scan doesn't inherit an
		  earlier sibling's Error and wrongly report FAILURE.
		- scan / other composite: aggregate every descendant error (no siblings above).
		"""
		if self.config.type == 'task':
			return self._is_own_source(r._source)
		if self.config.type == 'workflow':
			return r._context.get('ancestor_id') == self.config.name or self._is_own_source(r._source)
		return True

	@property
	def _is_leaf_emitter(self):
		"""True when this runner emits its OWN findings by running a tool — a task or a chunk. Such a
		runner's metadata is mirrored in memory. Aggregators (workflow/scan, or a chunked-parent task
		whose findings come from its chunks) have `has_children`/composite type and read the store."""
		return self.config.type == 'task' and not self.has_children

	@property
	def errors(self):
		# All error accessors (self_errors, errors_count, status) root here.
		# Leaf emitter: serve own errors from the in-memory mirror — zero store reads. Aggregators
		# (workflow/scan/chunked-parent) read their subtree's errors from the store, memoized once
		# done (errors can't change).
		if self._is_leaf_emitter:
			return list(self._own_errors)
		if self._final_errors is not None:
			return self._final_errors
		errs = [r for r in self._view('error') if self._owns_error(r)]
		if self.done:
			self._final_errors = errs
		return errs

	@property
	def self_results(self):
		return [r for r in self.results if self._is_own_source(r._source)]

	@property
	def self_targets(self):
		# Own targets are the runner's authoritative in-memory inputs (whether from the CLI or fed by
		# a fan-in) — no store query. The fan-in-produced `targets` for the NEXT task stays a store read.
		return [Target(name=t, _source=self.unique_name) for t in self.inputs]

	@property
	def self_findings(self):
		return [r for r in self.findings if self._is_own_source(r._source)]

	@property
	def self_errors(self):
		return self.errors

	@property
	def self_findings_count(self):
		# A task's subtree IS its own source, so its own count == findings_count (leaf: in-memory
		# mirror; chunked-parent: store). A composite filters its subtree view by own source.
		if self.config.type == 'task':
			return self.findings_count
		return len(self.self_findings)

	@property
	def errors_count(self):
		"""Number of this runner's OWN errors — ONE store read of just the error records (few),
		then the `_owns_error` filter. A pure {type}_id-scoped COUNT would over-report: a sibling's
		FORWARDED error shares this run's scope but carries a foreign `ancestor_id`, so ownership
		must be inspected per-record (can't be a bare count). `status` only needs the >0 check."""
		return len(self.self_errors)

	def _status(self, errors_count=None):
		"""Runner status. Pass a pre-computed `errors_count` (e.g. from a batched read) to avoid
		a second store round-trip; otherwise a count query runs only when the run is done."""
		if not self.started:
			return 'PENDING'
		if self.revoked:
			return 'REVOKED'
		if self.skipped:
			return 'SKIPPED'
		if not self.done:
			return 'RUNNING'
		if errors_count is None:
			errors_count = self.errors_count
		return 'FAILURE' if errors_count > 0 else 'SUCCESS'

	@property
	def status(self):
		# Recomputed each access — cheap now that a leaf's errors_count is an in-memory mirror and an
		# aggregator's is a memoized store read (self._final_errors). Not memoized itself, so a late
		# add_result(Error) is reflected immediately.
		return self._status()

	@property
	def celery_state(self):
		# ONE store read for the whole subtree, then derive state/results/count in memory (was 3
		# independent _view reads re-parsing the same report.json). Rebuilt fresh on every polling
		# tick, so it stays live — this de-dups within a single snapshot, it does not cache across.
		view = list(self._view())
		own_results = [r for r in view if self._is_own_source(r._source)]
		# Ownership must be inspected (not a bare scope count) — see errors_count.
		errors_count = sum(1 for r in view if getattr(r, '_type', None) == 'error' and self._owns_error(r))
		finding_names = {t.get_name() for t in FINDING_TYPES}
		if self.config.type == 'task':
			count = sum(1 for r in view if getattr(r, '_type', None) in finding_names)
		else:
			count = sum(1 for r in view if getattr(r, '_type', None) in finding_names and self._is_own_source(r._source))  # noqa: E501
		return {
			'name': self.config.name,
			'full_name': self.unique_name,
			'state': self._status(errors_count),
			'progress': self.progress,
			'results': own_results,
			'chunk': self.chunk,
			'chunk_count': self.chunk_count,
			'chunk_info': f'{self.chunk}/{self.chunk_count}' if self.chunk and self.chunk_count else '',
			'celery_id': self.context['celery_id'],
			'count': count,
			'descr': self.description,
		}

	@property
	def reports_folder(self):
		if self._reports_folder and Path(self._reports_folder).exists():
			return self._reports_folder
		workspace_folder = get_workspace_folder_name(self.workspace_name)
		_base = f'{CONFIG.dirs.reports}/{workspace_folder}/{self.config.type}s'
		_id = get_task_folder_id(_base)
		path = Path(f'{_base}/{_id}')
		path_inputs = path / '.inputs'
		path_outputs = path / '.outputs'
		if not path.exists():
			self.debug(f'creating reports folder {path}', sub='start')
			path.mkdir(parents=True, exist_ok=True)
			path_inputs.mkdir(exist_ok=True)
			path_outputs.mkdir(exist_ok=True)
		self._reports_folder = path.resolve()
		return self._reports_folder

	@property
	def id(self):
		"""Get id from context.

		Returns:
			str: Id.
		"""
		return self.context.get('task_id', '') or self.context.get('workflow_id', '') or self.context.get('scan_id', '')

	@property
	def ancestor_id(self):
		"""Get ancestor id from context.

		Returns:
			str: Ancestor id.
		"""
		return self.context.get('ancestor_id')

	def run(self):
		"""Run method.

		Returns:
			List[OutputType]: List of runner results.
		"""
		return list(self.__iter__())

	def _apply_context_drivers(self):
		"""Register hooks for drivers named in ``context['drivers']``.

		``context['drivers']`` is the cross-process source of truth for driver
		hooks. Loading them at construction (rather than on unpickle) means every
		runner gets its driver hooks exactly once, wherever it is built: the
		initial dispatch, a chunk task rebuilt by ``run_command`` via
		``task_cls(targets, **opts)``, and a chord callback runner. Because
		``register_hooks()`` is idempotent, drivers also supplied explicitly via
		``self._hooks`` (CLI-resolved hooks or library callers passing
		``hooks=HOOKS``) are not registered twice.

		This replaces the former ``__getstate__``/``__setstate__`` pair: with the
		driver modules discovered at worker startup (``celery.py`` ``IN_WORKER``),
		hook functions now pickle/unpickle natively by qualified name, so runners
		no longer need to strip hooks on pickle and rebuild them on every unpickle
		(which, under ``replace``/chord synchronization, re-registered hooks
		O(chunks) times and flooded ``SECATOR_DEBUG=runner`` logs).
		"""
		from secator.loader import apply_default_drivers, discover_external_drivers, order_drivers
		# json is the CORE default store: EVERY run — CLI and library (Workflow(...).run(), tests) —
		# is store-backed, so `results` (the StreamView) always has a store to read. A mongodb driver still
		# wins when active (authority order). Stamped into context so descendants inherit it.
		drivers = apply_default_drivers(self.context.get('drivers', []))
		self.context['drivers'] = drivers
		if not drivers:
			return

		discover_external_drivers()
		# Order by hook phase: pre drivers, then persistence drivers (api last), then post drivers (e.g. discord).
		drivers = order_drivers(drivers)
		hooks_list = []
		for driver in drivers:
			driver_hooks = import_dynamic(f'secator.hooks.{driver}', 'HOOKS')
			if driver_hooks:
				hooks_list.append(driver_hooks)
		if not hooks_list:
			return
		from secator.utils import deep_merge_dicts

		merged_hooks = deep_merge_dicts(*hooks_list)
		# Driver HOOKS dicts are keyed by base runner class (Scan/Workflow/Task). A task
		# runner's class is its command subclass (e.g. ``whois``), never the base ``Task``,
		# so register_hooks()' exact ``hooks.get(self.__class__)`` lookup would miss the
		# ``Task`` entry. Flatten to the base runner type's hooks first (same convention as
		# Workflow handing ``self._hooks.get(Task)`` to its task signatures).
		from secator.runners import Scan, Task, Workflow

		base_cls = {'scan': Scan, 'workflow': Workflow, 'task': Task}.get(self.config.type)
		self.register_hooks(merged_hooks.get(base_cls, {}) if base_cls else merged_hooks)

	@classmethod
	def requires_local_execution(cls, inputs, run_opts):
		"""Whether this invocation must run locally (sync), bypassing worker dispatch.

		Some invocations are inherently interactive or local-only (e.g. an
		interactive setup wizard) and must never be dispatched to a Celery worker,
		even when one is alive. Subclasses override this to opt specific inputs in.

		Args:
			inputs (str | list): Expanded CLI inputs/targets.
			run_opts (dict): Run options.

		Returns:
			bool: True to force local (sync) execution.
		"""
		return False

	@classmethod
	def delay(cls, config, targets, **run_opts):
		"""Run runner asynchronously via Celery.

		Args:
			config: TemplateLoader config.
			targets: Target(s) for the runner.
			**run_opts: Run options.

		Returns:
			celery.result.AsyncResult: Celery async result.
		"""
		from secator.celery import start_runner

		hooks = run_opts.pop('hooks', {})
		results = run_opts.pop('results', [])
		context = run_opts.pop('context', {})
		# validators is a dict[str, list[callable]] (register_validators does validators.get(key));
		# defaulting to [] crashed the async/worker path with "'list' object has no attribute 'get'"
		# whenever run_opts carried no validators.
		validators = run_opts.pop('validators', {})
		return start_runner.apply_async(
			kwargs={
				'config': config,
				'targets': targets,
				'results': results,
				'run_opts': run_opts,
				'hooks': hooks,
				'validators': validators,
				'context': context,
			},
			queue='celery',
		)

	def __iter__(self):
		"""Process results from derived runner class in real-time and yield results.

		The scan, the drivers and this loop run on separate threads (see ``_pipeline``): this loop
		prints and yields each item once it is stored, and answers the scan's prompts.

		Yields:
			OutputType: runner result.
		"""
		pipeline, closed = None, False
		try:
			# If sync mode, set started; otherwise log start info to client console
			if self.sync:
				self.mark_started()
			else:
				self.log_start()

			# Yield results buffer
			yield from self.results_buffer
			self.results_buffer = []

			# If any errors happened during validation, exit (count query — no materialization)
			if self.errors_count:
				self._finalize()
				return

			# A task, workflow or scan disabled by config ends here, before it starts anything
			if self.config.type in ('task', 'workflow', 'scan') and is_disabled(self.config.name, self.config.type):
				self.add_result(Warning(message=disabled_message(self.config.type, self.config.name)))
				self.mark_completed()  # also for an async run: no Celery result will complete it
				return

			# Run the scan and its drivers; print and yield what they processed
			self._pipeline = pipeline = Pipeline(self)
			pipeline.start()
			yield from self._emit(pipeline.results())
			if pipeline.error:
				raise pipeline.error

			# Backfill store findings the live stream never surfaced, so iterating a runner always
			# yields its findings (the documented library contract). A task/workflow returns
			# topology-only — its findings persist to the store — so without this the iterator would
			# carry only the target: for async a fast task can finish before a throttled RUNNING
			# update publishes its findings; for sync the wrapper never yields them at all. Stream
			# via the StreamView (peak memory stays flat) and skip anything already yielded (self.uuids).
			# Only PRINT on the async path: a sync run executed its command in-process and already
			# printed each finding (per print_item), so reprinting here would double the CLI output —
			# the sync backfill only RE-SURFACES items to the iterator. Applies to Command and Workflow.
			if not self.no_process:
				for item in self.results:
					if getattr(item, '_uuid', None) not in self.uuids:
						# Already persisted (read back from the store) — re-surface to the iterator
						# WITHOUT re-firing on_item: a child's items aren't in THIS runner's `uuids`,
						# so re-running hooks here delivers them to every on_item hook a second time
						# (double findings/notes on display + driver). Same hooks=False idiom as the
						# result-seeding path in __init__. add_result still registers the uuid + counts.
						self.add_result(item, print=not self.sync, hooks=False, queue=False)
						yield item

		except BaseException as e:
			self.debug(f'encountered exception {type(e).__name__}. Stopping the run.', sub='run')
			self.add_result(Error.from_exception(e))
			self.stop()
			closed = isinstance(e, GeneratorExit)  # the caller left the loop: yield nothing more
			if pipeline is not None:  # yield what the scan still produces while it stops
				yield from self._wind_down(pipeline, emit=not closed)

		finally:
			self._pipeline = None
			if not closed:
				yield from self.results_buffer
			self.results_buffer = []
			self._finalize()

	def _emit(self, entries):
		"""Print and yield the entries the pipeline processed: ``(item, print, yield)``."""
		for item, print_item, yield_item in entries:
			if print_item:
				self._print_item(item)
			if yield_item:
				yield item

	def _wind_down(self, pipeline, emit=True):
		"""After a stop, let the scan end, kill it if it does not, then process what it queued.

		Prompts are cancelled meanwhile. Without ``emit`` (the caller left the loop), items are stored
		and printed but not yielded.
		"""
		for force in (False, True):
			if force:
				self.stop(force=True)
			deadline = time() + STOP_GRACE
			for item in self._emit(pipeline.results(timeout=STOP_GRACE)):
				if emit:
					yield item
			pipeline.wait_scanner(max(0, deadline - time()))  # the pipeline thread may have ended first
			if pipeline.finished:
				return
		pipeline.close()
		for item in self._emit(pipeline.results(timeout=CONFIG.runners.drain_timeout)):
			if emit:
				yield item

	def stop(self, force=False):
		"""Stop the run, from any thread: on an interrupt, a revoke, or when a caller cancels it.

		The runners it started stop too. ``force`` kills what does not stop on its own.
		"""
		self.revoked = True
		pipeline = getattr(self, '_pipeline', None)
		if pipeline is not None:
			for child in pipeline.stopping_children():
				child.stop(force)
		if not self.sync:
			self.stop_celery_tasks()

	def ask(self, fn):
		"""Run ``fn`` (a prompt) on the thread that owns the terminal, and return its result."""
		return ask(fn)

	def _finalize(self):
		"""Finalize the runner."""
		self.join_threads()
		gc.collect()
		if self.sync:
			self.mark_completed()
		elif self.celery_result and not self.done:
			# TODO: cleaner fix than this
			# Race condition: the last Celery poll can read 'PENDING' from the result
			# backend while result.ready() simultaneously returns True (two separate
			# backend reads per poll iteration). When this happens, the runner's
			# started/done flags are never set. Sync from the backend here as a safety net.
			try:
				if self.celery_result.ready():
					self.mark_completed()
			except Exception as e:
				self.debug(f'error checking celery result state in _finalize: {e}', sub='end')
		if self.enable_reports:
			self.export_reports()

	def join_threads(self):
		"""Wait for all running threads to complete."""
		if not self.threads:
			return
		self.debug(f'waiting for {len(self.threads)} threads to complete', sub='end')
		for thread in self.threads:
			error = thread.join()
			if error:
				self.add_result(error)

	def _run_extractors(self):
		"""Run extractors on results and targets."""
		self.debug('running extractors', sub='init')
		# Scope the extractor's store query to THIS run's report.json instead of scanning every report
		# in the workspace (the fan-in re-persists descendants up, so the run's own file holds the
		# complete set — same scoping Runner._view/report.py use). Gate on the file existing so a run
		# without a live file falls back to the full scan. Only meaningful for the local json backend.
		rf = self.reports_folder
		report_dir = str(rf) if rf and (Path(rf) / 'report.json').exists() else None
		ctx = {
			'opts': DotMap(self.run_opts),
			'targets': self.inputs,
			'ancestor_id': self.ancestor_id,
			'workspace_id': self.context.get('workspace_id'),
			'workspace_name': self.workspace_name,
			'drivers': self.context.get('drivers', []),
			'results': [],  # extractors query the store; no in-memory results at init
			'report_dir': report_dir,
			'scan_id': self.context.get('scan_id'),
			'workflow_id': self.context.get('workflow_id'),
			'task_id': self.context.get('task_id'),
		}
		inputs, run_opts, messages = run_extractors([], self.run_opts, self.inputs, ctx=ctx, dry_run=self.dry_run)
		for message in messages:
			self.add_result(message)
		self.inputs = sorted(list(set(inputs)))
		self.debug(f'extracted {len(self.inputs)} inputs', sub='init')
		self.run_opts = run_opts

	def _merge_opts_defaults(self):
		"""Merge config defaults with run options."""
		for k, v in self.config.opts.items():
			if k not in self.run_opts and v['default']:
				self.run_opts[k] = v['default']

	def _persist_to_store(self, item):
		"""Persist an item to the store when on_item didn't run (dry_run, or a Skipped Info emitted
		while a runner temporarily disables hooks during build_celery_workflow).

		Runs the resolved on_item hooks (update_finding) directly, bypassing the enable_hooks gate that
		run_hooks enforces, so the `results` view still serves these items. No in-memory buffer. No-op
		when no store driver is registered.
		"""
		if not is_output_type(item):
			return
		for hook in self.resolved_hooks.get('on_item', []):
			try:
				hook(self, item)
			except Exception as e:
				self.debug(f'persist-to-store hook failed: {e}', sub='item')

	def _out_of_scope(self, item):
		"""Check whether an item's ``_target_fields`` value is outside the run scope.

		Args:
			item (OutputType): Item to check.

		Returns:
			bool: True if the item has a target value and it is out of scope.
		"""
		if not is_output_type(item):
			return False
		raw = (self.run_opts.get('in_scope'), self.run_opts.get('out_of_scope'))
		# getattr: absent on runners pickled by an older release; None forces the refresh below.
		if raw != getattr(self, '_scope_raw', None):  # refresh coerced lists on first use and after any opt merge
			self._scope_raw = raw
			self._scope_in = as_scope_list(raw[0])
			self._scope_out = as_scope_list(raw[1])
		if not (self._scope_in or self._scope_out):
			return False
		target = next((v for v in (getattr(item, f, None) for f in item._target_fields) if v), None)
		return bool(target) and not host_in_scope(target, self._scope_in, self._scope_out)

	def add_result(self, item, print=True, output=True, hooks=True, queue=True):
		"""Add item to runner results.

		Args:
			item (OutputType): Item.
			print (bool): Whether to print it or not.
			output (bool): Whether to add it to the output or not.
			hooks (bool): Whether to run hooks on the item.
			queue (bool): Whether to queue the item for later processing.
		"""
		# While the run's pipeline is open the item goes through it: stored, then printed and yielded.
		pipeline = getattr(self, '_pipeline', None)
		if pipeline is not None and pipeline.put(('add', item, print, output, hooks, queue)):
			return
		hooked = self._admit(item, hooks)
		if hooked is None:
			return
		if hooked and not self._item_hooks('pre', [item]):
			return
		if hooked:
			self._item_hooks('persist', [item])
		self._record(item, output)
		if print:
			self._print_item(item)
		if queue:
			self.results_buffer.append(item)
		if hooked:
			self._item_hooks('post', [item])

	def _process_batch(self, entries, emit):
		"""Process entries of the pipeline's queue (on its thread), then hand each over with ``emit``.

		Entries are ``('raw', item)`` from the scan, ``('add', item, print, output, hooks, queue)`` from
		``add_result``, and ``('flush', event)``. The batch is stored at once: ``pre`` hooks per item,
		then the ``persist`` drivers, then the items are handed over, then the ``post`` hooks run.
		Like before, a scanned item is yielded even when it is not recorded (a duplicate, a state
		update); an added item is handed over only once recorded.
		"""
		rows, seen, flushes = [], set(), []  # a row: item, admitted, print, output, yield, scanned
		for kind, item, *flags in entries:
			if kind == 'flush':
				flushes.append(item)
				continue
			if kind == 'add':
				print_item, output, hooks, yield_item = flags
			elif isinstance(item, str):  # a line: printed, never recorded (its output is written already)
				rows.append([item, None, bool(item), False, False, True])
				continue
			else:
				item = self._load_item(item)
				if item is None:
					continue
				print_item, output, hooks = True, True, True
				yield_item = not (self.output_scope_filter and self._out_of_scope(item))
			hooked = None if item._uuid in seen else self._admit(item, hooks)
			if hooked is not None:
				seen.add(item._uuid)
			rows.append([item, hooked, print_item, output, yield_item, kind == 'raw'])
		for row in rows:  # pre hooks may replace an item, or drop it (a scanned one is still yielded, as before)
			if row[1]:
				kept = self._item_hooks('pre', [row[0]])
				row[0], row[1] = (kept[0], True) if kept else (row[0], None)
		hooked = [row[0] for row in rows if row[1]]
		self._item_hooks('persist', hooked)
		for item, admitted, print_item, output, yield_item, scanned in rows:
			recorded = admitted is not None
			if recorded:
				self._record(item, output)
			if recorded or scanned:
				emit((item, print_item and (recorded or isinstance(item, str)), yield_item))
		for event in flushes:
			event.set()
		self._item_hooks('post', hooked)

	def _load_item(self, item):
		"""A scanned item as an output type, or None when a validator or a pre-convert hook drops it."""
		if self.no_process:
			return None
		if not self.run_validators('validate_item', item, error=False, sub='item'):
			return None
		if isinstance(item, dict):
			item = self.run_hooks('on_item_pre_convert', item, sub='item')
			if not item:
				return None
			item = self._convert_item_schema(item)
		return item

	def _admit(self, item, hooks=True):
		"""Dedup, scope, stamp and apply the control items (state, progress).

		Returns None when the item is dropped, else whether its on_item hooks run.
		"""
		if item._uuid and item._uuid in self.uuids:
			return None

		# Output-side scope guard (see _out_of_scope): drop out-of-scope findings before any persist hook.
		if self.output_scope_filter and self._out_of_scope(item):
			self._scope_dropped = getattr(self, '_scope_dropped', 0) + 1
			return None

		# Update context with runner info
		ctx = item._context.copy()
		item._context = self.context.copy()
		item._context.update(ctx)
		item._context['ancestor_id'] = ctx.get('ancestor_id') or self.ancestor_id
		# The runner OWNS every item it adds, so its own scope id must win over any id the item
		# arrived pre-tagged with — otherwise a Command that parses a foreign `secator -json` stream
		# (its findings carry the producing task's id) can't find its own results via the store query.
		own_id = self.context.get(f'{self.config.type}_id')
		if own_id:
			item._context[f'{self.config.type}_id'] = own_id

		# Set uuid
		if not item._uuid:
			item._uuid = str(uuid.uuid4())

		# Set source
		if not item._source:
			item._source = self.unique_name

		# Check for state updates
		if isinstance(item, State) and self.celery_result and item.task_id == self.celery_result.id:
			self.debug(f'update runner state from remote state: {item.state}', sub='item')
			if item.state in ['FAILURE', 'SUCCESS', 'REVOKED']:
				self.started = True
				self.done = True
				self.progress = 100
				self.end_time = datetime.fromtimestamp(time(), timezone.utc)
			elif item.state in ['RUNNING']:
				self.started = True
				self.start_time = datetime.fromtimestamp(time(), timezone.utc)
				self.end_time = None
			self.last_updated_celery = item._timestamp
			return None

		# If progress item, update runner progress
		elif isinstance(item, Progress):
			force = item.extra_data.pop('force', False)
			if item._source == self.unique_name:
				self.debug(f'update runner progress: {item.percent}', sub='item', verbose=True)
				if not force and not should_update(CONFIG.runners.progress_update_frequency, self.last_updated_progress, item._timestamp):  # noqa: E501
					return None
				self.progress = item.percent
				self.last_updated_progress = item._timestamp
			return False

		# If info item and task_id is defined, update runner celery_ids_map
		elif isinstance(item, Info) and item.task_id and item.task_id not in self.celery_ids_map:
			self.debug(f'update runner celery_ids_map from remote: {item.task_id}', sub='item')
			return False

		return bool(is_output_type(item) and hooks)

	def _item_hooks(self, phase, items):
		"""Run the on_item hooks of a driver ``phase`` on ``items`` and return the items kept.

		``pre`` hooks chain: each gets the previous hook's result, and None drops the item. A driver
		with ``on_items`` hooks gets the whole batch in one call instead of each item.
		"""
		if not items or self.no_process or self.dry_run or not self.enable_hooks:
			return items
		bulk = [hook for hook in self.resolved_hooks['on_items'] if get_hook_phase(hook) == phase]
		for hook in bulk:
			self._call_hook(hook, 'on_items', items, sub='item')
		bulk_drivers = {get_hook_driver(hook) for hook in bulk} - {None}
		for hook in self.resolved_hooks['on_item']:
			if get_hook_phase(hook) != phase or get_hook_driver(hook) in bulk_drivers:
				continue
			if phase == 'pre':
				items = [r for r in (self._call_hook(hook, 'on_item', i, sub='item', default=i) for i in items) if r]
			else:
				for item in items:
					self._call_hook(hook, 'on_item', item, sub='item')
		return items

	def _record(self, item, output=True):
		"""Count an admitted item, once its on_item hooks ran: the `results` view reads it from the store."""
		# When hooks are off (dry_run, or the build-time Skipped Info emitted while a runner temporarily
		# disables hooks) on_item didn't fire, so persist to the store directly — no in-memory buffer.
		self.uuids.add(item._uuid)
		if not self.enable_hooks:
			self._persist_to_store(item)
		self.results_count += 1
		# Mirror own errors + findings count in memory: a leaf runner's status/errors_count/findings_count
		# then never re-read the store. Composites/chunked-parents (has_children) aggregate via the store.
		if self._is_own_source(item._source):
			if isinstance(item, Error):
				self._own_errors.append(item)
				self._final_errors = None  # invalidate the aggregator memo — status must reflect a new error
			elif isinstance(item, tuple(FINDING_TYPES)):
				self._own_findings_count += 1
		if output and isinstance(item, (Info, Warning, Error)):
			self._add_output(repr(item))

	def _add_output(self, line):
		"""Append a line to the output; the scan and pipeline threads both write it."""
		pipeline = getattr(self, '_pipeline', None)
		if pipeline is None:
			self.output += line + '\n'
			return
		with pipeline.lock:
			self.output += line + '\n'

	def add_subtask(self, task_id, task_name, task_description):
		"""Add a Celery subtask to the current runner for tracking purposes.

		Args:
			task_id (str): Celery task id.
			task_name (str): Task name.
			task_description (str): Task description.
		"""
		self.celery_ids_map[task_id] = {
			'id': task_id,
			'name': task_name,
			'full_name': task_name,
			'descr': task_description,
			'state': 'PENDING',
			'count': 0,
			'progress': 0,
		}
		self.context['celery_ids'] = list(self.celery_ids_map.keys())

	def _print_item(self, item, force=False):
		"""Print an item and add it to the runner's output.

		Args:
			item (str | OutputType): Secator output type to print.
			force (bool): Whether to force-print it.
		"""
		item_str = str(item)

		# Item is an output type
		if isinstance(item, OutputType):
			_type = item._type
			print_this_type = getattr(self, f'print_{_type}', True)
			self.debug(item, lazy=lambda x: repr(x), sub='item', allow_no_process=False, verbose=print_this_type)
			if not print_this_type:
				return

			if self.print_item or force:
				item_out = sys.stdout

				# JSON lines output
				if self.print_json:
					self._print(item, out=sys.stdout)
					item_out = None  # suppress item repr output to sdout

				# Raw output
				elif self.print_raw:
					item_out = sys.stderr if self.piped_output else None

					# Format raw output with custom item fields
					if self.print_fmt:
						try:
							item_str = item.format(**self.print_fmt)
						except KeyError:
							item_str = ''

					# raw output is used to pipe, we should only pipe the first output type of a Runner.
					if len(self.output_types) > 0 and not isinstance(item, self.output_types[0]):
						item_str = ''

					if item_str:
						self._print(item_str, out=sys.stdout)

				# Repr output
				if item_out:
					rich_str = item.__rich__() if hasattr(item, '__rich__') else repr(item)
					if not isinstance(rich_str, str) or not rich_str.strip():
						debug(f'__rich__() returned non-string or empty for {item._type}', sub='runner.print')
						return
					if self.print_remote_info and item._source:
						rich_str += rf' \[[dim]{item._source}[/]]'
					# rich_str += f' ({self.__class__.__name__}) ({item._uuid}) ({item._context.get("ancestor_id")})'  # for debugging
					# When a Live display is active it only hooks the console it was started on
					# (`console`, stderr). Printing through a different Console instance bypasses
					# that render hook *and* Rich unwraps the FileProxy on `Console.file` via
					# `rich_proxied_file`, so writes go straight to the raw terminal and corrupt
					# the Live panel. Route through `console` whenever a Live is active.
					if live_is_active(console):
						_console = console
					else:
						_console = console_stdout if item_out == sys.stdout else console
					try:
						_console.print(rich_str, end='\n', highlight=False, soft_wrap=True)
					except RichMarkupError:
						# The item carried stray Rich markup in its content (e.g. an AI
						# response or prompt containing "[/]"): re-print it literally so
						# one bad item can't raise out of the print loop and abort the
						# whole run (observed crashing an `ai` chat turn).
						_console.print(rich_str, end='\n', highlight=False, soft_wrap=True, markup=False)

		# Item is a line
		elif isinstance(item, str):
			self.debug(item, sub='line.print', allow_no_process=False, verbose=True)
			if self.print_line or force:
				self._print(item, out=sys.stderr, end='\n', rich=False)

	def debug(self, *args, **kwargs):
		"""Print debug with runner class name, only if self.no_process is True.

		Args:
			args (list): List of debug args.
			kwargs (dict): Dict of debug kwargs.
		"""
		allow_no_process = kwargs.pop('allow_no_process', True)
		if self.no_process and not allow_no_process:
			return
		sub = kwargs.get('sub')
		new_sub = f'runner.{self.__class__.__name__}'
		if sub:
			new_sub += f'.{sub}'
		kwargs['sub'] = new_sub
		if self.id and not self.sync:
			kwargs['id'] = self.id
		debug(*args, **kwargs)

	def yielder(self):
		"""Base yielder implementation.

		This should be overridden by derived classes if they need custom behavior.
		Otherwise, they can implement build_celery_workflow() and get standard behavior.

		Yields:
			secator.output_types.OutputType: Secator output type.
		"""
		# If existing celery result, yield from it
		if self.celery_result:
			yield from CeleryData.iter_results(
				self.celery_result,
				ids_map=self.celery_ids_map,
				description=True,
				revoked=lambda: self.revoked,
				print_remote_info=self.print_remote_info,
				print_remote_title=f'[bold gold3]{self.__class__.__name__.capitalize()}[/] [bold magenta]{self.name}[/] results',
			)
			return

		# Build Celery workflow
		self.debug('building celery workflow', sub='start')
		workflow = self.build_celery_workflow()
		self.print_target = False

		# Run workflow and get results
		if self.sync:
			self.print_item = False
			self.debug('running workflow in sync mode', sub='start')
			# Eager run in this process: every result is already computed, so lift Celery's
			# "never call result.get() within a task" guard (set by prefork/solo/threads).
			# The guard is a process-wide flag: on a threads pool with concurrency > 1, two
			# overlapping sync children can restore it under each other.
			with allow_join_result():
				results = workflow.apply().get()
		else:
			self.debug('running workflow in async mode', sub='start')
			self.celery_result = workflow()
			celery_id = str(self.celery_result.id)
			if celery_id not in self.celery_ids_map:
				self.celery_ids_map[celery_id] = {
					'id': celery_id,
					'name': self.config.name,
					'full_name': self.unique_name,
					'descr': self.description,
					'state': 'PENDING',
					'count': 0,
					'progress': 0,
				}
				self.context['celery_ids'] = list(self.celery_ids_map.keys())
			yield Info(message=f'Celery task created: {self.celery_result.id}', task_id=self.celery_result.id)
			if self.no_poll:
				self.enable_reports = False
				self.no_process = True
				return
			results = CeleryData.iter_results(
				self.celery_result,
				ids_map=self.celery_ids_map,
				description=True,
				revoked=lambda: self.revoked,
				print_remote_info=self.print_remote_info,
				print_remote_title=f'[bold gold3]{self.__class__.__name__.capitalize()}[/] [bold magenta]{self.name}[/] results',
			)

		# Yield results
		yield from results

	def build_celery_workflow(self):
		"""Build Celery workflow.

		This should be implemented by derived classes.

		Returns:
			celery.Signature: Celery task signature.
		"""
		raise NotImplementedError('Derived classes must implement build_celery_workflow()')

	def toDict(self):
		"""Dict representation of the runner."""
		data = {
			'name': self.name,
			'status': self.status,
			'targets': self.inputs,
			'start_time': self.start_time,
			'end_time': self.end_time,
			'elapsed': self.elapsed.total_seconds(),
			'elapsed_human': self.elapsed_human,
			'run_opts': self.resolved_opts,
		}
		data.update(
			{
				'config': self.config.toDict(),
				'opts': self.config.supported_opts,
				'profiles': [p.name for p in self.profiles] if self.profiles else [],
				'has_parent': self.has_parent,
				'has_children': self.has_children,
				'chunk': self.chunk,
				'chunk_count': self.chunk_count,
				'sync': self.sync,
				'done': self.done,
				'output': self.output,
				'progress': self.progress,
				'last_updated_db': self.last_updated_db,
				'context': {**self.context, 'celery_ids': list(self.celery_ids_map.keys())},
			}
		)
		# Note: serialized config/opts intentionally not scrubbed. An option's `default` must
		# never be a secret by convention (tasks use `passed or CONFIG.addons.*` at runtime,
		# not a config-sourced default), so config/opts carry no secret. The user-supplied
		# value is redacted where it actually lands: run_opts (resolved_opts) and the cmd.
		return data

	def run_hooks(self, hook_type, *args, sub='hooks', phase=None, once=False):
		""" "Run hooks of a certain type.

		A failing hook is reported as an Error and the previous hook's result is passed on. With
		``raise_on_error``, the failure is re-raised unless the hook belongs to a pre / post driver:
		those never abort the remaining hooks (notably the persistence drivers').

		Args:
			hook_type (str): Hook type.
			args (list): List of arguments to pass to the hook.
			sub (str): Debug id.
			phase (str): Only run the hooks of this driver phase (non-driver hooks are ``pre``).
			once (bool): Skip if this hook type already ran in this runner.

		Returns:
			any: Hook return value.
		"""
		result = args[0] if len(args) > 0 else None
		if self.no_process:
			self.debug('hook skipped (no_process)', obj={'name': hook_type}, sub=sub, verbose=True)  # noqa: E501
			return result
		if self.dry_run:
			self.debug('hook skipped (dry_run)', obj={'name': hook_type}, sub=sub, verbose=True)  # noqa: E501
			return result
		hooks = self.resolved_hooks[hook_type]
		# Periodic runner updates are throttled on `last_updated_db`, which every driver's runner
		# update hook stamps after a successful write. Checked once per pass, so a hook stamping
		# it never skips the hooks registered after it.
		if hook_type == 'on_interval' and not should_update(CONFIG.runners.backend_update_frequency, self.last_updated_db):  # noqa: E501
			self.debug('hook skipped (backend update frequency)', obj={'name': hook_type}, sub=sub, verbose=True)  # noqa: E501
			return result
		# Absent on runners pickled by an older release, whose once-hooks are assumed to have run.
		hooks_ran = getattr(self, 'hooks_ran', True)
		if once and (hooks_ran is True or hook_type in hooks_ran):
			self.debug('hook skipped (already ran)', obj={'name': hook_type}, sub=sub, verbose=True)  # noqa: E501
			return result
		if hooks_ran is not True:
			hooks_ran.add(hook_type)
		for hook in hooks:
			if phase and get_hook_phase(hook) != phase:
				continue
			if not self.enable_hooks or self.no_process:
				self.debug('hook skipped (disabled hooks or no_process)', obj={'name': hook_type, 'fun': self.get_func_path(hook)}, sub=sub, verbose=True)  # noqa: E501
				continue
			result = self._call_hook(hook, hook_type, *args, sub=sub, default=result)
		return result

	def _call_hook(self, hook, hook_type, *args, sub='hooks', default=None):
		"""Call one hook. A failure is reported as an Error and returns ``default``.

		With ``raise_on_error`` the failure is re-raised, unless the hook belongs to a pre / post
		driver: those never abort the remaining hooks (notably the persistence drivers').
		"""
		fun = self.get_func_path(hook)
		try:
			result = hook(self, *args)
			self.debug('hook success', obj={'name': hook_type, 'fun': fun}, sub=sub, verbose='item' in sub)  # noqa: E501
			return result
		except Exception as e:
			self.debug('hook failed', obj={'name': hook_type, 'fun': fun}, sub=sub)  # noqa: E501
			error = Error.from_exception(e, message=f'Hook "{fun}" execution failed')
			isolated = get_hook_driver(hook) and get_hook_phase(hook) != 'persist'
			if self.raise_on_error and not isolated:
				raise e
			self.add_result(error, hooks=False)
			return default

	def run_validators(self, validator_type, *args, error=True, sub='validators'):
		"""Run validators of a certain type.

		Args:
			validator_type (str): Validator type. E.g: on_start.
			args (list): List of arguments to pass to the validator.
			error (bool): Whether to add an error to runner results if the validator failed.
			sub (str): Debug id.

		Returns:
			bool: Validator return value.
		"""
		if self.no_process:
			self.debug('validator skipped (no_process)', obj={'name': validator_type}, sub=sub, verbose=True)  # noqa: E501
			return True
		if self.dry_run:
			self.debug('validator skipped (dry_run)', obj={'name': validator_type}, sub=sub, verbose=True)  # noqa: E501
			return True
		if not self.enable_validators:
			self.debug('validator skipped (disabled validators)', obj={'name': validator_type}, sub=sub, verbose=True)  # noqa: E501
			return True
		for validator in self.resolved_validators[validator_type]:
			fun = self.get_func_path(validator)
			if not validator(self, *args):
				self.debug('validator failed', obj={'name': validator_type, 'fun': fun}, sub=sub)  # noqa: E501
				doc = validator.__doc__
				if error:
					message = 'Validator failed'
					if doc:
						message += f': {doc}'
					err = Error(message=message)
					self.add_result(err, print=True)
				return False
			self.debug('validator success', obj={'name': validator_type, 'fun': fun}, sub=sub)  # noqa: E501
		return True

	def register_hooks(self, hooks):
		"""Register hooks.

		Idempotent: a hook already present in ``resolved_hooks[key]`` is skipped
		(and not re-logged). This lets the same driver be supplied via both
		``self._hooks`` (e.g. library callers passing ``hooks=HOOKS``) and
		``context['drivers']`` without registering — or logging — it twice.

		Args:
			hooks (dict[str, List[Callable]]): List of hooks to register.
		"""
		for key in self.resolved_hooks:
			registered = self.resolved_hooks[key]

			# Register class + derived class hooks
			class_hook = getattr(self, key, None)
			if class_hook and class_hook not in registered:
				fun = self.get_func_path(class_hook)
				self.debug('hook registered', obj={'name': key, 'fun': fun}, sub='init')
				registered.append(class_hook)

			# Register user hooks (copy so we never mutate a caller's/shared list)
			user_hooks = list(hooks.get(self.__class__, {}).get(key, []))
			user_hooks.extend(hooks.get(key, []))
			for hook in user_hooks:
				if hook in registered:
					continue
				fun = self.get_func_path(hook)
				self.debug('hook registered', obj={'name': key, 'fun': fun}, sub='init')
				registered.append(hook)

			# Run hooks phase by phase whatever the registration order (CLI, profile, context drivers)
			registered.sort(key=hook_sort_key)

	def register_validators(self, validators):
		"""Register validators.

		Args:
			validators (dict[str, List[Callable]]): Validators to register.
		"""
		# Register class + derived class hooks
		for key in self.resolved_validators:
			class_validator = getattr(self, key, None)
			if class_validator:
				fun = self.get_func_path(class_validator)
				self.resolved_validators[key].append(class_validator)
				self.debug('validator registered', obj={'name': key, 'fun': fun}, sub='init')

			# Register user hooks
			user_validators = validators.get(key, [])
			for validator in user_validators:
				fun = self.get_func_path(validator)
				self.debug('validator registered', obj={'name': key, 'fun': fun}, sub='init')
			self.resolved_validators[key].extend(user_validators)

	def mark_started(self, start_time=None):
		"""Mark runner as started.

		``start_time`` (optional): seed a caller-supplied start (e.g. rehydrating an
		externally-run result) so the on_start hook persists it instead of ``now()``.
		"""
		if self.started:
			return
		self.started = True
		self.start_time = start_time or datetime.fromtimestamp(time(), timezone.utc)
		self.debug(f'started (sync: {self.sync}, hooks: {self.enable_hooks}), chunk: {self.chunk}, chunk_count: {self.chunk_count}', sub='start')  # noqa: E501
		self.log_start()
		self.run_hooks('on_start', sub='start')

	def mark_completed(self, end_time=None):
		"""Mark runner as completed.

		``end_time`` (optional): seed a caller-supplied end (e.g. rehydrating an
		externally-run result) so the on_end hook persists it instead of ``now()``.
		"""
		if self.done:
			return
		pipeline = getattr(self, '_pipeline', None)
		if pipeline is not None:  # completed while it runs (e.g. its caller quit): store what it queued first
			pipeline.flush(CONFIG.runners.drain_timeout)
		self.started = True
		self.done = True
		self.progress = 100
		self.end_time = end_time or datetime.fromtimestamp(time(), timezone.utc)
		scope_dropped = getattr(self, '_scope_dropped', 0)  # absent on runners pickled by an older release
		if scope_dropped:
			self.debug(f'scope guard dropped {scope_dropped} out-of-scope finding(s)', sub='scope')
		# Lazy: `self.status` (a store count query) is computed ONLY when the 'end' debug sub is
		# active — the lazy callback runs after debug()'s enable-gate, so it's free when debug is off.
		self.debug('completed', sub='end', lazy=lambda m: f'{m} (status: {self.status}, sync: {self.sync}, reports: {self.enable_reports}, hooks: {self.enable_hooks})')  # noqa: E501
		self.run_hooks('on_end', sub='end')
		# on_run_end: once per top-level run, after every on_end hook has persisted the final
		# state. Child runners (tasks of a workflow, workflows of a scan, task chunks) never fire it.
		if not self.has_parent:
			self.run_hooks('on_run_end', sub='end')
		self.export_profiler()
		self.log_results()

	def log_start(self):
		"""Log runner start."""
		if not self.print_start:
			return
		if self.has_parent:
			return
		if self.config.type != 'task':
			tree = build_runner_tree(self.config)
			prune_runner_tree(tree, self.run_opts, self.inputs)
			tree = textwrap.indent(tree.render_tree(), '      ')
			info = Info(message=f'{self.config.type.capitalize()} built:\n{tree}', _source=self.unique_name)
			self._print(info, rich=True)
		remote_str = 'started' if self.sync else 'started in worker'
		msg = f'{self.config.type.capitalize()} {format_runner_name(self)}'
		if self.description:
			msg += f' ([dim]{self.description}[/])'
		info = Info(message=f'{msg} {remote_str}', _source=self.unique_name)
		self._print(info, rich=True)

	def log_results(self):
		"""Log runner results."""
		if not self.print_end:
			return
		if self.has_parent:
			return
		# fmt: off
		status = self.status  # one store count query, reused for both the color and the label
		info = Info(
			message=(
				f'{self.config.type.capitalize()} {format_runner_name(self)} finished with status '
				f'[bold {STATE_COLORS[status]}]{status}[/] and found [bold]{self.findings_count}[/] findings'
			)
		)
		# fmt: on
		self._print(info, rich=True)

	def export_reports(self):
		"""Export reports."""
		if self.enable_reports and self.exporters and not self.no_process and not self.dry_run:
			if self.print_end:
				exporters_str = ', '.join([f'[bold cyan]{e.__name__.replace("Exporter", "").lower()}[/]' for e in self.exporters])
				self._print(Info(message=f'Exporting results with exporters: {exporters_str}'), rich=True)
			report = Report(self, exporters=self.exporters)
			report.build(stream=True)   # live-run exporters stream per-type; peak stays flat
			report.send()
			self.report = report

	def export_profiler(self):
		"""Export profiler."""
		if self.enable_pyinstrument:
			self.debug('stopping profiler', sub='end')
			self.profiler.stop()
			profile_path = Path(self.reports_folder) / f'{self.fqn}_profile.html'
			with profile_path.open('w', encoding='utf-8') as f_html:
				f_html.write(self.profiler.output_html())
			self._print_item(Info(message=f'Wrote profile to {str(profile_path)}'), force=True)

	def stop_celery_tasks(self):
		"""Stop all tasks running in Celery worker."""
		from secator.celery import revoke_task

		# Use celery_ids_map as the source of truth: it includes both statically registered
		# task IDs (via add_subtask) and dynamically discovered chunk IDs (via iter_results).
		for task_id, data in list(self.celery_ids_map.items()):
			name = data.get('full_name')
			revoke_task(task_id, name)

	def _convert_item_schema(self, item):
		"""Convert dict item to a secator output type.

		Args:
			item (dict): Dict item.

		Returns:
			OutputType: Loaded item.
		"""
		# Skip if already converted
		if isinstance(item, OutputType):
			return item

		# Init the new item and the list of output types to load from
		new_item = None
		output_types = getattr(self, 'output_types', [])
		self.debug(f'input item: {item}', sub='item.convert', verbose=True)

		# Use a function to pick proper output types
		output_discriminator = getattr(self, 'output_discriminator', None)
		if output_discriminator:
			result = output_discriminator(item)
			if result:
				self.debug('discriminated output type with output_discriminator', sub='item.convert', verbose=True)
				output_types = [result]
			else:
				output_types = []

		# Use the _type key to pick proper output type
		elif '_type' in item:
			otypes = [o for o in output_types if o.get_name() == item['_type']]
			if otypes:
				output_types = [otypes[0]]
				self.debug('discriminated output type with _type key', sub='item.convert', verbose=True)

		# Load item using picked output types
		self.debug(f'output types to try: {[str(o) for o in output_types]}', sub='item.convert', verbose=True)
		for klass in output_types:
			self.debug(f'loading item as {str(klass)}', sub='item.convert', verbose=True)
			output_map = getattr(self, 'output_map', {}).get(klass, {})
			try:
				new_item = klass.load(item, output_map)
				self.debug(f'successfully loaded item as {str(klass)}', sub='item.convert', verbose=True)
				break
			except (TypeError, KeyError) as e:
				self.debug(f'failed loading item as {str(klass)}: {type(e).__name__}: {str(e)}.', sub='item.convert', verbose=True)
				# error = Error.from_exception(e)
				# self.debug(repr(error), sub='debug.klass.load')
				continue

		if not new_item:
			new_item = Warning(message=f'Failed to load item as output type:\n  {item}')

		self.debug(f'output item: {new_item.toDict()}', sub='item.convert', verbose=True)

		return new_item

	def _print(self, data, color=None, out=sys.stderr, rich=False, end='\n'):
		"""Print function.

		Args:
			data (str or dict): Input data.
			color (str, Optional): Rich color.
			out (str, Optional): Output pipe (sys.stderr, sys.stdout, ...)
			rich (bool, Optional): Force rich output.
			end (str, Optional): End of line.
			add_to_output (bool, Optional): Whether to add the item to runner output.
		"""
		if rich:
			_console = console_stdout if out == sys.stdout else console
			_console.print(data, highlight=False, style=color, soft_wrap=True, end=end)
		else:
			if isinstance(data, (OutputType, dict)):
				if getattr(data, 'toDict', None):
					data = data.toDict()
				data = json.dumps(data, default=str)
			print(data, file=out)

	def _get_findings_count(self):
		"""Get finding count.

		Returns:
			dict[str,int]: Dict of finding type to count.
		"""
		count_map = {}
		for output_type in FINDING_TYPES:
			name = output_type.get_name()
			count = len(self._view(name))
			if count > 0:
				count_map[name] = count
		return count_map

	@staticmethod
	def _validate_inputs(self, inputs):
		"""Input type is not supported by runner"""
		# supported_types = ', '.join(self.config.input_types) if self.config.input_types else 'any'
		# iterate over a copy: we mutate self.inputs (same list) via .remove() below
		for _input in list(inputs):
			if _input.startswith('-'):
				self.inputs.remove(_input)
				self.add_result(Info(message=f'Target [bold blue]{_input}[/] skipped (starts with -)'))
				continue
			input_type = autodetect_type(_input)
			if self.config.input_types and input_type not in self.config.input_types:
				runner_name = format_runner_name(self)
				message = f'Target [bold blue]{_input}[/] skipped ([bold]{input_type}[/] not supported by {runner_name})'
				info = Info(message=message)
				self.inputs.remove(_input)
				self.add_result(info)
			elif input_type in (PATH, STRING) and not CONFIG.security.allow_local_file_access and os.path.exists(_input):
				reports_folder = Path(self.reports_folder).resolve()
				if not Path(_input).resolve().is_relative_to(reports_folder):
					message = f'Target [bold blue]{_input}[/] skipped (outside of {reports_folder} and security.allow_local_file_access is disabled)'  # noqa: E501
					self.inputs.remove(_input)
					self.add_result(Info(message=message))
		return True

	@staticmethod
	def resolve_exporters(exporters):
		"""Resolve exporters from output options.

		Args:
			exporters (list[str]): List of exporters to resolve.

		Returns:
			list: List of exporter classes.
		"""
		if not exporters or exporters in ['false', 'False']:
			return []
		if isinstance(exporters, str):
			exporters = exporters.split(',')
		classes = [import_dynamic('secator.exporters', f'{o.capitalize()}Exporter') for o in exporters if o]
		return [cls for cls in classes if cls]

	def resolve_profiles(self, profiles):
		"""Resolve profiles and update run options.

		Args:
			profiles (list[str | TemplateLoader]): List of profile names or TemplateLoader instances to resolve.

		Returns:
			list: List of profiles.
		"""
		# Return if profiles are disabled
		if not self.enable_profiles:
			return []

		# Split profiles if comma separated
		if isinstance(profiles, str):
			profiles = profiles.split(',')

		# Add default profiles
		# Extract profile names from the list (handling both strings and TemplateLoader instances)
		# Note: Import is local to avoid circular dependency (template.py imports from runners.task)
		from secator.template import TemplateLoader

		existing_profile_names = set()
		for p in profiles:
			if isinstance(p, str):
				existing_profile_names.add(p)
			elif isinstance(p, TemplateLoader):
				existing_profile_names.add(p.name)

		# Add global default profiles
		for p in list(CONFIG.profiles.defaults):
			if p not in existing_profile_names:
				profiles.append(p)
				existing_profile_names.add(p)

		# Add workspace-specific default profiles
		workspace_defaults = CONFIG.workspaces.profiles.get(self.workspace_name, [])
		for p in workspace_defaults:
			if p not in existing_profile_names:
				profiles.append(p)
				existing_profile_names.add(p)

		# Abort if no profiles
		if not profiles:
			return []

		# Get profile configs
		templates = []
		profile_configs = get_configs_by_type('profile')
		for pname in profiles:
			# Handle TemplateLoader instances directly
			if isinstance(pname, TemplateLoader):
				templates.append(pname)
			# Handle string profile names
			elif isinstance(pname, str):
				matches = [p for p in profile_configs if p.name == pname]
				if not matches:
					self._print(Warning(message=f'Profile "{pname}" was not found. Run [bold green]secator profiles list[/] to see available profiles.'), rich=True)  # noqa: E501
				else:
					templates.append(matches[0])
			else:
				self._print(Warning(message=f'Profile "{pname}" has invalid type {type(pname).__name__}. Expected str or TemplateLoader.'), rich=True)  # noqa: E501

		if not templates:
			self.debug('no profiles loaded', sub='init')
			return

		# Put enforced profiles last
		enforced_templates = [p for p in templates if p.enforce]
		non_enforced_templates = [p for p in templates if not p.enforce]
		templates = non_enforced_templates + enforced_templates
		profile_opts = {}
		profile_drivers = []
		profile_exporters = None
		for profile in templates:
			self.debug(f'profile {profile.name} opts (enforced: {profile.enforce}): {profile.opts}', sub='init')
			enforced = profile.enforce or False
			description = profile.description or ''

			# Merge opts (enforced overrides user opts; otherwise user opts win)
			if enforced:
				profile_opts.update(profile.opts)
			else:
				profile_opts.update({k: self.run_opts.get(k) or v for k, v in profile.opts.items()})

			# Merge drivers (list): always additive (hooks cannot be unregistered once loaded)
			drivers = list(profile.drivers) if profile.drivers else []
			if drivers:
				profile_drivers.extend(drivers)

			# Merge exporters (list): enforced replaces; otherwise union with user/config exporters
			exporters = list(profile.exporters) if profile.exporters else []
			if exporters:
				if enforced:
					profile_exporters = list(exporters)
				else:
					current = self.run_opts.get('output')
					if isinstance(current, str):
						current = [e for e in current.split(',') if e]
					base = profile_exporters if profile_exporters is not None else (current or [])
					profile_exporters = list(dict.fromkeys(base + exporters))

			# Print loaded profile info
			if self.print_profiles:
				msg = f'Loaded profile [bold pink3]{profile.name}[/]'
				if description:
					msg += f' ([dim]{description}[/])'
				if enforced:
					msg += ' [bold red](enforced)[/]'
				profile_fields = dict(profile.opts)
				if drivers:
					profile_fields['drivers'] = drivers
				if exporters:
					profile_fields['exporters'] = exporters
				profile_opts_str = ', '.join([f'[bold yellow3]{k}[/]=[dim yellow3]{v}[/]' for k, v in profile_fields.items()])  # noqa: E501
				msg += rf' \[[dim]{profile_opts_str}[/]]'
				self._print(Info(message=msg), rich=True)

		# Apply opts
		if profile_opts:
			self.run_opts.update(profile_opts)

		# Apply exporters (consumed from run_opts['output'] right after profile resolution)
		if profile_exporters is not None:
			self.debug(f'profile exporters -> {profile_exporters}', sub='init')
			self.run_opts['output'] = ','.join(profile_exporters)

		# Apply drivers (load + register hooks; context['drivers'] is reused by worker __setstate__)
		if profile_drivers:
			self._apply_profile_drivers(profile_drivers)

		return templates

	def _apply_profile_drivers(self, drivers):
		"""Load and register driver hooks specified by profiles.

		Drivers are added to ``context['drivers']`` (deduped) so their hooks are also
		re-loaded on Celery workers via :meth:`Runner.__setstate__`. Hooks are only loaded
		for drivers not already present, since CLI-provided drivers are already registered.

		Args:
			drivers (list[str]): Driver names specified by profiles.
		"""
		from secator.loader import discover_external_drivers, get_available_drivers
		from secator.utils import deep_merge_dicts

		existing = list(self.context.get('drivers', []))
		new_drivers = [d for d in dict.fromkeys(drivers) if d not in existing]
		if not new_drivers:
			return
		discover_external_drivers()
		supported = get_available_drivers()
		hooks_list = []
		validated = []
		for driver in new_drivers:
			if driver not in supported:
				self._print(Warning(message=f'Profile driver "{driver}" is not supported - skipping.'), rich=True)
				continue
			if driver in ADDONS_ENABLED and not ADDONS_ENABLED[driver]:
				self._print(Warning(message=f'Profile driver "{driver}" requires the "{driver}" addon: run `secator install addons {driver}` - skipping.'), rich=True)  # noqa: E501
				continue
			driver_hooks = import_dynamic(f'secator.hooks.{driver}', 'HOOKS')
			if driver_hooks is None:
				self._print(Warning(message=f'Missing "secator.hooks.{driver}.HOOKS" - skipping.'), rich=True)
				continue
			validated.append(driver)
			hooks_list.append(driver_hooks)
		if not validated:
			return
		self.debug(f'profile drivers -> {validated}', sub='init')
		merged_hooks = deep_merge_dicts(*hooks_list)
		self.register_hooks(merged_hooks)
		self._hooks = deep_merge_dicts(self._hooks, merged_hooks)
		self.context['drivers'] = list(dict.fromkeys(existing + validated))

	@classmethod
	def get_func_path(cls, func):
		"""Get the full symbolic path of a function or method, including staticmethods, using function and method
		attributes.

		Args:
			func (function, method, or staticmethod): A function or method object.
		"""
		if hasattr(func, '__self__'):
			if func.__self__ is not None:
				# It's a method bound to an instance
				class_name = func.__self__.__class__.__name__
				return f'{func.__module__}.{class_name}.{func.__name__}'
			else:
				# It's a method bound to a class (class method)
				class_name = func.__qualname__.rsplit('.', 1)[0]
				return f'{func.__module__}.{class_name}.{func.__name__}'
		else:
			# Handle static and regular functions
			if '.' in func.__qualname__:
				# Static method or a function defined inside a class
				class_name, func_name = func.__qualname__.rsplit('.', 1)
				return f'{func.__module__}.{class_name}.{func_name}'
			else:
				# Regular function not attached to a class
				return f'{func.__module__}.{func.__name__}'
