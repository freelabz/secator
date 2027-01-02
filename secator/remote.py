"""Remote runs: execute a task, workflow or scan on the workers behind the configured API (api addon).

`--remote` runs nothing locally. The runner payload is sent to the API, which is asked to execute it,
then the run is followed through the API: its status is read with the api query backend and the items
it stores are printed as they come.
"""
import json
import os

from time import sleep

from rich.errors import MarkupError

from secator.config import CONFIG
from secator.definitions import STATE_COLORS
from secator.output_types import FINDING_TYPES, OUTPUT_TYPES, Error, Info, Warning
from secator.rich import console, console_stdout
from secator.utils import rich_escape

PAGE_SIZE = 100
MAX_READ_FAILURES = 5  # consecutive failed status reads before giving up on following the run
FINAL_STATUSES = ('SUCCESS', 'FAILURE', 'STOPPED', 'REVOKED', 'CANCELLED')
EXIT_INTERRUPTED = 130


def get_refusal(config, inputs, opts, run_opts):
	"""Why this invocation cannot run remotely, or None.

	First version: nothing local travels with the run (files, report folders), so anything that
	needs the local filesystem is refused. The local path check is best effort: a target or a string
	option value that exists locally is refused, a path that does not exist is sent as it is.

	Args:
		config (TemplateLoader): Runner config.
		inputs (list): Expanded targets.
		opts (dict): All CLI options.
		run_opts (dict): Options passed on the command line, sent with the run.

	Returns:
		str | None: Refusal message.
	"""
	if opts.get('sync'):
		return '--remote and --sync are mutually exclusive: a run is either local or remote.'
	if opts.get('dry_run'):
		return '--remote does not support --dry-run.'
	if not (CONFIG.addons.api.url and CONFIG.addons.api.key):
		return '--remote needs the api addon: set addons.api.url and addons.api.key (`secator config set`).'
	if opts.get('output'):
		return '--remote does not support -o / --output: a remote run writes no local report.'
	if opts.get('print_format'):
		return '--remote does not support -fmt yet.'
	if config.name == 'ai':
		return '--remote does not support the interactive ai task.'
	inputs = [inputs] if isinstance(inputs, str) else inputs
	local = [target for target in inputs or [] if _is_local_path(target)]
	if local:
		return f'--remote cannot send local paths as targets (remote workers cannot read them): {", ".join(local)}'
	for name, value in run_opts.items():
		values = value if isinstance(value, (list, tuple)) else value.split(',') if isinstance(value, str) else []
		local = [v for v in values if _is_local_path(v)]
		if local:
			return (
				f'--remote cannot send the local path passed to --{name} '
				f'(remote workers cannot read it): {", ".join(local)}'
			)
	return None


def _is_local_path(value):
	return isinstance(value, str) and bool(value) and os.path.exists(os.path.expanduser(value))


def run_remote(config, inputs, opts, run_opts, workspace, detach=False):
	"""Run a task, workflow or scan on the workers behind the configured API, and follow it.

	Args:
		config (TemplateLoader): Runner config.
		inputs (list): Expanded targets.
		opts (dict): All CLI options (print options are read from it).
		run_opts (dict): Options passed on the command line, sent with the run.
		workspace (str): Workspace name or id.
		detach (bool): Return once the run is created, without following it.

	Returns:
		int: Process exit code (0 when the run succeeded, or was created with `detach`).
	"""
	refusal = get_refusal(config, inputs, opts, run_opts)
	if refusal:
		console.print(Error(message=refusal))
		return 1

	# Same request helper and endpoints as the api driver (imported late: it reads the api addon config).
	from secator.hooks import api
	from secator.query.api import ApiBackend
	runner_type = config.type
	runner_id = None
	runner, failures, seen, offset = {}, 0, set(), 0
	try:
		workspace_id, workspace_name = api.resolve_workspace(workspace)
		console.print(Info(message=(
			f'{runner_type.capitalize()} [bold magenta]{config.name}[/] runs remotely on the workers behind '
			f'{rich_escape(CONFIG.addons.api.url)} (nothing runs locally, the run may consume remote quota)'
		)))
		result = api._make_request('POST', api.API_RUNNER_CREATE_ENDPOINT, {
			'name': config.name,
			'targets': [inputs] if isinstance(inputs, str) else list(inputs or []),
			'run_opts': run_opts,
			'config': config.toDict(),
			# No driver declared: the API stores the results of the runs it executes itself.
			'context': {'workspace_id': workspace_id, 'workspace_name': workspace_name, 'drivers': []},
			'execute_on': 'workers',
		}) or {}
		runner_id = result.get('id')
		if not runner_id or ('celery_id' in result and not result['celery_id']):
			console.print(Error(message='Remote run not started: the API did not send it to its workers.'))
			return 1
		console.print(Info(message=f'Remote {runner_type} created: {runner_id}'))
		if detach:
			print(runner_id)
			return 0

		backend = ApiBackend(workspace_id, context={'workspace_id': workspace_id, 'workspace_name': workspace_name})
		query = {f'_context.{runner_type}_id': runner_id}
		while True:
			runner = backend.get_runner(runner_id, runner_type) or {}
			failures = 0 if runner else failures + 1
			if failures >= MAX_READ_FAILURES:
				raise RuntimeError('its status cannot be read')
			done = bool(runner.get('done')) or runner.get('status') in FINAL_STATUSES
			if runner:
				# Once the run is done, read its items again from the start (an earlier page may have
				# been incomplete), and do not take a failed read for "no more items".
				offset = _print_new_items(backend, query, seen, opts, offset=0 if done else offset, strict=done)
			if done:
				break
			sleep(CONFIG.runners.poll_frequency)
	except KeyboardInterrupt:
		if not runner_id:
			console.print(Warning(message='Interrupted while creating the remote run: it may have been created.'))
			return EXIT_INTERRUPTED
		console.print(Warning(message=f'Interrupted: asking the API to stop remote {runner_type} {runner_id}'))
		try:
			api._make_request('GET', CONFIG.addons.api.runner_stop_endpoint.format(
				runner_id=runner_id, runner_type=runner_type))
		except Exception as e:
			console.print(Error(message=f'Remote run not stopped: {rich_escape(str(e))}'))
		return EXIT_INTERRUPTED
	except Exception as e:  # API refusal at creation, or e.g. an API key revoked while following
		if not runner_id:
			console.print(Error(message=f'Remote run not created: {rich_escape(str(e))}'))
		else:
			console.print(Error(message=(
				f'Remote {runner_type} {runner_id} is no longer followed ({rich_escape(str(e))}): '
				'it may still be running remotely.'
			)))
		return 1

	for error in runner.get('errors') or []:
		message = error.get('message', str(error)) if isinstance(error, dict) else str(error)
		console.print(Error(message=rich_escape(message)))
	status = runner.get('status')
	console.print(Info(message=(
		f'Remote {runner_type} [bold magenta]{config.name}[/] finished with status '
		f'[bold {STATE_COLORS.get(status, "red")}]{rich_escape(str(status))}[/] and returned [bold]{len(seen)}[/] items'
	)))
	return 0 if status == 'SUCCESS' else 1


def _print_new_items(backend, query, seen, opts, offset=0, strict=False):
	"""Print the stored items of the run that were not printed yet, reading the store from `offset`.

	Args:
		backend (ApiBackend): Api query backend.
		query (dict): Query matching the items of the run.
		seen (set): Ids of the items already printed (updated).
		opts (dict): CLI options (print options).
		offset (int): Number of stored items to skip.
		strict (bool): Raise when a read fails, instead of taking it for an empty page.

	Returns:
		int: Offset to read from next time.
	"""
	types = {cls.get_name(): cls for cls in OUTPUT_TYPES}
	safe_query = backend._merge_query(query, scope_only=True)
	while True:
		page = backend._search_items(safe_query, limit=PAGE_SIZE, offset=offset, raise_errors=strict)
		if not page:
			return offset
		offset += len(page)
		for item in page:
			item.pop('_id', None)  # the API's own id, not part of the output type
			_type, _uuid = item.get('_type'), item.get('_uuid')
			# Same per-type switches as a local run (e.g. stats are only printed with --stat).
			if (_uuid and _uuid in seen) or _type not in types or not opts.get(f'print_{_type}', True):
				continue
			seen.add(_uuid)
			if opts.get('print_json'):
				print(json.dumps(item, default=str))
				continue
			try:
				loaded = types[_type].load(item)
			except TypeError:
				continue
			# Like a local run: findings on stdout, the rest (targets, infos, errors...) on stderr.
			finding = type(loaded) in FINDING_TYPES
			if opts.get('print_raw'):
				if finding:
					print(str(loaded))
				continue
			out = console_stdout if finding else console
			try:
				out.print(loaded, highlight=False, soft_wrap=True)
			except MarkupError:  # stray markup in the item content: print it literally
				out.print(str(loaded), highlight=False, soft_wrap=True, markup=False)
