import datetime
import os
import re
import sys

from collections import OrderedDict
from contextlib import nullcontext

import psutil
from click.core import ParameterSource
import rich_click as click
from rich.console import Console

from secator.config import CONFIG
from secator.click import CLICK_LIST
from secator.definitions import ADDONS_ENABLED
from secator.runners import Scan, Task, Workflow
from secator.template import get_config_options
from secator.tree import build_runner_tree, prune_runner_tree
from secator.utils import deduplicate, expand_input, get_command_category
from secator.loader import get_configs_by_type, get_available_drivers, get_available_exporters, apply_default_drivers
from secator.completion import complete_profiles, complete_workspaces, complete_drivers, complete_exporters


WORKSPACES = next(os.walk(CONFIG.dirs.reports))[1]
WORKSPACES_STR = '|'.join([f'[dim yellow3]{_}[/]' for _ in WORKSPACES])
PROFILES_STR = ','.join([f'[dim yellow3]{_.name}[/]' for _ in get_configs_by_type('profile')])
DRIVERS_STR = ','.join([f'[dim yellow3]{_}[/]' for _ in ['local'] + get_available_drivers()])
DRIVER_DEFAULTS_STR = ','.join(CONFIG.drivers.defaults) if CONFIG.drivers.defaults else None
PROFILE_DEFAULTS_STR = ','.join(CONFIG.profiles.defaults) if CONFIG.profiles.defaults else None
WORKSPACE_DEFAULT_STR = CONFIG.workspaces.current if CONFIG.workspaces.current else 'default'
EXPORTERS_STR = ','.join([f'[dim yellow3]{_}[/]' for _ in get_available_exporters()])

CLI_OUTPUT_OPTS = {
	'output': {'type': str, 'default': None, 'help': f'Output options [{EXPORTERS_STR}] [dim orange4](comma-separated)[/]', 'short': 'o', 'shell_complete': complete_exporters},  # noqa: E501
	'fmt': {'default': '', 'short': 'fmt', 'internal_name': 'print_format', 'help': 'Output formatting string'},
	'json': {'is_flag': True, 'short': 'json', 'internal_name': 'print_json', 'default': False, 'help': 'Print items as JSON lines'},  # noqa: E501
	'raw': {'is_flag': True, 'short': 'raw', 'internal_name': 'print_raw', 'default': False, 'help': 'Print items in raw format'},  # noqa: E501
	'stat': {'is_flag': True, 'short': 'stat', 'internal_name': 'print_stat', 'default': False, 'help': 'Print runtime statistics'},  # noqa: E501
	'quiet': {'is_flag': True, 'short': 'q', 'default': not CONFIG.cli.show_command_output, 'opposite': 'verbose', 'help': 'Hide or show original command output'},  # noqa: E501
	'yaml': {'is_flag': True, 'short': 'yaml', 'default': False, 'help': 'Show runner yaml'},
	'tree': {'is_flag': True, 'short': 'tree', 'default': False, 'help': 'Show runner tree'},
	'dry_run': {'is_flag': True, 'short': 'dry', 'default': False, 'help': 'Show dry run'},
	'process': {'is_flag': True, 'short': 'ps', 'default': True, 'help': 'Enable / disable secator processing', 'reverse': True},  # noqa: E501
	'version': {'is_flag': True, 'help': 'Show runner version'},
}

CLI_EXEC_OPTS = {
	'workspace': {'type': str, 'default': WORKSPACE_DEFAULT_STR, 'help': f'Workspace [{WORKSPACES_STR}|[dim orange4]<new>[/]]', 'short': 'ws', 'shell_complete': complete_workspaces},  # noqa: E501
	'profiles': {'type': str, 'help': f'Profiles [{PROFILES_STR}] [dim orange4](comma-separated)[/]', 'default': PROFILE_DEFAULTS_STR, 'short': 'pf', 'shell_complete': complete_profiles},  # noqa: E501
	'driver': {'type': str, 'help': f'Drivers [{DRIVERS_STR}] [dim orange4](comma-separated)[/]', 'default': DRIVER_DEFAULTS_STR, 'shell_complete': complete_drivers},  # noqa: E501
	'sync': {'is_flag': True, 'help': 'Run tasks locally or in worker', 'opposite': 'worker'},
	'remote': {'is_flag': True, 'default': False, 'help': 'Run on the workers behind the configured API [dim](api addon)[/]'},  # noqa: E501
	'detach': {'is_flag': True, 'default': False, 'help': 'With --remote: print the run id and return without following the run'},  # noqa: E501
	'no_poll': {'is_flag': True, 'short': 'np', 'default': False, 'help': 'Do not live poll for tasks results when running in worker'},  # noqa: E501
	'enable_pyinstrument': {'is_flag': True, 'short': 'pyinstrument', 'default': False, 'help': 'Enable pyinstrument profiling'},  # noqa: E501
	'enable_memray': {'is_flag': True, 'short': 'memray', 'default': False, 'help': 'Enable memray profiling'},
}

CLI_TYPE_MAPPING = {
	'str': str,
	'list': CLICK_LIST,
	'int': int,
	'float': float,
	# 'choice': click.Choice,
	# 'file': click.Path(exists=True, file_okay=True, dir_okay=False, readable=True),
	# 'dir': click.Path(exists=True, file_okay=False, dir_okay=True, readable=True),
	# 'path': click.Path(exists=True, file_okay=True, dir_okay=True, readable=True),
	# 'url': click.URL,
}

DEFAULT_CLI_OPTIONS = list(CLI_OUTPUT_OPTS.keys()) + list(CLI_EXEC_OPTS.keys())


def decorate_command_options(opts):
	"""Add click.option decorator to decorate click command.

	Args:
		opts (dict): Dict of command options.

	Returns:
		function: Decorator.
	"""

	def decorator(f):
		reversed_opts = OrderedDict(list(opts.items())[::-1])
		# Pre-pass in original order to assign each short opt to its first claimant.
		# This ensures global options (defined first) take priority over task/workflow options.
		short_opt_owner = {}
		for opt_name, opt_conf in opts.items():
			short_opt = opt_conf.get('short')
			short = f'-{short_opt}' if short_opt else f'-{opt_name}'
			primary_short = short.split('/')[0]
			if primary_short not in short_opt_owner:
				short_opt_owner[primary_short] = opt_name
		for opt_name, opt_conf in reversed_opts.items():
			conf = opt_conf.copy()
			short_opt = conf.pop('short', None)
			internal = conf.pop('internal', False)
			display = conf.pop('display', True)
			internal_name = conf.pop('internal_name', None)
			if internal and not display:
				continue
			conf.pop('shlex', None)
			conf.pop('meta', None)
			conf.pop('supported', None)
			conf.pop('process', None)
			conf.pop('pre_process', None)
			conf.pop('requires_sudo', None)
			conf.pop('sensitive', None)
			conf.pop('warning', None)
			conf.pop('prefix', None)
			choices = conf.pop('choices', None)
			applies_to = conf.pop('applies_to', None)
			default_from = conf.pop('default_from', None)
			reverse = conf.pop('reverse', False)
			opposite = conf.pop('opposite', None)
			# Keep shell_complete in conf - it's a valid click.option parameter
			long = f'--{opt_name}'
			short = f'-{short_opt}' if short_opt else f'-{opt_name}'
			conf['help'] = conf.get('help', '')
			if reverse:
				if opposite:
					long += f'/--{opposite}'
					short += f'/-{opposite}' if len(short) > 2 else f'/-{opposite[0]}'
					conf['help'] = conf['help'].replace(opt_name, f'{opt_name} / {opposite}')
				else:
					long += f'/--no-{opt_name}'
					short += f'/-n{short_opt}' if short_opt else f'/-n{opt_name}'
			if applies_to:
				applies_to_str = ', '.join(f'[bold yellow3]{_}[/]' for _ in applies_to)
				conf['help'] += rf' \[[dim]{applies_to_str}[/]]'
			if default_from:
				conf['help'] += rf' \[[dim]default from: [dim yellow3]{default_from}[/][/]]'
			if choices:
				choices_str = ', '.join([f'[dim yellow3]{c}[/]' for c in choices])
				conf['help'] += rf' \[[dim]choices: {choices_str}[/]]'
			# Deduplicate short opts: only include short form if this option is the first claimant.
			# Earlier-defined options (exec/output globals) take priority over task/workflow options.
			primary_short = short.split('/')[0]
			if short_opt_owner.get(primary_short) == opt_name:
				args = [long, short]
			else:
				args = [long]
			if internal_name:
				args.append(internal_name)
			f = click.option(*args, **conf)(f)
		return f

	return decorator


def generate_cli_subcommand(cli_endpoint, func, **opts):
	return cli_endpoint.command(**opts)(func)


def register_runner(cli_endpoint, config):
	name = config.name
	input_types = []
	command_opts = {
		'no_args_is_help': True,
		'context_settings': {
			'ignore_unknown_options': False,
			'allow_extra_args': False,
		},
	}

	if cli_endpoint.name == 'scan':
		runner_cls = Scan
		short_help = config.description or ''
		short_help += f' [dim]alias: {config.alias}' if config.alias else ''
		command_opts.update({'name': name, 'short_help': short_help, 'no_args_is_help': False})
		input_types = config.input_types

	elif cli_endpoint.name == 'workflow':
		runner_cls = Workflow
		short_help = config.description or ''
		short_help = f'{short_help:<55} [dim](alias)[/][bold cyan] {config.alias}' if config.alias else ''
		command_opts.update({'name': name, 'short_help': short_help, 'no_args_is_help': False})
		input_types = config.input_types

	elif cli_endpoint.name == 'task':
		runner_cls = Task
		task_cls = Task.get_task_class(config.name)
		task_category = get_command_category(task_cls)
		short_help = f'[magenta]{task_category:<25}[/] {task_cls.__doc__}'
		command_opts.update({'name': name, 'short_help': short_help, 'no_args_is_help': False})
		input_types = task_cls.input_types
	else:
		raise ValueError(f'Unrecognized runner endpoint name {cli_endpoint.name}')
	input_types_str = '|'.join(input_types) if input_types else 'targets'
	default_inputs = None if config.default_inputs == {} else config.default_inputs
	input_required = default_inputs is None
	# input_required = False
	options = get_config_options(
		config,
		exec_opts=CLI_EXEC_OPTS,
		output_opts=CLI_OUTPUT_OPTS,
		type_mapping=CLI_TYPE_MAPPING,
	)

	# TODO: maybe allow this in the future
	# def get_unknown_opts(ctx):
	# 	return {
	# 		(ctx.args[i][2:]
	# 		if str(ctx.args[i]).startswith("--") \
	# 		else ctx.args[i][1:]): ctx.args[i+1]
	# 		for i in range(0, len(ctx.args), 2)
	# 	}

	@click.argument('inputs', metavar=input_types_str, required=False)
	@decorate_command_options(options)
	@click.pass_context
	def func(ctx, **opts):
		console = Console()
		version = opts['version']
		sync = opts['sync']
		ws = opts.pop('workspace')
		driver = opts.pop('driver', '')
		quiet = opts['quiet']
		dry_run = opts['dry_run']
		yaml = opts['yaml']
		tree = opts['tree']
		context = {'workspace_name': ws, 'workspace_id': ws}
		enable_pyinstrument = opts['enable_pyinstrument']
		enable_memray = opts['enable_memray']
		contextmanager = nullcontext()
		process = None

		# Set dry run
		ctx.obj['dry_run'] = dry_run
		ctx.obj['input_types'] = input_types
		ctx.obj['input_required'] = input_required
		ctx.obj['default_inputs'] = default_inputs

		# Show version
		if version:
			if not cli_endpoint.name == 'task':
				console.print(f'[bold red]Version information is not available for {cli_endpoint.name}.[/]')
				sys.exit(1)
			data = task_cls.get_version_info()
			current = data['version']
			latest = data['latest_version']
			installed = data['installed']
			if not installed:
				console.print(f'[bold red]{task_cls.__name__} is not installed.[/]')
			else:
				console.print(f'{task_cls.__name__} version: [bold green]{current}[/] (recommended: [bold green]{latest}[/])')
			sys.exit(0)

		# Show runner yaml
		if yaml:
			config.print()
			sys.exit(0)

		# Show runner tree
		if tree:
			tree_opts = dict(opts)
			profiles_str = tree_opts.get('profiles') or ''
			profile_names = [p.strip() for p in profiles_str.split(',') if p.strip()]
			for dp in CONFIG.profiles.defaults or []:
				if dp not in profile_names:
					profile_names.append(dp)
			if profile_names:
				for profile in get_configs_by_type('profile'):
					if profile.name not in profile_names:
						continue
					for k, v in profile.opts.items():
						if profile.enforce or not tree_opts.get(k):
							tree_opts[k] = v
			tree = build_runner_tree(config)
			raw_inputs = tree_opts.get('inputs')
			tree_inputs = [raw_inputs] if isinstance(raw_inputs, str) else (raw_inputs or [])
			prune_runner_tree(tree, tree_opts, tree_inputs)
			console.print(tree.render_tree())
			sys.exit(0)

		# TODO: maybe allow this in the future
		# unknown_opts = get_unknown_opts(ctx)
		# opts.update(unknown_opts)

		inputs = opts.pop('inputs')
		is_ai = getattr(config, 'name', '') == 'ai'
		ai_task = is_ai and cli_endpoint.name == 'task'  # not the `ai` scan
		# The ai task's `local_flags` (setup wizard, model check, listings) run here: no runner, no worker.
		if ai_task and any(opts.get(flag) for flag in task_cls.local_flags):
			if not ADDONS_ENABLED['ai']:
				console.print('[bold red]Missing ai addon: please run "secator install addons ai".[/]')
				sys.exit(1)
			from secator.ai import setup
			if opts['setup']:
				setup.setup_ai()
				return
			if opts['test']:
				from secator.ai.check import check_ai
				sys.exit(0 if check_ai(opts['model'], opts['api_base'], opts['api_key']) else 1)
			try:
				if opts['modes']:
					from secator.ai.mode import print_modes
					print_modes('' if opts['modes'] == 'all' else opts['modes'])
				elif opts['providers']:
					setup.print_providers()
				else:
					setup.print_models('' if opts['models'] == 'all' else opts['models'])
			except ValueError as e:
				raise click.UsageError(str(e))
			return
		# No model configured: an interactive terminal is walked through the setup, then the run goes on.
		from secator.definitions import IN_WORKER
		unconfigured = ai_task and ADDONS_ENABLED['ai'] and not (opts['model'] or opts['show_prompt'] or opts['show_map'])
		if unconfigured and sys.stdin.isatty() and sys.stdout.isatty() and not IN_WORKER:
			console.print('[bold orange3]No AI model configured yet: starting `secator ai --setup`.[/]')
			from secator.ai.setup import setup_ai
			opts['model'] = setup_ai()
			if not opts['model']:
				sys.exit(1)
			if ctx.get_parameter_source('intent_model') in (None, ParameterSource.DEFAULT):  # not --intent-model
				opts['intent_model'] = CONFIG.addons.ai.intent_model  # saved by the setup

		# Expand input (`ai --show-map` takes none: never wait on stdin for it)
		inputs = [] if opts.get('show_map', False) else expand_input(inputs, ctx)

		# Run on the workers behind the configured API: nothing runs locally, no local driver or hook.
		remote, detach = opts.pop('remote'), opts.pop('detach')
		if detach and not remote:
			console.print('[bold red]--detach can only be used with --remote.[/]')
			sys.exit(1)
		if remote:
			from click.core import ParameterSource
			from secator.remote import run_remote

			# Only what was passed on the command line travels: local defaults stay local.
			local_opts = {conf.get('internal_name', name) for name, conf in {**CLI_OUTPUT_OPTS, **CLI_EXEC_OPTS}.items()}
			run_opts = {
				k: v for k, v in opts.items()
				if k not in local_opts and ctx.get_parameter_source(k) == ParameterSource.COMMANDLINE
			}
			if ctx.get_parameter_source('profiles') == ParameterSource.COMMANDLINE:
				run_opts['profiles'] = [p.strip() for p in opts['profiles'].split(',') if p.strip()]
			sys.exit(run_remote(config, inputs, opts, run_opts, ws, detach=detach))

		# Build hooks from driver name
		hooks = []
		drivers = driver.split(',') if driver else []
		drivers = list(dict.fromkeys(CONFIG.drivers.defaults + drivers))
		# 'local' is a sentinel meaning "no remote drivers": it overrides the configured
		# defaults so a run can opt out of e.g. the default api driver and stay local.
		if 'local' in drivers:
			drivers = []
		# json = implicit local default: guarantee a queryable store when no store
		# backend (mongodb/sqlite/api driver) is otherwise active.
		drivers = apply_default_drivers(drivers)
		supported_drivers = get_available_drivers()
		context['drivers'] = []
		for driver in drivers:
			if driver in supported_drivers:
				if driver in ADDONS_ENABLED and not ADDONS_ENABLED[driver]:
					console.print(f'[bold red]Missing "{driver}" addon: please run `secator install addons {driver}`[/].')
					sys.exit(1)
				from secator.utils import import_dynamic

				driver_hooks = import_dynamic(f'secator.hooks.{driver}', 'HOOKS')
				if driver_hooks is None:
					console.print(f'[bold red]Missing "secator.hooks.{driver}.HOOKS".[/]')
					sys.exit(1)
				hooks.append(driver_hooks)
				context['drivers'].append(driver)
			else:
				supported_drivers_str = ', '.join([f'[bold green]{_}[/]' for _ in supported_drivers])
				console.print(f'[bold red]Driver "{driver}" is not supported.[/]')
				console.print(f'Supported drivers: {supported_drivers_str}')
				sys.exit(1)

		if 'api' in context['drivers']:
			try:
				# Resolve the workspace (name or id) to its real id so runners/findings
				# are tagged with the ObjectId. The runner may carry workspace_id as a
				# name, so it is re-resolved in secator.hooks.api too.
				from secator.hooks.api import resolve_workspace

				workspace_id, workspace_name = resolve_workspace(context.get('workspace_id'))
				context['workspace_id'] = workspace_id
				context['workspace_name'] = workspace_name
			except Exception as e:
				console.print(f'[bold red]Error getting workspace from API: {e}.[/]')
				sys.exit(1)

		if enable_pyinstrument or enable_memray:
			if not ADDONS_ENABLED['trace']:
				console.print('[bold red]Missing "trace" addon: please run `secator install addons trace`[/].')
				sys.exit(1)
			import memray

			output_file = f'trace_memray_{datetime.datetime.now().strftime("%Y%m%d_%H%M%S")}.bin'
			contextmanager = memray.Tracker(output_file)

		from secator.utils import deep_merge_dicts

		hooks = deep_merge_dicts(*hooks)

		# Resolve the `ai` front-end BEFORE deciding sync/worker: the TUI drives the task
		# in-process (sync), and `--show-prompt` is a local plain-console flow — neither
		# dispatches to a worker, so they must not trigger the worker/redis checks below.
		# The TUI only forces local when it will ACTUALLY launch (a real TTY, not a worker, not
		# piped) — a non-TTY `ai <target>` run still dispatches to the worker as usual.
		import sys as _sys
		# `ai --show-map` only reads the store and prints to the terminal: no runner, no write.
		if is_ai and opts.get('show_map', False):
			task_cls.show_map(context, resume=opts.get('resume', False))
			return
		wants_tui = (
			ai_task and not opts.get('headless', False) and not opts.get('show_prompt', False)
		)
		tui_will_launch = wants_tui and not IN_WORKER and getattr(_sys.stdout, 'isatty', lambda: False)()
		ai_local = is_ai and (opts.get('show_prompt', False) or tui_will_launch)

		# Enable sync or not
		# Some task invocations are interactive/local-only (e.g. any TUI run) and
		# must never be dispatched to a worker, even when one is alive.
		force_local = (cli_endpoint.name == 'task' and task_cls.requires_local_execution(inputs, opts)) or ai_local
		if sync or dry_run or force_local:
			sync = True
		else:
			from secator.celery import is_celery_worker_alive

			worker_alive = is_celery_worker_alive()
			if not worker_alive and not sync:
				sync = True
			else:
				sync = False
				broker_protocol = CONFIG.celery.broker_url.split('://')[0]
				backend_protocol = CONFIG.celery.result_backend.split('://')[0]
				redis_required = broker_protocol == 'redis' or backend_protocol == 'redis'
				if CONFIG.celery.broker_url and redis_required and not ADDONS_ENABLED['redis']:
					Console().print('[bold red]Missing `redis` addon: please run `secator install addons redis`[/].')
					sys.exit(1)

		from secator.utils import debug

		debug('Run options', obj=opts, sub='cli')

		# Set run options
		opts.update(
			{
				'print_cmd': True,
				'print_item': True,
				'print_line': True,
				'print_progress': True,
				'print_profiles': True,
				'print_start': True,
				'print_target': True,
				'print_end': True,
				'print_remote_info': not sync,
				'piped_input': ctx.obj['piped_input'],
				'piped_output': ctx.obj['piped_output'],
				'caller': 'cli',
				'sync': sync,
				'quiet': quiet,
			}
		)

		# Textual TUI for the ai task (local interactive). `tui_will_launch` was resolved above
		# (on by default; `--headless` opts out; never for `--show-prompt`; only on a
		# real TTY, not piped/worker). It owns the screen and drives the runner itself, so
		# branch BEFORE the console-capturing block. Falls back to console if textual is absent.
		if tui_will_launch:
			try:
				from secator.tui.ai import run_ai_tui
			except ImportError:
				console.print('[yellow3]TUI needs textual (`pip install textual`); using console. Use --headless to silence.[/]')  # noqa: E501
			else:
				run_ai_tui(runner_cls, config, inputs, opts, hooks, context)
				return

		# Start runner
		with contextmanager:
			if enable_memray:
				process = psutil.Process()
				console.print(f'[bold yellow3]Initial RAM Usage: {process.memory_info().rss / 1024**2} MB[/]')
			item_count = 0
			runner = runner_cls(config, inputs, run_opts=opts, hooks=hooks, context=context)
			for item in runner:
				del item
				item_count += 1
				if process and item_count % 100 == 0:
					console.print(f'[bold yellow3]RAM Usage: {process.memory_info().rss / 1024**2} MB[/]')

		if enable_memray:
			console.print(f'[bold green]Memray output file: {output_file}[/]')
			os.system(f'memray flamegraph {output_file}')

	generate_cli_subcommand(cli_endpoint, func, **command_opts)
	generate_rich_click_opt_groups(cli_endpoint, name, input_types, options)


def generate_rich_click_opt_groups(cli_endpoint, name, input_types, options):
	sortorder = {
		'Execution': 0,
		'Output': 1,
		'Meta': 2,
		'Config.*': 3,
		'Shared task': 4,
		'Task.*': 5,
		'Workflow.*': 6,
		'Scan.*': 7,
	}

	def match_sort_order(prefix):
		for k, v in sortorder.items():
			if re.match(k, prefix):
				return v
		return 8

	prefixes = deduplicate([opt['prefix'] for opt in options.values()])
	prefixes = sorted(prefixes, key=match_sort_order)
	opt_group = [
		{
			'name': 'Targets',
			'options': input_types or [],  # None = any input type
		},
	]
	for prefix in prefixes:
		prefix_opts = [opt for opt, conf in options.items() if conf['prefix'] == prefix]
		if prefix not in ['Execution', 'Output']:
			prefix_opts = sorted(prefix_opts)
		opt_names = [f'--{opt_name}' for opt_name in prefix_opts]
		if prefix == 'Output':
			opt_names.append('--help')
		opt_group.append({'name': prefix + ' options', 'options': opt_names})
	aliases = [cli_endpoint.name, *cli_endpoint.aliases]
	for alias in aliases:
		endpoint_name = f'secator {alias} {name}'
		click.rich_click.OPTION_GROUPS[endpoint_name] = opt_group
