import copy
import getpass
import logging
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading

from time import time

import psutil
from fp.fp import FreeProxy

from secator.definitions import OPT_NOT_SUPPORTED, OPT_PIPE_INPUT, OPT_SPACE_SEPARATED
from secator.config import CONFIG
from secator.output_types import Info, Warning, Error, Stat
from secator.runners import Runner
from secator.runners._base import REDACTED_OPT_VALUE
from secator.runners._helpers import apply_task_overrides, chunking_needed, get_task_overrides
from secator.template import TemplateLoader
from secator.utils import debug, rich_escape as _s, signal_to_name, strip_ansi


logger = logging.getLogger(__name__)

# Serialize interactive sudo prompts and cache the verified password for the process lifetime.
# Under the gevent worker (default -c 100) many tasks call getpass on the same tty at once and
# corrupt its termios state (issue #1332); the lock prompts one at a time and the cache lets the
# rest reuse the password instead of re-prompting. threading.Lock is gevent-cooperative once
# monkey-patched, and a plain lock otherwise.
_SUDO_PROMPT_LOCK = threading.Lock()
_SUDO_PASSWORD_CACHE = None


class Command(Runner):
	"""Base class to execute an external command."""

	# Base cmd
	cmd = None

	# Redacted copy of `cmd` for serialization/printing (sensitive opt values masked).
	# Only diverges from `cmd` when the command carries a `sensitive: True` option.
	cmd_redacted = None
	_has_sensitive_cmd_opts = False

	@property
	def cmd_for_display(self):
		"""The command to show/serialize: redacted when it carries a sensitive opt, else the real cmd.

		Use this anywhere the command is emitted (printed, streamed, persisted, dry-run Info).
		Never use it to execute — the subprocess must run `self.cmd` with the real value.
		"""
		return self.cmd_redacted if self._has_sensitive_cmd_opts else self.cmd

	# Tags
	tags = []
	# Meta options
	meta_opts = {}

	# Additional command options
	opts = {}

	# Option prefix char
	opt_prefix = '-'

	# Option key map to transform option names
	opt_key_map = {}

	# Option value map to transform option values
	opt_value_map = {}

	# Output map to transform JSON output keys
	output_map = {}

	# Delay before the first stats tick (t=0 has no interval to measure).
	first_stat_delay = 0.3

	# Run in shell if True (not recommended)
	shell = False

	# Current working directory
	cwd = None
	cwd_isolated = False

	# Extra environment variables for subprocess
	extra_env = {}

	# Output encoding
	encoding = 'utf-8'

	# Flag to take the input
	input_flag = None

	# Input path (if a file is constructed)
	input_path = None

	# Input chunk size
	input_chunk_size = CONFIG.runners.input_chunk_size

	# Flag to take a file as input
	file_flag = None
	file_eof_newline = False
	file_copy_sudo = False

	# Flag to enable output JSON
	json_flag = None

	# Flag to show version
	version_flag = None

	# Install
	install_pre = None
	install_post = None
	install_cmd_pre = None
	install_cmd = None
	install_github_bin = True
	github_handle = None
	install_github_version_prefix = ''
	install_ignore_bin = []
	install_version = None
	install_binary_name = None
	install_optional = False
	pypi_dependencies = None

	# Serializer
	item_loader = None
	item_loaders = []

	# Hooks
	hooks = [
		'on_cmd',
		'on_cmd_opts',
		'on_cmd_done',
		'on_line',
	]

	# Ignore return code
	ignore_return_code = False

	# Disable pre-exec
	disable_preexec = False

	# Sudo
	requires_sudo = False

	# Return code
	return_code = -1

	# Exit ok
	exit_ok = False

	# Output
	output = ''

	# Proxy options
	proxychains = False
	proxy_socks5 = False
	proxy_http = False

	# Print command icon
	print_cmd_icon = ':zap:'

	# Profile
	profile = 'small'

	# Max execution timeout (seconds). If None, defaults to CONFIG.celery.task_max_timeout.
	# Overridable via `secator config set tasks.overrides.<task>.max_timeout <seconds>`.
	max_timeout = None

	# Monitor-thread wake cadence (seconds) for the timeout / memory checks. None => the
	# default (CONFIG.runners.stat_update_frequency), which also governs stats emission. A
	# caller that sets a SHORT max_timeout must lower this too, otherwise the check only runs
	# every stat_update_frequency (e.g. 20s) and a sub-cadence timeout never fires before the
	# command finishes. Stats stay gated to stat_update_frequency regardless, so a small value
	# adds no stat overhead — just extra cheap timeout/memory comparisons.
	monitor_poll_interval = None

	def __init__(self, inputs=[], **run_opts):

		# Build runnerconfig on-the-fly
		config = TemplateLoader(
			input={
				'name': self.__class__.__name__,
				'type': 'task',
				'input_types': self.input_types,
				'description': run_opts.get('description', None),
			}
		)

		# Extract run opts
		hooks = run_opts.pop('hooks', {})
		caller = run_opts.get('caller', None)
		results = run_opts.pop('results', [])
		context = run_opts.pop('context', {})
		node_id = context.get('node_id', None)
		node_name = context.get('node_name', None)
		if node_id:
			config.node_id = node_id
		if node_name:
			config.node_name = context.get('node_name')
		self.skip_if_no_inputs = run_opts.pop('skip_if_no_inputs', False)
		self.enable_validators = run_opts.pop('enable_validators', True)

		# Prepare validators
		input_validators = []
		if not self.skip_if_no_inputs:
			input_validators.append(self._validate_input_nonempty)
		if not caller:
			input_validators.append(self._validate_chunked_input)
		validators = {'validate_input': input_validators}

		# Call super().__init__
		super().__init__(
			config=config,
			inputs=inputs,
			results=results,
			run_opts=run_opts,
			hooks=hooks,
			validators=validators,
			context=context,
		)

		# Cmd name
		self.cmd_name = self.__class__.cmd.split(' ')[0]

		# Inputs path
		self.inputs_path = None

		# Current working directory for cmd
		self.cwd = self.run_opts.get('cwd', None)

		# Print cmd
		self.print_cmd = self.run_opts.get('print_cmd', False)

		# TTY availability (can be explicitly disabled for non-interactive contexts)
		try:
			self.has_tty = self.run_opts.get('tty', sys.stdin.isatty())
		except (ValueError, AttributeError, OSError):
			is_not_dumb = os.environ.get('TERM', '').lower() != 'dumb'
			self.has_tty = self.run_opts.get('tty', is_not_dumb)

		# Stat update
		self.last_updated_stat = None

		# Process
		self.process = None

		# Monitor thread (lazy initialization)
		self.monitor_thread = None
		self.monitor_stop_event = None
		self.monitor_queue = None
		self.process_start_time = None
		# self.retry_count = 0  # TODO: remove this

		# Proxy config (global)
		self.proxy = self.run_opts.pop('proxy', False)
		self.configure_proxy()

		# Apply task-specific config overrides (tasks.overrides.<task>.<attr>).
		apply_task_overrides(self)

		# Build command input
		self._build_cmd_input()

		# Build command
		self._build_cmd()

		# Run on_cmd hook
		self.run_hooks('on_cmd', sub='init')

		# Add sudo to command if it is required
		if self.requires_sudo:
			self.cmd = f'sudo {self.cmd}'
			if self._has_sensitive_cmd_opts:
				self.cmd_redacted = f'sudo {self.cmd_redacted}'

		# Build item loaders
		instance_func = getattr(self, 'item_loader', None)
		item_loaders = self.item_loaders.copy()
		if instance_func:
			item_loaders.append(instance_func)
		self.item_loaders = item_loaders

	def _init_monitor_objects(self):
		"""Initialize monitor thread objects when needed (lazy initialization)."""
		if self.monitor_stop_event is None:
			self.monitor_stop_event = threading.Event()
		if self.monitor_queue is None:
			self.monitor_queue = queue.Queue()

	def toDict(self):
		res = super().toDict()
		res.update(
			{
				'cmd': self.cmd_for_display,
				'cwd': self.cwd,
				'return_code': self.return_code,
			}
		)
		return res

	def needs_chunking(self, sync):
		return chunking_needed(len(self.inputs), sync, self.input_chunk_size, self.file_flag, self.chunk)

	@classmethod
	def runtime_chunk_attrs(cls, inputs, opts):
		"""The ``input_chunk_size`` / ``file_flag`` this task sets at runtime for ``inputs`` and
		``opts`` (empty: its class attributes stand).

		A task whose ``before_init`` changes either attribute overrides this with that rule and
		applies it from ``before_init``, so ``would_chunk`` sees the same values as the built runner.
		"""
		return {}

	@classmethod
	def would_chunk(cls, inputs, sync, opts=None):
		"""``needs_chunking`` for a task that is not built yet, on ``inputs`` and ``opts``.

		Mirrors ``__init__``: the class attributes, then the task's ``runtime_chunk_attrs`` (its
		``before_init``), then ``tasks.overrides`` (applied last, so they win). Counts the distinct
		inputs: the built runner then drops the ones of an unsupported type, so this never says
		no to a runner that chunks (at worst yes to one whose dropped inputs leave a single one).
		"""
		inputs = list(dict.fromkeys(inputs if isinstance(inputs, list) else [inputs]))
		attrs = {'input_chunk_size': cls.input_chunk_size, 'file_flag': cls.file_flag}
		attrs.update(cls.runtime_chunk_attrs(inputs, opts or {}))
		overrides = get_task_overrides(cls.__name__)
		attrs.update({k: overrides[k] for k in attrs if k in overrides})
		return chunking_needed(len(inputs), sync, attrs['input_chunk_size'], attrs['file_flag'])

	@classmethod
	def delay(cls, *args, **kwargs):
		# TODO: Move this to TaskBase
		from secator.celery import run_command

		results = kwargs.get('results', [])
		kwargs['sync'] = False
		name = cls.__name__
		profile = cls.profile(kwargs) if callable(cls.profile) else cls.profile
		return run_command.apply_async(args=[results, name] + list(args), kwargs={'opts': kwargs}, queue=profile)

	@classmethod
	def s(cls, *args, **kwargs):
		# TODO: Move this to TaskBase
		from secator.celery import run_command

		profile = cls.profile(kwargs) if callable(cls.profile) else cls.profile
		return run_command.s(cls.__name__, *args, opts=kwargs).set(queue=profile)

	@classmethod
	def si(cls, *args, results=None, **kwargs):
		# TODO: Move this to TaskBase
		from secator.celery import run_command

		profile = cls.profile(kwargs) if callable(cls.profile) else cls.profile
		return run_command.si(results or [], cls.__name__, *args, opts=kwargs).set(queue=profile)

	def get_opt_value(self, opt_name, preprocess=False, process=False):
		"""Get option value as inputed by the user.

		Args:
			opt_name (str): Option name.
			preprocess (bool): Preprocess the value with the option preprocessor function if it exists.
			process (bool): Process the value with the option processor function if it exists.

		Returns:
			Any: Option value.
		"""
		return Command._get_opt_value(
			self.run_opts,
			opt_name,
			dict(self.opts, **self.meta_opts),
			opt_aliases=self.opt_aliases,
			preprocess=preprocess,
			process=process,
		)

	@classmethod
	def get_version_flag(cls):
		if cls.version_flag == OPT_NOT_SUPPORTED:
			return None
		return cls.version_flag or f'{cls.opt_prefix}version'

	@classmethod
	def get_version_info(cls, bleeding=False):
		from secator.installer import get_version_info

		return get_version_info(
			cls.cmd.split(' ')[0],
			cls.get_version_flag(),
			cls.github_handle,
			cls.install_github_version_prefix,
			cls.install_cmd,
			cls.install_version,
			bleeding=bleeding,
		)

	@classmethod
	def get_supported_opts(cls):
		# TODO: Replace this with get_command_options called on the command class
		def convert(d):
			for k, v in d.items():
				if hasattr(v, '__name__') and v.__name__ in ['str', 'int', 'float']:
					d[k] = v.__name__
			return d

		cls_opts = copy.deepcopy(cls.opts)
		opts = {k: convert(v) for k, v in cls_opts.items()}
		for k, v in opts.items():
			v['meta'] = cls.__name__
			v['supported'] = True

		cls_meta_opts = copy.deepcopy(cls.meta_opts)
		meta_opts = {k: convert(v) for k, v in cls_meta_opts.items() if cls.opt_key_map.get(k) is not OPT_NOT_SUPPORTED}
		for k, v in meta_opts.items():
			v['meta'] = 'meta'
			if cls.opt_key_map.get(k) is OPT_NOT_SUPPORTED:
				v['supported'] = False
			else:
				v['supported'] = True
		opts = dict(opts)
		opts.update(meta_opts)
		return opts

	# ---------------#
	# Class methods #
	# ---------------#

	@classmethod
	def execute(cls, cmd, name=None, cls_attributes={}, run=True, **kwargs):
		"""Execute an ad-hoc command.

		Can be used without defining an inherited class to run a command, while still enjoying all the good stuff in
		this class.

		Args:
			cls (object): Class.
			cmd (str): Command.
			name (str): Printed name.
			cls_attributes (dict): Class attributes.
			kwargs (dict): Options.

		Returns:
			secator.runners.Command: instance of the Command.
		"""
		name = name or cmd.split(' ')[0]
		kwargs['print_cmd'] = not kwargs.get('quiet', False)
		kwargs['print_line'] = True
		kwargs['process'] = kwargs.get('process', False)
		kwargs['cwd'] = kwargs.get('cwd', None)
		kwargs['enable_validators'] = False
		kwargs['serialize_config'] = False
		cmd_instance = type(name, (Command,), {'cmd': cmd})(**kwargs)
		for k, v in cls_attributes.items():
			setattr(cmd_instance, k, v)
		if run:
			cmd_instance.run()
		return cmd_instance

	def configure_proxy(self):
		"""Configure proxy. Start with global settings like 'proxychains' or 'random', or fallback to tool-specific
		proxy settings.

		TODO: Move this to a subclass of Command, or to a configurable attribute to pass to derived classes as it's not
		related to core functionality.
		"""
		# Expand a named egress profile (`--proxy <name>`) into connection-level proxy mechanics.
		# A profile that needs the netns egress fence (sealed / scope / rotating pool / vpn) is
		# never silently downgraded to a direct connection: inside a workflow/scan the task is
		# skipped when the profile says so, otherwise the run is refused. See secator/proxy.py.
		egress_on_unsupported = None
		from_egress_profile = False
		if self.proxy and isinstance(self.proxy, str) and self.proxy in (CONFIG.http.egress_profiles or {}):
			from secator.proxy import get_profile, resolve_profile
			resolved = resolve_profile(get_profile(self.proxy))
			egress_on_unsupported = resolved['on_unsupported']
			from_egress_profile = True
			if resolved['needs_fence']:
				# Build the sealed egress fence plan. If the fence can't be built here (unprivileged,
				# non-Linux, or a required binary missing), fail closed: skip inside a workflow when
				# the profile allows it, otherwise refuse — never send traffic direct.
				profile = get_profile(self.proxy)
				from secator.egress import resolve_plan, EgressUnavailable, unavailable_message
				from secator.scope import target_host
				up = profile.get('upstream')
				upstream_url = profile.get('url') if up == 'url' else ('socks5://127.0.0.1:9050' if up == 'tor' else None)  # noqa: E501
				scope_hosts = [h for h in (target_host(t) for t in (getattr(self, 'inputs', None) or [])) if h]
				try:
					self._egress_plan = resolve_plan(profile, scope_hosts, upstream_url=upstream_url)
				except EgressUnavailable as e:
					if getattr(self, 'caller', None) and egress_on_unsupported == 'skip':
						self.add_result(Info(message=f'{self.unique_name} skipped: {e}'))
						self.skipped = True
					else:
						self.add_result(Error(message=unavailable_message(str(e), self.unique_name)))
					return
				import uuid
				self._egress_run_id = uuid.uuid4().hex[:10]
				return
			self.proxy = resolved['proxy'] or False
			if not self.proxy:
				return

		opt_key_map = self.opt_key_map
		meta_opts = self.meta_opts
		proxy_opt = opt_key_map.get('proxy', False) or 'proxy' in meta_opts
		support_proxy_opt = proxy_opt and proxy_opt != OPT_NOT_SUPPORTED
		proxychains_flavor = getattr(self, 'proxychains_flavor', CONFIG.http.proxychains_command)
		proxy = False

		if self.proxy in ['auto', 'proxychains'] and self.proxychains:
			self.cmd = f'{proxychains_flavor} {self.cmd}'
			proxy = 'proxychains'

		elif self.proxy and support_proxy_opt:
			if self.proxy in ['auto', 'socks5'] and self.proxy_socks5 and CONFIG.http.socks5_proxy:
				proxy = CONFIG.http.socks5_proxy
			elif self.proxy in ['auto', 'http'] and self.proxy_http and CONFIG.http.http_proxy:
				proxy = CONFIG.http.http_proxy
			elif self.proxy == 'random' and self.proxy_http:
				proxy = FreeProxy(timeout=CONFIG.http.freeproxy_timeout, rand=True, anonym=True).get()
			elif self.proxy.startswith(('http://', 'socks5://')):
				proxy = self.proxy

		if proxy != 'proxychains':
			self.run_opts['proxy'] = proxy

		if proxy != 'proxychains' and self.proxy and not proxy:
			# A requested proxy mode resolved no URL. If the task supports that route
			# but no proxy URL is configured, fail closed rather than silently sending
			# traffic direct to the target. Routes the task does not support keep the
			# existing warning (there is nothing to configure).
			if from_egress_profile and egress_on_unsupported == 'skip' and getattr(self, 'caller', None):
				# An explicit egress profile said to skip tasks it can't cover: skip inside a
				# workflow/scan instead of warning, so no task silently goes direct.
				self.add_result(Info(message=f'{self.unique_name} skipped: egress profile route not supported by this task'))  # noqa: E501
				self.skipped = True
				return
			requested_route_supported = (
				(self.proxy in ['auto', 'socks5'] and self.proxy_socks5) or
				(self.proxy in ['auto', 'http'] and self.proxy_http) or
				(self.proxy == 'random' and self.proxy_http)
			)
			if support_proxy_opt and requested_route_supported:
				error = Error(message=(
					f'Ignoring proxy "{self.proxy}" would send traffic directly to the target: no proxy URL is '
					f'configured for this mode (set http.socks5_proxy / http.http_proxy). Refusing to run {self.unique_name}.'  # noqa: E501
				))
				self.add_result(error)
			else:
				warning = Warning(message=rf'Ignoring proxy "{self.proxy}" (reason: not supported) \[[bold yellow3]{self.unique_name}[/]]')  # noqa: E501
				self._print(repr(warning))

	# ----------#
	# Internal #
	# ----------#
	def yielder(self):
		"""Run command and yields its output in real-time. Also saves the command line, return code and output to the
		database.

		Args:
			cmd (str): Command to run.
			cwd (str, Optional): Working directory to run from.
			shell (bool, Optional): Run command in a shell.
			history_file (str): History file path.
			mapper_func (Callable, Optional): Function to map output before yielding.
			encoding (str, Optional): Output encoding.
			ctx (dict, Optional): Scan context.

		Yields:
			str: Command stdout / stderr.
			dict: Serialized object.
		"""
		egress = None
		try:
			# Abort if it has children tasks
			if self.has_children:
				return

			# Abort if dry run
			if self.dry_run:
				self.print_description()
				self.print_command()
				yield Info(message=self.cmd_for_display)
				return

			# Abort if no inputs
			if len(self.inputs) == 0 and self.skip_if_no_inputs and self.default_inputs != '':
				# self.print_description()
				# self.print_command()
				# A skip is not a problem: report it as an Info (still printed) and record it through
				# the explicit `skipped` flag (status SKIPPED), never as a Warning.
				self.add_result(Info(message=f'{self.unique_name} skipped (no inputs)'))
				for item in self.warnings:
					self._print_item(item)
				for item in self.errors:
					self._print_item(item)
				self.skipped = True
				return

			# Print command
			self.print_description()
			self.print_command()

			# Check for sudo requirements and prepare the password if needed
			sudo_required = re.search(r'\bsudo\b', self.cmd)
			sudo_password = None
			if CONFIG.security.prompt_sudo_password and sudo_required:
				self.debug('prompting for sudo password', sub='start')
				sudo_password, error = self._prompt_sudo(self.cmd)
				if error:
					yield Error(message=error)
					return

			# Sealed egress fence: stand up the namespace and run the tool inside it (fail closed).
			if getattr(self, '_egress_plan', None):
				from secator.egress import SealedEgress, EgressUnavailable
				egress = SealedEgress(self._egress_plan, self._egress_run_id, runner=self)
				try:
					prefix = egress.__enter__()
				except EgressUnavailable as e:
					egress = None
					yield Error(message=str(e))
					return
				self.cmd = ' '.join(shlex.quote(a) for a in prefix) + ' ' + self.cmd

			# Prepare cmds
			command = self.cmd if self.shell else shlex.split(self.cmd)

			# Check command is installed and auto-install
			if not self.no_process and not self.is_installed():
				self.debug('command is not installed, auto-installing', sub='start')
				if CONFIG.security.auto_install_commands:
					from secator.installer import ToolInstaller

					yield Info(message=f'Command {self.name} is missing but auto-installing since security.auto_install_commands is set')  # noqa: E501
					status = ToolInstaller.install(self.__class__)
					if not status.is_ok():
						yield Error(message=f'Failed installing {self.cmd_name}')
						return

			# Output and results
			self.return_code = 0
			self.killed = False
			self.timed_out = False
			self.memory_limit_mb = CONFIG.celery.task_memory_limit_mb

			# Isolated CWD
			if not self.cwd and self.cwd_isolated:
				self.cwd = f'{self.reports_folder}/.outputs/{self.fqn}'
				os.makedirs(self.cwd, exist_ok=True)

			# Run the command using subprocess
			env = {**self.run_opts.get('env', os.environ), **self.extra_env}
			self.process = subprocess.Popen(
				command,
				stdin=subprocess.PIPE if sudo_password else None,
				stdout=subprocess.PIPE,
				stderr=subprocess.STDOUT,
				universal_newlines=True,
				preexec_fn=os.setsid if not (sudo_required or self.disable_preexec) else None,
				shell=self.shell,
				errors='replace',
				env=env,
				cwd=self.cwd,
			)

			# Initialize monitor objects and start monitor thread
			self._init_monitor_objects()
			self.process_start_time = time()
			self.monitor_stop_event.clear()
			self.monitor_thread = threading.Thread(target=self._monitor_process, daemon=True)
			self.monitor_thread.start()

			# If sudo password is provided, send it to stdin
			if sudo_password:
				self.process.stdin.write(f'{sudo_password}\n')
				self.process.stdin.flush()

			# Process the output in real-time
			for line in iter(lambda: self.process.stdout.readline(), b''):
				# sleep(0)  # for async to give up control
				if not line:
					break
				yield from self.process_line(line)
				yield from self.process_monitor_queue()

			# Run hooks after cmd has completed successfully
			result = self.run_hooks('on_cmd_done', sub='end')
			if result:
				yield from result

		except FileNotFoundError as e:
			yield from self.handle_file_not_found(e)

		except BaseException as e:
			self.debug(f'{self.unique_name}: {type(e).__name__}.', sub='end')
			self.stop_process()
			yield Error.from_exception(e)

		finally:
			if egress is not None:
				egress.__exit__(None, None, None)
			yield from self._wait_for_end()

	def is_installed(self):
		"""Check if a command is installed by using `which`.

		Args:
			command (str): The command to check.

		Returns:
			bool: True if the command is installed, False otherwise.
		"""
		cmd = ['which', self.cmd_name]
		result = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
		result.communicate()
		return result.returncode == 0

	def process_line(self, line):
		"""Process a single line of output emitted on stdout / stderr and yield results."""

		# Strip line endings
		line = line.rstrip()

		# Some commands output ANSI text, so we need to remove those ANSI chars
		if self.encoding == 'ansi':
			line = strip_ansi(line)
			line = line.replace('\\x0d\\x0a', '\n')

		# Run on_line hooks
		line = self.run_hooks('on_line', line, sub='line.process')
		if line is None:
			return

		# Turn line into generator if it's raw string
		line = [line] if isinstance(line, str) else line

		# Run item loaders on generator
		for sub in line:
			yield sub
			if isinstance(sub, str):
				yield from self.run_item_loaders(sub)

	def process_monitor_queue(self):
		"""Process and yield any queued items from monitor thread."""
		if self.monitor_queue is None:
			return
		while not self.monitor_queue.empty():
			try:
				monitor_item = self.monitor_queue.get_nowait()
				yield monitor_item
			except queue.Empty:
				break

	def print_description(self):
		"""Print description"""
		if self.sync and not self.has_children and self.caller and self.description and self.print_cmd:
			self._print(f'\n[bold gold3]:wrench: {self.description} [dim cyan]({self.config.node_id})[/][/] ...', rich=True)

	def print_command(self):
		"""Print command."""
		cmd_display = self.cmd_for_display
		if self.print_cmd:
			icon = self.run_opts.get('print_cmd_icon', self.print_cmd_icon)
			cmd_str = f'{icon} [bold green]{_s(cmd_display)}[/]'
			if self.sync and self.chunk and self.chunk_count:
				cmd_str += f' [dim gray11]({self.chunk}/{self.chunk_count})[/]'
			self._print(cmd_str, rich=True)
		opts_display = self.cmd_options
		if self._has_sensitive_cmd_opts:
			# Mask the user-supplied value of sensitive opts in the debug echo. The conf's
			# `default` is never a secret (see toDict note in _base), so it needs no masking.
			opts_display = {
				name: ({**oc, 'value': REDACTED_OPT_VALUE} if oc.get('conf', {}).get('sensitive') else oc)
				for name, oc in self.cmd_options.items()
			}
		self.debug('command', obj={'cmd': cmd_display}, sub='start')
		self.debug('options', obj=opts_display, sub='start')

	def handle_file_not_found(self, exc):
		"""Handle case where binary is not found.

		Args:
			exc (FileNotFoundError): the exception.

		Yields:
			secator.output_types.Error: the error.
		"""
		self.debug('command not found', sub='end')
		self.return_code = 127
		if self.config.name in str(exc):
			message = 'Executable not found.'
			if self.install_cmd:
				message += f' Install it with "secator install tools {self.config.name}".'
			error = Error(message=message)
		else:
			error = Error.from_exception(exc)
		yield error

	def stop_process(self, exit_ok=False, sig=signal.SIGINT):
		"""Sends signal to running process, if any.

		Uses killpg only when the subprocess has its own process group (preexec_fn=os.setsid).
		Otherwise (disable_preexec=True or sudo), the subprocess shares the worker's pgid and
		killpg would also kill the worker.
		"""
		if not self.process:
			return
		self.debug(f'Sending signal {signal_to_name(sig)} to process {self.process.pid}.', sub='error')
		if self.process and self.process.pid:
			try:
				pgid = os.getpgid(self.process.pid)
				if pgid == self.process.pid:
					os.killpg(pgid, sig)
				else:
					os.kill(self.process.pid, sig)
			except (ProcessLookupError, PermissionError):
				pass
		if exit_ok:
			self.exit_ok = True

	def _stop_monitor_thread(self):
		"""Stop monitor thread."""
		if self.monitor_thread and self.monitor_thread.is_alive() and self.monitor_stop_event:
			self.monitor_stop_event.set()
			self.monitor_thread.join(timeout=2.0)

	def get_max_timeout(self):
		"""Resolve the effective max execution timeout (seconds).

		Uses the per-task ``max_timeout`` (set on the class or via
		``tasks.overrides.<task>.max_timeout``) when defined, otherwise falls back to the global
		``CONFIG.celery.task_max_timeout``. A value of -1 means no timeout.
		"""
		if self.max_timeout is not None:
			return self.max_timeout
		return CONFIG.celery.task_max_timeout

	def _monitor_process(self):
		"""Monitor thread that checks process health and kills if necessary."""
		# psutil measures cpu_percent() between two calls on the same Process, so reuse them.
		procs = {}
		list(self._collect_stats(procs))  # discarded: establishes the CPU baselines

		last_stats_time = time() - CONFIG.runners.stat_update_frequency + self.first_stat_delay
		poll_interval = self.first_stat_delay

		while not self.monitor_stop_event.is_set():
			if not self.process or not self.process.pid:
				break

			try:
				current_time = time()
				self.debug('Collecting monitor items', sub='monitor')

				# Collect and queue stats at regular intervals
				if (current_time - last_stats_time) >= CONFIG.runners.stat_update_frequency:
					stats_items = list(self._collect_stats(procs))
					for stat_item in stats_items:
						if self.monitor_queue is not None:
							self.monitor_queue.put(stat_item)
					last_stats_time = current_time

					# Check memory usage from collected stats
					if self.memory_limit_mb and self.memory_limit_mb != -1:
						total_mem = sum(stat_item.memory for stat_item in stats_items)
						if total_mem > self.memory_limit_mb:
							warning = Warning(message=f'Memory limit {self.memory_limit_mb}MB exceeded (actual: {total_mem:.2f}MB)')
							if self.monitor_queue is not None:
								self.monitor_queue.put(warning)
							self.stop_process(exit_ok=True, sig=signal.SIGTERM)
							break

				# Check execution time
				max_timeout = self.get_max_timeout()
				if self.process_start_time and max_timeout != -1:
					elapsed_time = current_time - self.process_start_time
					if elapsed_time > max_timeout:
						warning = Warning(message=f'Task timeout {max_timeout}s exceeded: incomplete results saved')
						if self.monitor_queue is not None:
							self.monitor_queue.put(warning)
						self.timed_out = True
						self.stop_process(exit_ok=True, sig=signal.SIGTERM)
						break

				# Check retry count
				# TODO: remove this
				# if CONFIG.celery.task_max_retries and self.retry_count >= CONFIG.celery.task_max_retries:
				# 	warning = Warning(message=f'Max retries {CONFIG.celery.task_max_retries} exceeded (actual: {self.retry_count})')
				# 	self.monitor_queue.put(warning)
				# 	self.stop_process(exit_ok=False, sig=signal.SIGTERM)
				# 	break

			except psutil.NoSuchProcess:
				# Process exited between polls — nothing to monitor.
				self.debug('Monitor: process exited', sub='monitor')
				break
			except Exception as e:
				self.debug(f'Monitor thread error: {e}', sub='monitor')
				warning = Warning(message=f'Monitor thread error: {e}')
				if self.monitor_queue is not None:
					self.monitor_queue.put(warning)
				break

			# Sleep before the next check. Stats are gated to stat_update_frequency above, so a
			# shorter cadence (monitor_poll_interval) only makes the timeout/memory checks more
			# responsive — needed when max_timeout is below stat_update_frequency.
			self.monitor_stop_event.wait(poll_interval)
			poll_interval = self.monitor_poll_interval or CONFIG.runners.stat_update_frequency

	def _collect_stats(self, procs):
		"""Collect stats about the current running process, if any.

		Args:
			procs (dict): pid -> psutil.Process, reused across ticks (see _monitor_process).
		"""
		if not self.process or not self.process.pid:
			return
		try:
			root = psutil.Process(self.process.pid)
		except psutil.Error:  # a short command can exit before the monitor's first tick
			return
		infos = list(Command.get_process_info(root, children=True, procs=procs))
		if not infos:
			return
		# One Stat PER process in the task's tree (the command + everything it spawns, e.g. a
		# browser), so a consumer can drill into per-process utilization. Each memory is that
		# process's PSS (proportional set size), which apportions shared pages — so summing PSS
		# across the tree (or any subtree) gives its true footprint, unlike RSS which counts a
		# parent's copy-on-write pages and the shared libraries every process maps once per
		# process. `parent_pid` links each process to its parent within the tree (None for the
		# root = the command itself), so stats can be nested (show roots, expand children). The
		# memory-limit check in _monitor_process sums these PSS values, which is now correct.
		tree_pids = {i['pid'] for i in infos}
		# Optionally emit the worker process (the process running this task) as an extra root, and
		# treat it as an in-tree parent so the command nests under it. In a 1-task-per-worker setup
		# the subtree total then includes the worker's own footprint (its own PSS only — the task
		# tree below is measured separately, so there is no double-count). Off by default.
		worker_pid = None
		if CONFIG.runners.monitor_worker:
			worker_pid = os.getpid()
			winfo = next(Command.get_process_info(psutil.Process(worker_pid), children=False, procs=procs), None)
			if winfo:
				self.debug(f'worker {worker_pid} (root) {round((winfo.get("pss") or 0) / 1048576, 2)}MB', sub='monitor')
				yield Stat(
					name=getattr(self, 'unique_name', None) or self.cmd_name,
					pid=worker_pid,
					parent_pid=None,
					cpu=winfo.get('cpu_percent') or 0,
					memory=round((winfo.get('pss') or 0) / 1024 / 1024, 2),
					memory_limit=self.memory_limit_mb,
					net_conns=len(winfo.get('net_connections') or []),
				)
		known = tree_pids | ({worker_pid} if worker_pid else set())
		for info in infos:
			ppid = info.get('ppid')
			parent_pid = ppid if ppid in known else None
			mem = round((info.get('pss') or 0) / 1024 / 1024, 2)
			self.debug(f'{info.get("name")} {info.get("pid")} (parent {parent_pid}) {mem}MB', sub='monitor')
			yield Stat(
				name=info.get('name'),
				pid=info.get('pid'),
				parent_pid=parent_pid,
				cpu=info.get('cpu_percent') or 0,
				memory=mem,
				memory_limit=self.memory_limit_mb,
				net_conns=len(info.get('net_connections') or []),
			)

	# The only psutil attrs the per-tick monitor consumes. `as_dict()` with no attrs also
	# collects open_files, net_connections, memory_maps, threads, io_counters, num_fds, ...
	# — each opening /proc files on every process every tick, all discarded here. That
	# needless churn is part of #1374. `ppid` is read from the same /proc/<pid>/stat that
	# `name` already opens (no extra fd); cpu_percent and PSS are read explicitly below.
	MONITOR_ATTRS = ['name', 'ppid', 'memory_info']

	@staticmethod
	def _iter_proc_tree(root_pid):
		"""Yield ``root_pid`` and all its descendant pids.

		Reads the kernel's own ``/proc/<pid>/task/<pid>/children`` lists, so the cost is
		O(size of the task's own tree). ``psutil.Process.children(recursive=True)`` instead
		reads ``/proc/<pid>/stat`` for EVERY process on the host on every call (it builds a
		system-wide ppid map) — on a busy scan host that is hundreds of /proc opens per
		monitor tick, the root cause of #1374's "too many open files". Falls back to psutil
		where the children file isn't available (non-Linux, or a kernel without
		CONFIG_PROC_CHILDREN).
		"""
		if not os.path.exists(f'/proc/{root_pid}/task/{root_pid}/children'):
			try:
				root = psutil.Process(root_pid)
			except psutil.Error:
				return
			yield root_pid
			for child in root.children(recursive=True):
				yield child.pid
			return
		stack = [root_pid]
		while stack:
			pid = stack.pop()
			yield pid
			try:
				with open(f'/proc/{pid}/task/{pid}/children') as f:
					kids = f.read().split()
			except OSError:  # process exited between reads
				continue
			stack.extend(int(k) for k in kids)

	@staticmethod
	def get_process_info(process, children=False, procs=None):
		"""Yield an info dict for ``process`` (and its descendants when ``children``).

		Walks only the task's own process subtree (see :meth:`_iter_proc_tree`) and reads
		only the psutil attrs the monitor uses (``MONITOR_ATTRS`` + cpu_percent + PSS),
		avoiding both the host-wide /proc scan and the unused-field collection that caused
		the fd churn in #1374.

		Args:
			process (psutil.Process): Root process.
			children (bool): Also gather descendants.
			procs (dict): pid -> psutil.Process reused across ticks. Without it every
				cpu_percent() is a first call, which returns 0.0.
		"""
		pids = Command._iter_proc_tree(process.pid) if children else [process.pid]
		for pid in pids:
			if procs is not None:
				proc = procs.get(pid)
				if proc is None:
					try:
						proc = psutil.Process(pid)
					except psutil.Error:
						continue
					procs[pid] = proc
			else:
				try:
					proc = psutil.Process(pid)
				except psutil.Error:
					continue
			try:
				cpu_percent = proc.cpu_percent()  # before as_dict(), which resets the baseline
				data = {
					k: v._asdict() if hasattr(v, '_asdict') else v
					for k, v in proc.as_dict(attrs=Command.MONITOR_ATTRS).items()
				}
			except psutil.Error:  # process exited mid-walk; keep the rest
				continue
			data['pid'] = pid
			data['cpu_percent'] = cpu_percent
			# PSS (proportional set size) apportions shared pages, so summing it across a process
			# tree yields the tree's real footprint — unlike RSS, which counts a parent's
			# copy-on-write pages (and every shared library) once per process and so double-counts.
			# PSS is Linux-only; fall back to RSS where it isn't available (macOS/Windows).
			try:
				mem_full = proc.memory_full_info()
				data['pss'] = getattr(mem_full, 'pss', 0) or mem_full.rss
			except psutil.Error:
				data['pss'] = (data.get('memory_info') or {}).get('rss', 0)
			yield data

	def run_item_loaders(self, line):
		"""Run item loaders against an output line.

		Args:
			line (str): Output line.
		"""
		if self.no_process:
			return
		for item_loader in self.item_loaders:
			if callable(item_loader):
				self.debug('running item loader', obj={'name': item_loader.__name__, 'func': self.get_func_path(item_loader)}, sub='item_loader')  # noqa: E501
				yield from item_loader(self, line)
			elif item_loader:
				name = item_loader.__class__.__name__.replace('Serializer', '').lower()
				default_callback = lambda self, x: [(yield x)]  # noqa: E731
				callback = getattr(self, f'on_{name}_loaded', None) or default_callback
				self.debug('running item loader', obj={'name': name, 'class': item_loader.__class__.__name__}, sub='item_loader')  # noqa: E501
				for item in item_loader.run(line):
					self.debug(f'running on_{name}_loaded callback', obj={'name': callback.__name__, 'fun': self.get_func_path(callback)}, sub='item_loader')  # noqa: E501
					yield from callback(self, item)

	def _prompt_sudo(self, command):
		"""
		Checks if the command requires sudo and prompts for the password if necessary.

		Args:
			command (str): The initial command to be executed.

		Returns:
			tuple: (sudo password, error).
		"""
		global _SUDO_PASSWORD_CACHE
		sudo_password = None

		# Check if sudo is required by the command
		if not re.search(r'\bsudo\b', command):
			return None, []

		# Check if sudo can be executed without a password
		try:
			if subprocess.run(['sudo', '-n', 'true'], capture_output=False).returncode == 0:
				return None, None
		except ValueError:
			self._print('[bold orange3]Could not run sudo check test.[/][bold green]Passing.[/]')

		# Non-interactive password source: a configured password (e.g. SECATOR_SECURITY_SUDO_PASSWORD)
		# lets headless workers — Celery, systemd, docker — sudo without a TTY. It stays in the worker's
		# env/config and never travels through the broker.
		configured = CONFIG.security.sudo_password
		if configured:
			result = subprocess.run(
				['sudo', '-S', '-p', '', 'true'],
				input=configured + '\n',
				text=True,
				capture_output=True,
			)
			if result.returncode == 0:
				return configured, None
			return -1, 'Configured sudo password (security.sudo_password) is incorrect.'

		# Reuse a password already entered this process (by a prior task) — no re-prompt, no tty.
		if _SUDO_PASSWORD_CACHE is not None:
			return _SUDO_PASSWORD_CACHE, None

		# Check if we have a tty
		if not self.has_tty:
			error = (
				'Sudo password required but no TTY available (non-interactive mode). '
				'Retry without sudo-requiring options (e.g. use nmap -sT instead of -sS), or configure passwordless sudo.'
			)
			return -1, error

		# Prompt one task at a time (lock) so concurrent greenlets don't race on the tty, and cache
		# the verified password so tasks queued behind the lock reuse it instead of re-prompting.
		with _SUDO_PROMPT_LOCK:
			if _SUDO_PASSWORD_CACHE is not None:  # another task prompted while we waited
				return _SUDO_PASSWORD_CACHE, None
			self._print('[bold red]Please enter sudo password to continue.[/]', rich=True)
			for _ in range(3):
				user = getpass.getuser()
				self._print(rf'\[sudo] password for {user}: ▌', rich=True)
				try:
					sudo_password = getpass.getpass()
				except (EOFError, ValueError, OSError):
					# has_tty can disagree with the real stdin (closed / redirected under Celery or
					# gevent, dumb terminals): getpass then blows up on termios / a closed stream.
					# Degrade to the same graceful error as the no-TTY case instead of crashing.
					error = (
						'Sudo password required but no usable TTY (non-interactive mode). '
						'Retry without sudo-requiring options (e.g. use nmap -sT instead of -sS), '
						'or configure passwordless sudo.'
					)
					return -1, error
				result = subprocess.run(
					['sudo', '-S', '-p', '', 'true'],
					input=sudo_password + '\n',
					text=True,
					capture_output=True,
				)
				if result.returncode == 0:
					_SUDO_PASSWORD_CACHE = sudo_password
					return sudo_password, None  # Password is correct
				self._print('Sorry, try again.')
			error = 'Sudo password verification failed after 3 attempts.'
			return -1, error

	def _wait_for_end(self):
		"""Wait for process to finish and process output and return code."""
		self._stop_monitor_thread()
		yield from self.process_monitor_queue()
		if not self.process:
			return
		for line in self.process.stdout.readlines():
			yield from self.process_line(line)
		self.process.wait()
		self.return_code = 0 if self.exit_ok else self.process.returncode
		self.process.stdout.close()
		self.return_code = 0 if self.ignore_return_code else self.return_code
		self.output = self.output.rstrip()
		self.killed = self.return_code == -2 or self.killed
		self.debug(f'return code: {self.return_code}', sub='end')

		if self.killed:
			self.revoked = True  # stopped on purpose (interrupt / revoke), not a failure
			error = 'Process was killed manually (CTRL+C / CTRL+X)'
			yield Error(message=error)
			# Parse partial output files (e.g. nmap XML) if on_cmd_done did not run before the kill
			result = self.run_hooks('on_cmd_done', sub='end', once=True)
			if result:
				yield from result

		elif self.return_code != 0:
			error = f'Command failed with return code {self.return_code}'
			last_lines = self.output.split('\n')
			last_lines = last_lines[max(0, len(last_lines) - 10) :]
			last_lines = [line for line in last_lines if line != '']
			errors = Command.parse_errors('\n'.join(last_lines))
			if not errors:
				errors = [error]
			for error in errors:
				yield Error(message=error, traceback='Traceback (from command output):\n' + '\n'.join(last_lines))

	@staticmethod
	def _process_opts(
		opts,
		opts_conf,
		opt_key_map={},
		opt_value_map={},
		opt_prefix='-',
		opt_aliases=None,
		preprocess=False,
		process=True,
	):
		"""Process a dict of options using a config, option key map / value map and option character like '-' or '--'.

		Args:
			opts (dict): Command options as input on the CLI.
			opts_conf (dict): Options config (Click options definition).
			opt_key_map (dict[str, str | Callable]): A dict to map option key with their actual values.
			opt_value_map (dict, str | Callable): A dict to map option values with their actual values.
			opt_prefix (str, default: '-'): Option prefix.
			opt_aliases (str | None, default: None): Aliases to try.
			preprocess (bool, default: True): Preprocess the value with the option preprocessor function if it exists.
			process (bool, default: True): Process the value with the option processor function if it exists.

		Returns:
			dict: Processed options dict.
		"""
		opts_dict = {}
		for opt_name, opt_conf in opts_conf.items():
			debug('before get_opt_value', obj={'name': opt_name, 'conf': opt_conf}, obj_after=False, sub='init.options', verbose=True)  # noqa: E501

			# Save original opt name
			original_opt_name = opt_name

			# Copy opt conf
			conf = opt_conf.copy()

			# Get opt value
			default_val = conf.get('default')
			opt_val = Command._get_opt_value(
				opts,
				opt_name,
				opts_conf,
				opt_aliases=opt_aliases,
				default=default_val,
				preprocess=preprocess,
				process=process,
			)

			debug('after get_opt_value', obj={'name': opt_name, 'value': opt_val, 'conf': conf}, obj_after=False, sub='init.options', verbose=True)  # noqa: E501

			# Skip option if value is falsy
			if opt_val in [None, False, []]:
				debug('skipped (falsy)', obj={'name': opt_name, 'value': opt_val}, obj_after=False, sub='init.options', verbose=True)  # noqa: E501
				continue

			# Convert opt value to expected command opt value
			mapped_opt_val = opt_value_map.get(opt_name)
			if mapped_opt_val:
				conf.pop('pre_process', None)
				conf.pop('process', None)
				if callable(mapped_opt_val):
					opt_val = mapped_opt_val(opt_val)
				else:
					opt_val = mapped_opt_val
			elif 'pre_process' in conf:
				opt_val = conf['pre_process'](opt_val)

			# Convert opt name to expected command opt name
			mapped_opt_name = opt_key_map.get(opt_name)
			if mapped_opt_name is not None:
				if mapped_opt_name == OPT_NOT_SUPPORTED:
					debug('skipped (unsupported)', obj={'name': opt_name, 'value': opt_val}, sub='init.options', verbose=True)  # noqa: E501
					continue
				else:
					opt_name = mapped_opt_name
			debug('mapped key / value', obj={'name': opt_name, 'value': opt_val}, obj_after=False, sub='init.options', verbose=True)  # noqa: E501

			# Avoid shell injections and detect opt prefix
			opt_name = str(opt_name).split(' ')[0]  # avoid cmd injection

			# Replace '_' with '-'
			opt_name = opt_name.replace('_', '-')

			# Add opt prefix if not already there
			if len(opt_name) > 0 and opt_name[0] not in ['-', '--']:
				opt_name = f'{opt_prefix}{opt_name}'

			# Append opt name + opt value to option string.
			# Note: does not append opt value if value is True (flag)
			opts_dict[original_opt_name] = {'name': opt_name, 'value': opt_val, 'conf': conf}
			debug('final', obj={'name': original_opt_name, 'value': opt_val}, sub='init.options', obj_after=False, verbose=True)  # noqa: E501

		return opts_dict

	@staticmethod
	def _validate_chunked_input(self, inputs):
		"""Command does not support multiple inputs in non-worker mode. Consider running with a remote worker instead."""
		if len(inputs) > 1 and self.sync and self.file_flag is None:
			return False
		return True

	@staticmethod
	def _validate_input_nonempty(self, inputs):
		"""Input is empty."""
		if self.default_inputs is not None:
			return True
		if not inputs or len(inputs) == 0:
			return False
		return True

	# @staticmethod
	# def _validate_input_types_valid(self, input):
	# 	pass

	@staticmethod
	def _get_opt_default(opt_name, opts_conf):
		"""Get the default value of an option.

		Args:
			opt_name (str): The name of the option to get the default value of (no aliases allowed).
			opts_conf (dict): The options configuration, indexed by option name.

		Returns:
			any: The default value of the option.
		"""
		for k, v in opts_conf.items():
			if k == opt_name:
				return v.get('default', None)
		return None

	@staticmethod
	def _get_opt_value(opts, opt_name, opts_conf={}, opt_aliases=None, default=None, preprocess=False, process=False):
		"""Get the value of an option.

		Args:
			opts (dict): The options dict to search (input opts).
			opt_name (str): The name of the option to get the value of.
			opts_conf (dict): The options configuration, indexed by option name.
			opt_aliases (list): The aliases to try.
			default (any): The default value to return if the option is not found.
			preprocess (bool): Whether to preprocess the value using the option preprocessor function.
			process (bool): Whether to process the value using the option processor function.

		Returns:
			any: The value of the option.

		Example:
			opts = {'target': 'example.com'}
			opts_conf = {'target': {'type': 'str', 'short': 't', 'default': 'example.com', 'pre_process': lambda x: x.upper()}}  # noqa: E501
			opt_aliases = ['prefix_target', 'target']

			# Example 1:
			opt_name = 'target'
			opt_value = Command._get_opt_value(opts, opt_name, opts_conf, opt_aliases, preprocess=True)  # noqa: E501
			print(opt_value)
			# Output: EXAMPLE.COM

			# Example 2:
			opt_name = 'prefix_target'
			opt_value = Command._get_opt_value(opts, opt_name, opts_conf, opt_aliases)
			print(opt_value)
			# Output: example.com
		"""
		default = default or Command._get_opt_default(opt_name, opts_conf)
		opt_aliases = opt_aliases or []
		opt_names = []
		for prefix in opt_aliases:
			opt_names.extend([f'{prefix}.{opt_name}', f'{prefix}_{opt_name}'])
		opt_names.append(opt_name)
		opt_names = list(dict.fromkeys(opt_names))
		opt_values = [opts.get(o) for o in opt_names]
		opt_conf = [conf for _, conf in opts_conf.items() if _ == opt_name]
		if opt_conf:
			opt_conf = opt_conf[0]
			alias = opt_conf.get('short')
			if alias:
				opt_values.append(opts.get(alias))
		if OPT_NOT_SUPPORTED in opt_values:
			debug('skipped (unsupported)', obj={'name': opt_name}, obj_after=False, sub='init.options', verbose=True)
			return None
		value = next((v for v in opt_values if v is not None), default)
		if opt_conf:
			preprocessor = opt_conf.get('pre_process')
			processor = opt_conf.get('process')
			if preprocess and preprocessor:
				value = preprocessor(value)
			if process and processor:
				value = processor(value)
		if isinstance(opt_conf, dict) and opt_conf.get('sensitive'):
			log_value = REDACTED_OPT_VALUE if value else value
			log_values = [REDACTED_OPT_VALUE if v else v for v in opt_values]
		else:
			log_value, log_values = value, opt_values
		debug('got opt value', obj={'name': opt_name, 'value': log_value, 'aliases': opt_names, 'values': log_values}, obj_after=False, sub='init.options', verbose=True)  # noqa: E501
		return value

	def _build_cmd(self):
		"""Build command string."""

		# Add JSON flag to cmd
		if self.json_flag:
			parts = self.json_flag.split(' ')
			for part in parts:
				self.cmd += f' {shlex.quote(part)}'

		# Opts str
		opts_str = ''
		opts = {}

		# Add options to cmd
		opts_dict = Command._process_opts(
			self.run_opts,
			self.opts,
			self.opt_key_map,
			self.opt_value_map,
			self.opt_prefix,
			opt_aliases=self.opt_aliases,
			preprocess=False,
			process=False,
		)

		# Add meta options to cmd
		meta_opts_dict = Command._process_opts(
			self.run_opts,
			self.meta_opts,
			self.opt_key_map,
			self.opt_value_map,
			self.opt_prefix,
			opt_aliases=self.opt_aliases,
			preprocess=False,
			process=False,
		)

		if opts_dict:
			opts.update(opts_dict)
		if meta_opts_dict:
			opts.update(meta_opts_dict)

		opts = self.run_hooks('on_cmd_opts', opts, sub='init')

		opts_str_redacted = ''
		if opts:
			for opt_conf in opts.values():
				conf = opt_conf['conf']
				process = conf.get('process')
				if process:
					opt_conf['value'] = process(opt_conf['value'])
				internal = conf.get('internal', False)
				if internal:
					continue
				if conf.get('requires_sudo', False):
					self.requires_sudo = True
				if isinstance(opt_conf['value'], str) and '{target}' in opt_conf['value']:
					opt_conf['value'] = opt_conf['value'].replace('{target}', self.inputs[0])
				opt_str = ' ' + Command._build_opt_str(opt_conf)
				opts_str += opt_str
				if conf.get('sensitive', False):
					self._has_sensitive_cmd_opts = True
					opts_str_redacted += ' ' + Command._build_opt_str(opt_conf, redact=True)
				else:
					opts_str_redacted += opt_str
		self.cmd_options = opts
		cmd_base = self.cmd
		self.cmd = cmd_base + opts_str
		self.cmd_redacted = (cmd_base + opts_str_redacted) if self._has_sensitive_cmd_opts else self.cmd

	@staticmethod
	def _build_opt_str(opt, redact=False):
		"""Build option string. When ``redact`` is set, mask the value (used for sensitive opts)."""
		conf = opt['conf']
		shlex_quote = conf.get('shlex', True)
		value = opt['value']
		opt_name = opt['name']
		opts_str = ''
		value = [value] if not isinstance(value, list) else value
		for val in value:
			if val is True:
				opts_str += f'{opt_name}'
			elif val is None:
				continue
			elif redact:
				opts_str += f'{opt_name} {REDACTED_OPT_VALUE} '
			else:
				if shlex_quote:
					val = shlex.quote(str(val))
				opts_str += f'{opt_name} {val} '
		return opts_str.strip()

	def _build_cmd_input(self):
		"""Many commands take as input a string or a list. This function facilitate this based on whether we pass a
		string or a list to the cmd.
		"""
		cmd = self.cmd
		inputs = self.inputs

		# If inputs is empty, return the previous command
		if not inputs:
			return

		# If inputs has a single element but the tool does not support an input flag, use echo-piped_input input.
		# If the tool's input flag is set to None, assume it is a positional argument at the end of the command.
		# Otherwise use the input flag to pass the input.
		if len(inputs) == 1:
			input = shlex.quote(inputs[0])
			if self.input_flag == OPT_PIPE_INPUT:
				cmd = f'echo {input} | {cmd}'
			elif not self.input_flag:
				cmd += f' {input}'
			else:
				cmd += f' {self.input_flag} {input}'

		# If inputs has multiple elements and the tool has input_flag set to OPT_PIPE_INPUT, use cat-piped_input input.
		# Otherwise pass the file path to the tool.
		else:
			fpath = f'{self.reports_folder}/.inputs/{self.fqn}.txt'

			# Write the input to a file
			with open(fpath, 'w') as f:
				f.write('\n'.join(inputs))
				if self.file_eof_newline:
					f.write('\n')

			if self.file_copy_sudo:
				sudo_fpath = f'/tmp/{self.fqn}.txt'
				shutil.copy(fpath, sudo_fpath)
				fpath = sudo_fpath

			# Quote the path: the reports folder embeds the workspace name, which may contain shell
			# metacharacters (e.g. an apostrophe) that would otherwise break shlex.split / the shell.
			quoted_fpath = shlex.quote(fpath)
			if self.file_flag == OPT_PIPE_INPUT:
				cmd = f'cat {quoted_fpath} | {cmd}'
			elif self.file_flag == OPT_SPACE_SEPARATED:
				cmd += ' ' + ' '.join(shlex.quote(i) for i in inputs)
			elif self.file_flag:
				cmd += f' {self.file_flag} {quoted_fpath}'
			else:
				cmd += f' {quoted_fpath}'

			self.inputs_path = fpath

		self.cmd = cmd
		self.shell = ' | ' in self.cmd

	@staticmethod
	def parse_errors(output):
		"""Searches for error messages in the provided multi-line string.
		Errors can be indicated by specific keywords or red ANSI color codes.

		Args:
			output (str): Multi-line string containing the output of many commands.

		Returns:
			list: A list of strings, each an identified error message.
		"""
		error_messages = []
		ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

		# Define a regex pattern for error indicators and ANSI red text
		error_pattern = re.compile(
			r'^(.*\b(?:err|error|ftl|fatal|traceback|exceptions?|exc)\b.*|\x1b\[31m.*\x1b\[0m)$',
			re.IGNORECASE | re.MULTILINE,
		)

		# Search the output for any matches to the error pattern
		matches = error_pattern.findall(output)
		for match in matches:
			match = ansi_escape.sub('', match).strip()
			if match not in error_messages:
				error_messages.append(match)

		return error_messages
