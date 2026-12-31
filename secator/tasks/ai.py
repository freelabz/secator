"""The `ai` task: its options, and the wiring of a run for the agent."""
import sys
from functools import partial
from pathlib import Path

from secator.ai.agent import Agent, Budget, Run, State
from secator.ai.encryption import NullEncryptor, SensitiveDataEncryptor
from secator.ai.guardrails import PermissionEngine
from secator.ai.interactivity import ParentChannel, Subagent, create_frontend
from secator.ai.prompts import MODES, normalize_mode, system_prompt
from secator.ai.session import show_session_picker
from secator.ai.tools.base import USAGE_COUNTERS
from secator.config import CONFIG
from secator.decorators import task
from secator.definitions import ADDONS_ENABLED
from secator.output_types import Error, Info, Warning, Target, FINDING_TYPES, OutputType
from secator.rich import console, get_tui
from secator.runners import PythonRunner


def is_revoked(task_id):
	"""Whether this Celery task was revoked on this worker, or (an eager task) stopped in this process."""
	state = sys.modules.get("celery.worker.state")
	return bool(task_id and state) and task_id in state.revoked


def write_system_prompt(prompt, mode):
	"""Write the system prompt to stdout as it is, its header through the console (stderr)."""
	console.print(f"[bold orange3]System prompt ({mode})[/]")
	sys.stdout.write(prompt if prompt.endswith("\n") else prompt + "\n")
	sys.stdout.flush()


def resolve_llm_credentials(caller_api_base, caller_api_key, config_api_base, config_api_key,
                            disallow_config_token=False):
	"""``(api_base, api_key, error)`` of a run.

	With ``disallow_config_token``, the configured key is never sent to an ``api_base`` the caller chose: the
	caller gives its own key, or the run is refused (``error``).
	"""
	api_base = caller_api_base or config_api_base
	custom_base = bool(caller_api_base) and caller_api_base != config_api_base
	if disallow_config_token and custom_base and not caller_api_key:
		return api_base, None, "A custom api_base requires you to provide your own api_key."
	return api_base, (caller_api_key or config_api_key), None


@task()
class ai(PythonRunner):
	"""AI-powered penetration testing assistant (scan or chat mode)."""
	output_types = FINDING_TYPES + [Target]
	tags = ["ai", "analysis", "pentest"]
	default_inputs = ''
	install_cmd = 'pipx install shfmt-py'
	# Never redelivered on worker loss: a replay spends the chat's tokens again, and the user's
	# next message resumes it from its saved history.
	max_retries = 0
	# Flags the CLI runs in the terminal before any runner (see cli_helper): a setup wizard, a model check, listings.
	local_flags = ("setup", "test", "modes", "providers", "models")
	opts = {
		"name": {"type": str, "default": "", "short": "n", "internal_name": "session_name", "help": "Name for the AI session or subagent"},  # noqa: E501
		"prompt": {"type": str, "default": "", "short": "p", "help": "Prompt"},
		# Derived from MODES, so it does not drift.
		"mode": {"type": str, "default": "", "choices": list(MODES), "help": f"Mode: {', '.join(MODES)}"},
		"model": {"type": str, "default": CONFIG.addons.ai.default_model, "help": "LLM model"},
		# Never defaults to the configured key: option defaults are served to clients. Read from the config at run time.
		"api_key": {"type": str, "default": "", "sensitive": True, "help": "API key for LLM provider (defaults to configured key)"},  # noqa: E501
		"api_base": {"type": str, "default": "", "help": "API base URL (defaults to configured base)"},
		"sensitive": {"is_flag": True, "default": CONFIG.addons.ai.encrypt_pii, "help": "Encrypt sensitive data"},
		"max_iterations": {"type": int, "default": CONFIG.addons.ai.max_iterations, "help": "Max iterations"},
		"temperature": {"type": float, "default": CONFIG.addons.ai.temperature, "help": "LLM temperature"},
		"dry_run": {"is_flag": True, "default": False, "help": "Show without executing"},
		"intent_model": {"type": str, "default": CONFIG.addons.ai.intent_model, "help": "Model for intent detection"},
		"fallback_model": {
			"type": str, "default": CONFIG.addons.ai.fallback_model,
			"help": "Model a declined (safety-refused) turn is retried on once"},
		# Merged with addons.ai.extra_tools. An exact name must be a loaded tool; a glob matches external tools.
		"extra_tools": {"type": "list", "default": None, "help": "Extra AI tools to add on top of the mode baseline: comma-separated names or globs (e.g. 'sysreptor_*,add_suggestion'); globs match external tools only"},  # noqa: E501
		"max_tokens_total": {
			"type": int, "default": CONFIG.addons.ai.max_tokens_total,
			"help": "Hard token limit - truncate oldest messages beyond this"},
		"interactive": {"type": str, "default": "local", "help": "Interactivity mode: local, remote, or auto"},
		"headless": {"is_flag": True, "default": False, "help": "Run in the plain console instead of the Textual TUI (local interactive runs use the TUI by default; needs `pip install textual`)"},  # noqa: E501
		"context": {
			"type": dict, "default": None, "internal": True, "help": "Context to pass to AI (findings, scope, objective)"},
		"in_scope": {
			# "list" as a string is the comma-split CLI type; the builtin `list` would split a value into characters.
			"type": "list", "default": None, "internal": True,
			"help": "Platform-set allow-list of targets the AI must stay within (mandate scope; same host_in_scope as in_scope/out_of_scope run options)"  # noqa: E501
		},
		"out_of_scope": {
			"type": "list", "default": None, "internal": True,
			"help": "Platform-set deny-list of targets the AI must never touch (mandate deny scope; deny wins over in_scope)"  # noqa: E501
		},
		"pii_map": {
			"type": dict, "default": None, "internal": True, "sensitive": True,
			"help": "Placeholder map handed down by the parent of a subagent, so it resolves the parent's placeholders"  # noqa: E501
		},
		"subagent": {
			"is_flag": True, "default": False, "internal": True,
			"help": "Mark as subagent (suppresses interactive prompts and progress display)"},
		"max_workers": {"type": int, "default": 3, "internal": True, "help": "Max concurrent tasks for batch execution"},
		"resume": {"is_flag": True, "default": False, "help": "Resume a previous AI session"},
		# Local terminal flows (`local_flags`), run by the CLI before any runner.
		"setup": {"is_flag": True, "default": False, "help": "Run the interactive AI setup wizard (provider, key, model), then exit"},  # noqa: E501
		"test": {"is_flag": True, "default": False, "help": "Check that the configured model replies, then exit (non-zero on failure)"},  # noqa: E501
		# Listings: a bare flag lists them all, a value shows one mode / the models of one provider.
		"modes": {"type": str, "default": "", "is_flag": False, "flag_value": "all", "help": "List the AI modes, or show one with its tools, then exit"},  # noqa: E501
		"providers": {"is_flag": True, "default": False, "help": "List the AI providers, then exit"},
		"models": {"type": str, "default": "", "is_flag": False, "flag_value": "all", "help": "List the models of the configured provider, or of the one given, then exit"},  # noqa: E501
		"show_map": {
			"is_flag": True, "default": False,
			"help": "Print the placeholder -> real value map and exit (shows real values; never saved to a report)"},
		"context_warnings": {
			"is_flag": True, "default": True, "help": "Show context window usage warnings at 50%/75%"},
		"async_tasks": {
			"is_flag": True, "default": False, "help": "Run tasks/workflows asynchronously (via Celery worker)"},
		"show_prompt": {
			"is_flag": True, "default": False, "help": "Write the rendered system prompt to stdout, then exit"},
		"dangerous": {"is_flag": True, "default": False, "help": "Skip all permission engine checks (dangerous!)"},
		"isolated": {
			"is_flag": True,
			# From the config, so a worker set up for isolation isolates every run without the caller asking.
			"default": CONFIG.security.shell_isolated,
			"help": "Run every run_shell command inside a per-runner Docker container (DinD). Drops "
			        "path/command permission prompts (the container is the boundary); target prompts remain."
		},
	}

	@classmethod
	def get_mock_context(cls, fixture):
		"""Return a context manager that mocks LLM calls with fixture data."""
		from secator.utils_test import mock_litellm_completion
		return mock_litellm_completion(fixture)

	@classmethod
	def show_map(cls, context, resume=False):
		"""Print the placeholder -> value map to the terminal, read-only (no runner, no write).

		Scoped like a resume: the picked chat's map, or every map of the workspace when no chat
		is picked or its session id is unknown (a placeholder stands for the same value in every
		session, so merging dedupes).
		"""
		from rich.table import Table
		from rich.text import Text
		from secator.query import QueryEngine
		query = {"_type": "ai", "ai_type": "pii_map"}
		if resume:
			session = show_session_picker()
			if session is None:
				return
			if session.get("store_session_id"):
				query["_context.session_id"] = session["store_session_id"]
			else:
				console.print(Info(message="This chat's session id is unknown: showing every map of the workspace."))
		try:
			docs = QueryEngine(context.get("workspace_id", ""), context=context).search(query, include_internal=True)
		except Exception as e:  # noqa: BLE001 - a store error is reported, never a traceback
			console.print(Error(message=f"Failed to read the placeholder map: {e}"))
			return
		pii_map = {}
		for doc in docs:
			pii_map.update((doc.get("extra_data") or {}).get("pii_map") or {})
		if not pii_map:
			console.print(Warning(message="No placeholder map found."))
			return
		table = Table(box=None)
		for column in ("Placeholder", "Type", "Value"):
			table.add_column(column)
		rows = sorted((ph[1:].split(":", 1)[0], value, ph) for ph, value in pii_map.items())
		for ph_type, value, ph in rows:
			table.add_row(Text(ph), ph_type, Text(value))  # literal: a stored value may hold markup
		console.print(table)

	@property
	def errors(self):
		"""Errors of the run itself: a tool's failure is the result of its call, the conversation goes on."""
		own_call = self.context.get("tool_call_id")  # a subagent carries the id of the call that spawned it
		return [e for e in super().errors if e._context.get("tool_call_id") in (None, own_call)]

	def yielder(self):
		if not ADDONS_ENABLED['ai']:
			yield Error(message='Missing ai addon: please run "secator install addons ai".')
			return
		if any(self.run_opts.get(flag) for flag in self.local_flags):  # terminal flows: the CLI runs them, never a runner
			yield Error(message=f'--{", --".join(self.local_flags)} run in a terminal: use `secator ai --<flag>`.')
			return
		ctx, credential_error = self._wire()
		if normalize_mode(ctx.model) in MODES:
			yield Warning(message=f'--model "{ctx.model}" is a mode name, not an LLM model: did you mean --mode {ctx.model}?')
		if self.run_opts.get("show_prompt", False):  # needs no credentials
			mode = ctx.mode or "scan"
			write_system_prompt(system_prompt(ctx, mode), mode)
			return
		if credential_error:
			yield Error(message=credential_error)
			return
		config = CONFIG.addons.ai
		if not ctx.subagent and (config.oauth2_client_id or config.oauth2_client_secret) and not config.oauth2_endpoint:
			yield Warning(message=(
				'OAuth2 client credentials are set but addons.ai.oauth2_endpoint is empty, so OAuth2 is skipped. '
				'Set the token URL: `secator config set addons.ai.oauth2_endpoint <url>` or `secator ai --setup`.'))
		if not ctx.model:
			yield Error(message='No AI model configured. Run `secator ai --setup` or set `addons.ai.default_model`.')
			return
		store = ctx.get_query_engine().backend.name
		if ctx.backend.persistent and store not in ("mongodb", "api"):
			yield Warning(message=(
				f'interactive="remote" but query engine resolved to "{store}" backend (expected mongodb/api). The '
				'answer channel will not work — check that the `mongodb` driver is in the runner context.'))
		agent = Agent(ctx)
		try:
			for item in agent.run():
				if isinstance(item, OutputType) and item._context.get("subagent"):
					self.add_result(item, print=False, queue=False)  # a subagent's items are stored, not printed
				elif isinstance(item, OutputType) and not item._source:  # a runner it started gives its items its source
					ctx.backend.shown(item)
				yield item
		finally:
			self.revoked = self.revoked or agent.state is State.ABORTED

	def _wire(self):
		"""The run the agent drives, built from the options; and why its credentials cannot be used, if so."""
		opt, config, context = self.get_opt_value, CONFIG.addons.ai, self.context
		subagent = opt("subagent")
		api_base, api_key, credential_error = resolve_llm_credentials(
			opt("api_base"), opt("api_key"), config.api_base, config.api_key, config.custom_disallow_config_token)
		# No mode, or `auto`: the mode follows the conversation. A mode given by the user stays.
		mode = normalize_mode(opt("mode") or "")
		# A subagent of such a run starts in the mode it is given and still switches when its work needs it.
		auto = mode in ("", "auto") or bool(subagent and context.get("ai_mode_is_auto"))
		# Hostnames of the scope are resolved once, so a host in scope can be reached by its address too.
		from secator.scope import resolve_scope_hostnames
		in_scope, out_of_scope = (resolve_scope_hostnames(v) if v else [] for v in (opt("in_scope"), opt("out_of_scope")))
		interactive = opt("interactive")
		kind = {True: "local", False: "auto"}.get(interactive, interactive)
		if subagent:
			kind = "auto"
		# A run a workflow or scan started with `auto` is unattended: it never waits on the TUI of the process.
		elif get_tui() is not None and kind != "remote" and not (kind == "auto" and self.has_parent):
			kind = "tui"
		prompt = self.run_opts.get("prompt", "")
		if kind != "remote" and prompt:  # a prompt that names a local file is that file; never for a remote client
			try:
				prompt = Path(prompt).read_text(encoding="utf-8").strip() if Path(prompt).is_file() else prompt
			except OSError:  # e.g. a prompt too long to be a file name
				pass
		encryptor = SensitiveDataEncryptor() if opt("sensitive") else NullEncryptor()
		inherited = opt("pii_map")
		if subagent and encryptor.enabled and isinstance(inherited, dict):  # the parent's placeholders, in its prompt
			encryptor.pii_map.update(inherited)
			encryptor.hash_map.update({ph.strip("[]").rsplit(":", 1)[-1]: v for ph, v in inherited.items()})
			encryptor.add_hosts(v for ph, v in inherited.items() if ph.startswith("[HOST:"))
		encryptor.add_hosts([*self.inputs, *in_scope])
		engine = PermissionEngine(
			config.permissions, targets=self.inputs, workspace=self.reports_folder or "", in_scope=in_scope,
			out_of_scope=out_of_scope, isolated=opt("isolated"))
		if subagent:  # what the user approved for the parent (read live), and for this subagent at its spawn
			engine.inherit_runtime_allow(context.get("ai_inherited_runtime_allow"))
			engine.add_runtime_allow(context.get("ai_subagent_granted_allow") or [])
		for _, key, cast in USAGE_COUNTERS:  # a subagent starts from zero: its context derives from its parent's
			context[key] = cast(0) if subagent else context.get(key, cast(0))
		includes = list(context.get("ai_context_includes") or [])
		for profile in self.profiles or []:
			names = profile.get("ai_context") or []
			includes += [names] if isinstance(names, str) else list(names)
		includes = list(dict.fromkeys(includes))
		session_name = self.run_opts.get("session_name") or ""
		session_id = ((self.run_opts.get("context") or {}).get("session_id") or context.get("session_id")
		              or session_name or str(self.id))
		context.update(ai_model=opt("model"), ai_mode_is_auto=auto, session_id=session_id)
		if includes:
			context["ai_context_includes"] = includes  # inherited by the subagents of this run
		# Only a parent in this process opens a channel to its subagent's run.
		channel = ParentChannel.live.get(session_id) if subagent else None
		frontend = Subagent(channel) if channel else create_frontend(kind, timeout=config.user_response_timeout)
		if subagent or frontend.owns_display:
			self.print_info = self.print_warning = self.print_error = False
		if frontend.owns_display:
			self.print_item = self.print_line = False
		ctx = Run(
			targets=self.inputs, model=opt("model"), api_key=api_key, api_base=api_base,
			fallback_model=opt("fallback_model"), encryptor=encryptor, dry_run=self.run_opts.get("dry_run", False),
			verbose=self.run_opts.get("verbose", False), context=context, results=[], max_workers=opt("max_workers"),
			subagent=subagent, mode="" if mode == "auto" else mode, mode_is_auto=auto,
			sync=False if opt("async_tasks") else self.sync, backend=frontend, session_id=session_id,
			isolated=opt("isolated"), in_scope=in_scope, out_of_scope=out_of_scope, dangerous=opt("dangerous"),
			permission_engine=engine, run_item_update_hooks=partial(self.run_hooks, 'on_item_update', sub='item'),
			aborted=lambda: is_revoked(context.get("celery_id")), budget=Budget(opt("max_iterations")),
			prompt=prompt, session_name=session_name, resume=opt("resume") and not subagent,
			intent_model=opt("intent_model") or opt("model"), temperature=opt("temperature"), window=opt("max_tokens_total"),
			extra_tools=opt("extra_tools"), workspace=str(self.reports_folder), workspace_name=self.workspace_name,
			context_includes=includes, context_warnings=opt("context_warnings"),
			emit=lambda item: self.add_result(item, print=False),
			relocate=lambda folder: setattr(self, "_reports_folder", folder))
		frontend.on_session(ctx)
		tui = get_tui() if subagent else None
		if tui is not None and hasattr(tui, "tui_set_decrypt"):  # the placeholders it mints are only in its own map
			tui.tui_set_decrypt(encryptor.decrypt, session_id=session_id)
		return ctx, credential_error
