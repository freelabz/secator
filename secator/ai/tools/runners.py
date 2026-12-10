"""run_task and run_workflow, and what every child runner of the ai task shares."""
import json
import signal
import uuid
from dataclasses import dataclass

from secator.ai.prompts import AI_MAX_RESULTS
from secator.ai.tools.base import (
	BaseTool, ToolError, _DESCRIPTION_SCHEMA, _TARGETS_SCHEMA, _function, _param, result_context)
from secator.config import CONFIG
from secator.output_types import Ai, Info
from secator.runners import Task, Workflow
from secator.runners._helpers import disabled_message, is_disabled
from secator.runners.task import TaskNotFoundError
from secator.template import TemplateLoader
from secator.tree import build_runner_tree, get_flat_node_list
from secator.utils import debug

# Tasks that run an arbitrary command: only reachable through run_shell and its permission layers.
_SHELL_COMMAND_TASKS = ("command", "msfconsole")
# Options the model may not set on a child: they would lift a restriction or redirect its output.
_FORBIDDEN_CHILD_OPT_KEYS = frozenset({
	"dangerous", "interactive", "hooks", "sync", "subagent", "tty", "dry_run", "exporters", "enable_reports",
	"isolated", "output_path", "reports_folder", "cwd", "in_scope", "out_of_scope", "env", "pii_map",
})
_MAX_CHILD_ITERATIONS = 25


@dataclass
class Child:
	"""A child runner about to start."""
	runner_type: str
	name: str
	template: TemplateLoader
	runner_cls: type
	opts: dict


def resolves_to_ai_task(name):
	"""Whether a task name is the ai task or one of its variants (`ai/<suffix>`)."""
	return str(name or "").split("/")[0].strip().lower() == "ai"


def _sanitize_child_opts(opts):
	"""Options the model gave for a child, without the keys it may not set."""
	from secator.loader import discover_tasks
	if not isinstance(opts, dict):
		return {}
	shorts = {
		conf["short"] for cls in discover_tasks() for name, conf in cls.opts.items()
		if name == "output_path" and conf.get("short")}
	clean = {
		key: value for key, value in opts.items()
		if str(key) not in _FORBIDDEN_CHILD_OPT_KEYS and str(key) not in shorts
		and not str(key).startswith("print_") and not str(key).endswith((".output_path", "_output_path"))}
	cap = clean.pop("max_iterations", None)
	if isinstance(cap, (int, float)) and not isinstance(cap, bool):
		clean["max_iterations"] = max(1, min(int(cap), _MAX_CHILD_ITERATIONS))
	return clean


def _is_heavy_runner(runner_type, name, opts=None, targets=None):
	"""Whether a child is dispatched to its own worker instead of running inside the ai task."""
	from secator.runners._helpers import resolve_task_queue
	if runner_type != "task":
		return True
	if resolves_to_ai_task(name):
		return False
	try:
		cls = Task.get_task_class(name)
	except Exception:
		return False
	targets = [targets] if isinstance(targets, str) else targets  # one target given as a string, not its characters
	targets, opts = list(dict.fromkeys(targets or [])), opts or {}
	if len(targets) > CONFIG.addons.ai.inline_max_targets:
		return True
	if opts.get("parent_scope") or any(str(key).endswith("_") and str(key).rstrip("_") == "targets" for key in opts):
		return True
	if cls.would_chunk(targets, True, opts) or cls.would_chunk(targets, False, opts):
		return True
	try:
		profile = resolve_task_queue(cls, opts)
	except Exception:  # an unresolvable queue: dispatch rather than block the ai task's worker
		return True
	return profile in set(CONFIG.addons.ai.dispatch_profiles or [])


def _build_hooks_from_context(context):
	"""Driver hooks of the run's drivers, rebuilt for a child (hook functions do not travel in a context)."""
	from secator.loader import discover_external_drivers, get_available_drivers, order_drivers
	from secator.utils import deep_merge_dicts, import_dynamic
	drivers = list(context.get("drivers", []))
	if not drivers:
		return {}
	discover_external_drivers()
	supported = set(get_available_drivers())
	hooks = [import_dynamic(f"secator.hooks.{driver}", "HOOKS") for driver in order_drivers(drivers)
	         if driver in supported]
	hooks = [h for h in hooks if h]
	return deep_merge_dicts(*hooks) if hooks else {}


def child_context(call, ctx, runner_type="task", context=None):
	"""Context and driver hooks of a child runner: its own id, the run's drivers."""
	context = result_context(call, ctx) if context is None else context
	context[f"{runner_type}_id"] = str(uuid.uuid4())
	if ctx.subagent:
		context["subagent"] = ctx.context.get("subagent", True)
	# A run that persists must never start a child that would not: its findings would be lost.
	try:
		hooks = _build_hooks_from_context(context)
	except Exception as e:
		if not context.get("drivers"):
			return context, {}
		raise ToolError(f"Subagent spawn denied: persistence hook rebuild failed — {type(e).__name__}: {e}", "warning")
	if context.get("drivers") and not hooks:
		raise ToolError("Subagent spawn denied: parent has persistence drivers but child hook rebuild "
		                "was empty (would silently drop findings/docs)", "warning")
	return context, hooks


def child_run_opts(ctx):
	"""Run options every child gets: quiet, reported, under the run's scope and sandbox."""
	opts = {
		"print_item": not ctx.silent,
		"print_line": ctx.verbose and not ctx.silent,
		"print_progress": False,
		"print_reports_message": False,
		"enable_reports": True,
		"exporters": [],
		"sync": ctx.sync,
		"has_parent": True,
		"isolated": ctx.isolated,
	}
	if not ctx.dangerous:
		opts.update({key: value for key in ("in_scope", "out_of_scope") if (value := getattr(ctx, key))})
	return opts


def resolve_task(name, tool="run_task"):
	"""The child for a task name; raises ``ToolError`` when it does not exist or runs arbitrary commands."""
	from secator.loader import discover_tasks, find_templates
	try:
		task_cls = Task.get_task_class(name)
	except TaskNotFoundError:
		if name in {t["name"] for t in find_templates() if t.get("type") == "workflow"} and not is_disabled(name, "workflow"):
			hint = f" '{name}' IS a workflow — call it with run_workflow, not run_task."
		else:
			available = sorted(
				t.__name__ for t in discover_tasks() if t.__name__ not in _SHELL_COMMAND_TASKS and not is_disabled(t.__name__))
			hint = f" Pick one of the available tasks: {', '.join(available)}."
		raise ToolError(f"Task '{name}' not found — not a valid secator task.{hint}")
	_refuse_shell_tasks(name, [task_cls], tool)
	_refuse_disabled(name, "task", tool)
	template = TemplateLoader(input={
		"type": "task",
		"name": name,
		"description": (task_cls.__doc__ or "").strip() or None,
		"input_types": list(task_cls.input_types or []),
		"tags": list(task_cls.tags or []),
	})
	return Child("task", name, template, Task, {})


def resolve_workflow(name):
	"""The child for a workflow name; raises ``ToolError`` when it does not exist or holds a command task."""
	from secator.loader import find_templates
	template = TemplateLoader(name=f"workflows/{name}")
	if not template.get("name"):
		available = sorted(
			t["name"] for t in find_templates() if t.get("type") == "workflow" and not is_disabled(t["name"], "workflow"))
		raise ToolError(f"Workflow '{name}' not found — not a valid secator workflow. "
		                f"Pick one of the available workflows: {', '.join(available)}.")
	try:
		tree = build_runner_tree(template)
	except Exception:  # a malformed template cannot be vetted: refuse it
		tree = None
	classes = None
	if tree is not None and not isinstance(tree, str):
		classes = []
		for node in get_flat_node_list(tree):
			if node.type == "task":
				try:
					classes.append(Task.get_task_class(node.name))
				except TaskNotFoundError:
					pass
	_refuse_shell_tasks(name, classes, "run_workflow")
	_refuse_disabled(name, "workflow", "run_workflow")
	return Child("workflow", name, template, Workflow, {})


def _refuse_shell_tasks(name, classes, tool):
	shell_classes = tuple(Task.get_task_class(n) for n in _SHELL_COMMAND_TASKS)
	if classes is None or any(issubclass(cls, shell_classes) for cls in classes):
		raise ToolError(f"'{name}' cannot run via {tool}: use run_shell to run shell or msfconsole commands.")


def _refuse_disabled(name, runner_type, tool):
	if is_disabled(name, runner_type):
		raise ToolError(f"{runner_type.capitalize()} '{name}': {disabled_message(runner_type, name)} Do not use it again: "
		                f"pick another {runner_type} from the library reference.", level="warning")


def build_runner(child, targets, call, ctx, context=None):
	"""Construct a child runner wired to the run's drivers; returns it and its context."""
	from secator.rich import attach_display_hooks
	loud = not ctx.silent and not ctx.subagent
	run_opts = {
		**child_run_opts(ctx),
		"print_cmd": loud,
		"print_cmd_icon": "└",
		"tty": not ctx.subagent and ctx.sync and not ctx.backend.owns_display,
		**child.opts,
		"description": call.description,
	}
	if child.runner_type == "workflow":
		run_opts.update(print_start=loud, print_end=loud)
	# Heavy work leaves the ai task's worker: it is dispatched and its results are polled.
	if run_opts["sync"] and _is_heavy_runner(child.runner_type, child.name, child.opts, targets):
		from secator.celery import IN_WORKER
		if IN_WORKER:
			run_opts.update(sync=False, tty=False)
	context, hooks = child_context(call, ctx, child.runner_type, context)
	attach_display_hooks(hooks, child.runner_cls)
	try:
		runner = child.runner_cls(child.template, targets, run_opts=run_opts, hooks=hooks, context=context)
	except TaskNotFoundError as e:
		raise ToolError(str(e))
	ctx.record_runner(runner, context[f"{child.runner_type}_id"])
	return runner, context


def runner_card(child, targets, call, runner_id, context, **extra):
	"""The item that shows a child runner starting."""
	return Ai(content=child.name, ai_type=child.runner_type, _context=context, extra_data={
		"targets": targets,
		"opts": {k: v for k, v in child.opts.items() if k not in ("api_key", "api_base", "pii_map")},
		"runner_id": runner_id,
		"runner_type": child.runner_type,
		"description": call.description,
		**extra})


def stop_runner(runner):
	"""Stop a live child: a dispatched one through its Celery tasks, a local one through its process. The child
	ends REVOKED.

	Returns how it was stopped, or '' when it has nothing to stop or cannot stop it.
	"""
	if runner.sync and getattr(runner, "process", None) is None and not resolves_to_ai_task(runner.config.name):
		return ""  # in-process, not ai: nothing here reaches the commands it runs
	runner.revoked = True
	if not runner.sync and runner.celery_ids_map:
		runner.stop_celery_tasks()
		return "revoked its Celery tasks"
	if getattr(runner, "process", None) is not None:
		runner.stop_process(exit_ok=True, sig=signal.SIGTERM)
		return "killed its running command"
	if runner.celery_ids_map:
		# Eager tasks of this process: marked revoked where a running ai task looks, it stops at its next step.
		from celery.worker import state
		state.revoked.update(list(runner.celery_ids_map))  # a dict would be read as a revoke message
		return "revoked its in-process tasks"
	return ""


def stop_children(ctx, call_id=None):
	"""Stop the children this run started that still run: all of them, or those of one call."""
	for runner in {id(r): r for r in list(ctx.spawned_runners.values())}.values():  # a job thread may add one
		if not runner.done and call_id in (None, runner.context.get("tool_call_id")):
			try:
				stop_runner(runner)
			except Exception as e:  # noqa: BLE001 - the other children are still stopped
				debug(f'could not stop {runner.unique_name}: {e}', sub='runner.ai')


def follow(runner, ctx):
	"""The child's items; a child the caller stops reading is stopped. Its reports become readable."""
	items = iter(runner)
	try:
		for item in items:
			yield item
	except BaseException as e:
		if not runner.done:
			stop_runner(runner)
		if isinstance(e, GeneratorExit):
			# An interrupted runner still yields what its tasks returned: it is read to its end, so that it ends
			# in a final state. Closing it instead is refused by its generator.
			try:
				items.throw(e)
				for _ in items:
					pass
			except (GeneratorExit, StopIteration):
				pass
		raise
	if runner.reports_folder:
		folder = str(runner.reports_folder)
		ctx.permission_engine.add_runtime_allow([("read", f"{folder}/*"), ("read", folder)])


def _runner_schema(name, description, name_description, opts_description):
	return _function(name, description, {
		"name": _param("string", name_description),
		"targets": _TARGETS_SCHEMA,
		"description": _DESCRIPTION_SCHEMA,
		"background": _param("boolean", (
			"Run this call as a BACKGROUND job: it is approved like any call, started, and your turn goes on WITHOUT "
			"waiting for it. When omitted, heavy runs default to the background (every workflow, and a task that is "
			"long-running, chunked or on many targets, e.g. nuclei, or ffuf with a big wordlist) and light ones run "
			"in the foreground. Read a job's results with check_background_jobs; stop it with cancel_background_job. "
			"Pass false only for a quick check whose result you need right now.")),
		"opts": _param("object", opts_description),
	}, ["name", "targets", "description"])


class RunTask(BaseTool):
	name = "run_task"
	action = runner_type = "task"
	untrusted = stored = True
	background = False   # set per call in preflight: a call without `background` runs a heavy child as a job
	schema = _runner_schema("run_task", (
		"Run a secator security task (e.g. naabu, httpx, nuclei) against targets. To spawn an AI subagent use run_subagent (NOT name='ai'). "  # noqa: E501
		"Shell and Metasploit console commands go through run_shell (the command and msfconsole tasks are refused here). "  # noqa: E501
		"Example (good): run_task(name='naabu', targets=['10.0.0.1'], opts={'ports':'1-1000'}, description='Scan common ports'). "  # noqa: E501
		"Bad: run_task(name='naabu') — no targets; run_task() — no args."
	), "The task name (e.g. naabu, httpx, nuclei, ffuf).",
		"Optional task-specific options (e.g. ports, rate_limit). Control/security flags are ignored.")

	def display(self, call):
		parts = [f"{self.action}: {call.get('name', '')}"]
		return " ".join(parts + [f"{key}={call[key]}" for key in ("targets", "opts") if call.get(key)])

	def label(self, call):
		opts, targets = call.get("opts", {}), call.get("targets", [])
		if isinstance(opts, dict) and opts.get("session_name"):
			return opts["session_name"]
		targets = [targets] if isinstance(targets, str) else targets
		return f"{call.get('name', '?')} on {targets[0] if len(targets) == 1 else f'{len(targets)} targets'}"

	def reread(self, runner_id, count):
		if not runner_id:
			return super().reread(runner_id, count)
		kind, note = self.runner_type, ""
		scope = f'query_workspace(query={{"_context.{kind}_id": "{runner_id}"'
		if count > AI_MAX_RESULTS:
			note = "\n" + json.dumps({"runner_id": runner_id, "runner_type": kind, "hint": (
				f'Only the first {AI_MAX_RESULTS} of {count} findings from {kind} '
				f'"{runner_id}" are shown; all are stored in the workspace. To read the rest, do '
				f'NOT re-run — query scoped to this runner: {scope}}}) (add "_type"/filters to narrow).'
			)}, separators=(",", ":"))
		return note, (
			f'\nThe full results are stored as workspace findings. Read them with a TARGETED query scoped to '
			f'this run — {scope}, "_type": "<type>"}}) — and narrow further (severity/name/...). '
			f'Do NOT re-run the {kind}.')

	def resolve(self, name):
		if resolves_to_ai_task(name):
			raise ToolError('To spawn an AI subagent, use the run_subagent tool, not run_task(name="ai").')
		return resolve_task(name)

	def preflight(self, call, ctx):
		call.state = self.resolve(call.get("name", ""))
		call.state.opts = {**_sanitize_child_opts(call.get("opts", {})), "dangerous": False}
		if call.state.runner_type == "task" and call.state.name == "search_vulns":
			# Its findings are stored on the part before `~`: a bare product would stand for the asset.
			targets = call.get("targets", ctx.targets)
			bare = [t for t in ([targets] if isinstance(targets, str) else targets or [])
			        if "~" not in str(t) or not str(t).split("~")[0].strip()]
			if bare:
				raise ToolError(f"search_vulns targets must be '<matched_at>~<product> <version>' (or "
				                f"'<matched_at>~<CPE>'), matched_at being the asset the product was seen on; got {bare}.")
		# Heavy work runs as a background job unless the model says otherwise: a long scan must not block the turn.
		# A subagent keeps waiting for its children: it is a job of its parent already. A dynamic profile (e.g. a
		# fuzzer's wordlist size) is worked out here, at admission.
		if ctx.jobs is not None and not ctx.subagent and call.get("background") is None:
			call.background = _is_heavy_runner(
				call.state.runner_type, call.state.name, call.state.opts, call.get("targets", ctx.targets))

	def run(self, call, ctx):
		child, targets = call.state, call.get("targets", ctx.targets)
		if ctx.dry_run:
			yield Info(message=f"[DRY RUN] Would run {child.runner_type}: {child.name} on {targets}")
			return
		runner, context = build_runner(child, targets, call, ctx)
		yield runner_card(child, targets, call, context[f"{child.runner_type}_id"], context)
		yield from follow(runner, ctx)


class RunWorkflow(RunTask):
	name = "run_workflow"
	action = runner_type = "workflow"
	schema = _runner_schema(
		"run_workflow", "Run a secator workflow (a composed sequence of tasks) against one or more targets.",
		"The workflow name.", "Optional workflow options (e.g. profiles). Control/security flags are ignored.")

	def resolve(self, name):
		return resolve_workflow(name)
