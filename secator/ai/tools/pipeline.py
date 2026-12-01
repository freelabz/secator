"""The one path a tool call takes: admit (parse, permissions, preflight), run, shape the model-facing result."""
import inspect
import json
import queue
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass, field

from secator.ai.encryption import _decrypt_dict, find_placeholders
from secator.ai.guardrails.engine import CHECK_FAULTS
from secator.ai.history import MAX_ACTION_TOKENS, cap_message, truncate_to_tokens
from secator.ai.interactivity import Aborted, Prompt, UserInputTimeout
from secator.ai.prompts import AI_MAX_RESULTS, format_tool_result
from secator.ai.tools.base import Call, Denial, ExternalTool, ToolError, TOOLS_BY_NAME, clip, result_context
from secator.config import CONFIG
from secator.output_types import Ai, Error, Info, OutputType, Progress, Stat, State, Warning, INTERNAL_FIELDS
from secator.utils import debug, strip_ansi

UNANSWERED_ASK = "needs user approval, but no user can answer in this non-interactive run"
_MAX_ASK_ROUNDS = 5
_DONE = object()
_POLL = 1   # seconds between two looks at whether the run was revoked while its tools produce nothing
# Ai items the model reads back; every other Ai item is display only.
_MODEL_AI_TYPES = ("shell_output", "response", "mode_changed")
# permission type -> (question, denial); `{v}` is the value asked about
_ASK_TEXTS = {
	"shell": ("Shell command requires approval", "Action denied: shell command not approved"),
	"target": ("Target {v} requires approval", "Action denied: target {v} not approved"),
	"read": ("Read access to {v} requires approval", "Action denied: read access to {v} not approved"),
	"write": ("Write access to {v} requires approval", "Action denied: write access to {v} not approved"),
	"env": ("Use of environment variable(s) {v} requires approval",
	        "Action denied: use of environment variable(s) {v} not approved"),
}
_JSON_TYPES = {list: "array", str: "string", bool: "boolean", int: "number", float: "number"}
# rejection kind -> what the retry message says about it
_REJECTIONS = {
	"malformed": "had malformed or missing arguments",
	"unknown": "named a tool that does not exist",
	"unavailable": "named a tool that is not available in the current mode",
	"placeholder": "used a placeholder that matches no known value",
	"denied": "were denied by guardrails",
}
_DENIED_RETRY = ("Some actions were denied by guardrails. "
                 "Try alternative approaches that stay within allowed permissions.")
_SKIPPED = "not run: the user sent a new message instead of answering the approval prompt"


class Interjected(Exception):
	"""The user sent a message instead of answering an approval prompt."""

	def __init__(self, steers):
		super().__init__(_SKIPPED)
		self.steers = steers


@dataclass
class Result:
	"""One tool message for the model."""
	call: Call
	content: str
	kind: str = "ok"          # ok, or the rejection kind
	runner_id: str = ""       # the runner whose stored findings hold this result, when there is one
	runner_type: str = ""
	index: int = 0            # position of the call in the model's reply


@dataclass
class Outcome:
	"""What a batch of calls came to."""
	kind: str = "results"     # results | blocked | interjected
	results: list = field(default_factory=list)   # in call order
	ran: list = field(default_factory=list)       # the calls that passed admission
	steers: tuple = ()        # interjected: the messages the user sent instead of an answer

	def retry_instruction(self):
		"""What to tell the model when no call of the batch ran."""
		kinds = [r.kind for r in self.results]
		if set(kinds) <= {"denied"}:
			return _DENIED_RETRY
		counts = "; ".join(f"{kinds.count(kind)} {text}" for kind, text in _REJECTIONS.items() if kind in kinds)
		return f"No tool call ran: {counts}. Read each tool result, fix the call and retry."


def execute(tool_calls, ctx):
	"""Run one batch of model tool calls: yields their items, returns an ``Outcome``.

	A prompt nobody answers in time ends the batch with ``UserInputTimeout``, a revoked run with ``Aborted``:
	nothing is recorded for it.
	"""
	out, seen, segment = Outcome(), len(ctx.results or ()), []
	try:
		for index, tool_call in enumerate(tool_calls):
			answered, call = len(out.results), None
			try:
				if out.kind == "interjected":
					raise Interjected(out.steers)
				call = yield from _admit(tool_call, ctx, out)
			except Interjected as e:  # this call and the ones after it are not run
				out.kind, out.steers = "interjected", e.steers
				yield _answer(out, ctx, Call(tool_call.function.name, id=tool_call.id),
				              json.dumps({"error": f"Action {_SKIPPED}."}), _SKIPPED, "interjected", blocked=True)
			for result in out.results[answered:]:
				result.index = index
			if call is None:
				continue
			call.index = index
			out.ran.append(call)
			segment.append(call)
			if _tool(call.name).ends_segment:
				yield from _run_segment(segment, ctx, out)
				segment = []
		limit = CONFIG.addons.ai.subagent_max_unapproved
		if out.kind == "results" and ctx.subagent and 0 < limit <= ctx.unapproved_streak:
			out.kind = "blocked"
		yield from _run_segment(segment, ctx, out)
	finally:
		# Items are kept as objects while the batch runs: whoever consumes them (a runner) completes them.
		if ctx.results is not None:
			ctx.results[seen:] = [r.toDict() if isinstance(r, OutputType) else r for r in ctx.results[seen:]]
	out.results.sort(key=lambda result: result.index)
	return out


def _run_segment(calls, ctx, out):
	"""Run admitted calls and record their results; a revoked run stops between two items."""
	running = _run_all(calls, ctx)
	try:
		for call, item in running:
			if ctx.aborted():
				raise Aborted()
			if _keep(call, item, ctx):
				yield item
	finally:
		running.close()  # a tool that is not read to its end stops what it started
	yield from _results(calls, out, ctx)


def _tool(name):
	"""The registered tool of that name; an external one behind the plugin API it was written against."""
	tool = TOOLS_BY_NAME.get(name)
	return ExternalTool(tool) if tool is not None and tool.external else tool


def dispatch(call, ctx, tool=None):
	"""Preflight and run one call outside a batch: yields its items; a failure is an item, never an exception."""
	tool = tool or _tool(call.name)
	done = yield from _items(tool.preflight, tool, call, ctx)
	if isinstance(done, Denial):
		yield Warning(message=str(done), _context=result_context(call, ctx))
	elif not done:
		yield from _items(tool.run, tool, call, ctx)


# --- admission: the sequential part, so prompts never race --------------------------------------------------

def _admit(tool_call, ctx, out):
	"""Parse and check one model tool call; returns the ``Call`` to run, or None when it was answered here."""
	name, call_id, args = tool_call.function.name, tool_call.id, tool_call.function.arguments
	tool = _tool(name)
	params = (tool.schema if tool else {}).get("function", {}).get("parameters", {})
	types = {key: spec.get("type", "any") for key, spec in params.get("properties", {}).items()}

	def reject(kind, error, reason, **hint):
		debug(f"[tool_call] {name} id={call_id} rejected: {reason}", sub="llm")
		error = f"Tool call '{call_id}' rejected: {error}"
		return _answer(out, ctx, Call(name, id=call_id), json.dumps({"error": error, **hint}, separators=(",", ":")),
		               reason, kind)

	def incomplete(kind, error):
		return reject(kind, error, f"rejected: {error}", required_fields=params.get("required", []), schema=types,
		              hint="Provide all required fields. Retry with a complete arguments object.")

	if tool is None:
		yield incomplete("unknown", f"unknown tool '{name}'")
		return None
	if ctx.tools is not None and name not in ctx.tools:
		yield reject("unavailable", f"tool '{name}' is not available in the current mode",
		             "rejected: not available in this mode", hint="Use only the tools offered for this turn.")
		return None
	if isinstance(args, str):
		try:
			args = json.loads(args)
		except (json.JSONDecodeError, TypeError) as e:
			yield reject("malformed", f"malformed JSON arguments ({e})", "malformed arguments",
			             raw_arguments=tool_call.function.arguments[:200], expected_schema=types,
			             hint="Retry with properly formatted JSON arguments.")
			return None
	if args and not isinstance(args, dict):
		json_type = _JSON_TYPES.get(type(args), type(args).__name__)
		yield incomplete("malformed", f"arguments must be a JSON object, got a JSON {json_type}")
		return None
	if not args and params.get("required") and not tool.ends_turn:
		yield incomplete("malformed", "empty arguments")
		return None
	debug(f"[tool_call] {name} id={call_id} args={args}", sub="llm")
	args = _decrypt_dict(_coerce(args or {}, types, scalars=not tool.external), ctx.encryptor)
	unresolved = find_placeholders(args)
	if unresolved:
		tokens = ", ".join(unresolved)
		yield _answer(out, ctx, Call(name, id=call_id), json.dumps({
			"error": f"Tool call '{call_id}' rejected: unknown sensitive-data placeholder(s) {tokens}.",
			"hint": "Only use placeholders exactly as they appear in this conversation's data. "
			        "Re-query the workspace to get a valid reference to the value, then retry.",
		}), f"unresolved placeholder(s): {tokens}", "placeholder")
		return None
	args.pop("action", None)
	if "uuid" in args and "_uuid" not in args:  # a common misspelling of the identity argument
		args["_uuid"] = args.pop("uuid")
	call = Call(name, args, id=call_id, raw=tool_call)
	denial = None
	if not ctx.dangerous:
		try:
			denial = yield from authorize(call, ctx)
		except (ValueError, TypeError) as e:
			denial = Denial(f"Guardrail check failed for this action: {e}. Fix the arguments "
			                f"(e.g. a malformed or unresolvable target) and retry.")
	done = denial or (yield from _each(
		_items(tool.preflight, tool, call, ctx), lambda item: item if _keep(call, item, ctx) else None))
	debug(f"[guardrails] {name}({call.description}) => {'denied' if isinstance(done, Denial) else 'ok'}", sub="guardrail")
	if isinstance(done, Denial):
		yield _deny(out, ctx, tool, call, done)
		return None
	ctx.unapproved_streak = 0
	call.done = bool(done)
	return call


def _each(items, keep):
	"""Yield ``keep(item)`` for the items it does not turn into None; returns what ``items`` returned."""
	try:
		while True:
			try:
				item = next(items)
			except StopIteration as stop:
				return stop.value
			item = keep(item)
			if item is not None:
				yield item
	finally:
		items.close()


def _coerce(args, types, scalars=True):
	"""Arguments a provider sent as strings, back in the type their schema declares; a bad number is dropped."""
	coerced = ("object", "array", "integer", "boolean") if scalars else ("object", "array")
	for key, value in list(args.items()):
		if not isinstance(value, str) or types.get(key) not in coerced:
			continue
		try:
			parsed = json.loads(value)
		except (json.JSONDecodeError, TypeError, ValueError):
			parsed = None
		if types[key] in ("object", "array"):
			args[key] = value if parsed is None else parsed
		elif type(parsed) is (bool if types[key] == "boolean" else int):
			args[key] = parsed
		else:
			del args[key]
	return args


def _answer(out, ctx, call, content, reason, kind, blocked=False):
	"""Record the result of a call that did not run and return its ``tool_result`` item."""
	content = ctx.encryptor.encrypt(content)
	out.results.append(Result(call, content, kind))
	return Ai(
		content=f"[{call.name}] {reason}", ai_type="tool_result",
		extra_data={"error": True, "tool_name": call.name, "reason": reason, "blocked": blocked},
		message=cap_message({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": content}),
		_context=dict(ctx.context))


def _deny(out, ctx, tool, call, denial):
	"""Show a denial, count it toward a subagent's limit, and answer the call with it."""
	from secator.rich import display_denial
	shown = tool.display(call)
	display_denial(call.description, denial, shown, subagent=ctx.session_id if ctx.subagent else None)
	if ctx.subagent:
		if denial.unanswered:
			ctx.unapproved_streak += 1
		kind = "unapproved" if denial.unanswered else "denied"
		ctx.blocked[kind][shown or call.description] = denial.replace(f" ({UNANSWERED_ASK})", "")
	return _answer(out, ctx, call, json.dumps({"error": denial}, separators=(",", ":")), denial, "denied", blocked=True)


# --- permissions ----------------------------------------------------------------------------------------------

def url_denial(engine, url):
	"""Why a tool may not fetch a URL, or None: deny rules and the scope apply, nothing is asked."""
	try:
		verdict = engine.check_value("target", url)
	except CHECK_FAULTS as e:
		return f"Action denied by guardrails: target check error (fail-closed): {type(e).__name__}"
	return _denial_text(verdict) if verdict.decision == "deny" and verdict.kind != "no_rule" else None


def _denial_text(verdict, after_prompt=False):
	"""Model-facing text of a deny verdict."""
	if after_prompt:
		return f"Action denied after prompt: {verdict.reason}"
	if verdict.kind in ("out_of_scope", "not_in_scope"):
		return f"Target {verdict.value} is not in the allowed scope (reason: out_of_scope)"
	return f"Action denied by guardrails: {verdict.reason}"


def ask(ctx, question, permission_type, value, deny_message, command=""):
	"""Put one approval to the front end; generator returning a ``Denial`` or None. Only "allow" approves."""
	answer = None
	if ctx.backend is not None:
		answer = yield from ctx.backend.ask(Prompt(
			"permission", question, ["allow", "allow_all", "deny"], ptype=permission_type, value=value, command=command))
		if answer is not None and answer.steers:
			raise Interjected(answer.steers)
		if not ctx.backend.interactive:
			return Denial(f"{deny_message} ({UNANSWERED_ASK})", unanswered=True)
	return None if answer is not None and answer.text == "allow" else Denial(deny_message)


def authorize(call, ctx):
	"""Check one call against the permission engine, asking when it says so; returns a ``Denial`` or None."""
	engine = ctx.permission_engine
	if engine is None:
		return None
	tool = _tool(call.name)
	request = tool.permission(call)
	denied = next(filter(None, (url_denial(engine, url) for url in tool.urls(call))), None)
	if denied:
		return Denial(denied)
	call.verdict = verdict = engine.check_action(request)
	if verdict.decision == "deny":
		return Denial(_denial_text(verdict))
	if tool.own_asks:
		return None
	for _ in range(_MAX_ASK_ROUNDS):
		if verdict.decision != "ask":
			return None
		for pending in verdict.pending:
			is_shell = pending.ptype == "shell"
			# An approval given earlier in this round may already cover this value.
			if not is_shell and engine.check_value(pending.ptype, pending.value).decision == "allow":
				continue
			question, deny_message = (text.format(v=pending.value) for text in _ASK_TEXTS.get(pending.ptype, (
				f"{pending.ptype.capitalize()} {{v}} requires approval",
				f"Action denied: {pending.ptype} {{v}} not approved")))
			denial = yield from ask(
				ctx, pending.reason or question if is_shell else question, pending.ptype, pending.value, deny_message,
				command=pending.value if is_shell else tool.display(call))
			if denial:
				return denial
			if is_shell:
				engine.approved_shell_commands.add(pending.value.strip())
		verdict = engine.check_action(request)
		if verdict.decision == "deny":
			return Denial(_denial_text(verdict, after_prompt=True))
	if verdict.decision == "ask":
		return Denial(f"Action denied: guardrail check unresolved after {_MAX_ASK_ROUNDS} prompts")
	return None


# --- running ----------------------------------------------------------------------------------------------------

def _items(step, tool, call, ctx):
	"""Items of a tool step, tied to the call; a failure becomes an item. Returns what the step returned."""
	context = result_context(call, ctx)

	def stamp(item):
		if isinstance(item, Ai) and item.ai_type == "permission":  # a prompt belongs to the conversation
			return item
		own = (item.get("_context") if isinstance(item, dict) else item._context) or {}
		if not own and not tool.external:
			own = context
		elif call.id and "tool_call_id" not in own:
			own = {**own, "tool_call_id": call.id, "tool_call_name": call.name}
		if isinstance(item, dict):
			item["_context"] = own
		else:
			item._context = own
		return item

	try:
		steps = step(call, ctx)
		return (yield from _each(steps, stamp)) if inspect.isgenerator(steps) else steps
	except (UserInputTimeout, Interjected):
		raise
	except ToolError as e:
		yield (Warning if e.level == "warning" else Error)(message=str(e), _context=context)
	except Exception as e:  # a failing tool is that call's result, never the end of the run
		trace = traceback.format_exc()
		detail = "\n".join([f"{type(e).__name__}: {e}" if str(e) else type(e).__name__] + trace.strip().splitlines()[-6:])
		yield Error(message=f"Action failed with error: {clip(detail, 400)}\nFix the issue and try again.",
		            traceback=trace, _context=context)
	return True


def _run(call, ctx):
	"""The items of one admitted call."""
	tool = _tool(call.name)
	if not call.done:
		yield from _items(tool.run, tool, call, ctx)


def _run_all(calls, ctx):
	"""(call, item) pairs of the admitted calls.

	One call runs on this thread (terminal, menus, Ctrl-C). Several run in a pool, and so does one call whose
	wait must be able to end before it does: in a worker (a revoke), or when its tool declares a timeout.
	"""
	from secator.definitions import IN_WORKER
	if len(calls) > 1 or (calls and (IN_WORKER or _tool(calls[0].name).timeout)):
		yield from _run_pool(calls, ctx)
	elif calls:
		items = _run(calls[0], ctx)
		try:
			for item in items:
				yield calls[0], item
		finally:
			items.close()


def _run_pool(calls, ctx):
	"""Run calls in threads; the wait for their items ends when the run is revoked or a tool passes its timeout.

	Items come as produced under a TUI or in a worker, else in call order at the end, under a progress panel.
	"""
	from secator.ai.tools.runners import stop_children
	from secator.definitions import IN_WORKER
	from secator.rich import batch_progress, console, get_tui
	from secator.utils import format_token_count
	batch = len(calls) > 1
	live = not batch or get_tui() is not None or IN_WORKER
	panel = None if live or ctx.subagent else batch_progress()
	rows, kept, results, stopped = {}, {id(call): [] for call in calls}, queue.Queue(), threading.Event()
	deadlines = {id(call): time.monotonic() + tool.timeout for call in calls if (tool := _tool(call.name)).timeout}
	waiting, abandoned = {id(call) for call in calls}, False
	# The calls of a batch run quietly, under the cap on subagents of one turn. Set on the run itself, which
	# waits here meanwhile: a copy would lose what a tool leaves on it.
	flags = ctx.silent, ctx.in_batch
	if batch:
		ctx.silent = ctx.in_batch = True
		ctx.context["ai_subagent_turn_count"] = 0

	def work(call):
		items = _run(call, ctx)
		try:
			for item in items:
				if stopped.is_set():
					break
				results.put((call, item))
		finally:
			items.close()
			results.put((call, _DONE))

	def expire():
		"""Answer the calls that passed their timeout; their threads may never return."""
		late = [c for c in calls if id(c) in waiting and deadlines.get(id(c), float("inf")) < time.monotonic()]
		for call in late:
			del deadlines[id(call)]
			stop_children(ctx, call.id)
			message = f"{call.name} timed out after {_tool(call.name).timeout}s."
			results.put((call, Error(message=message, _context=result_context(call, ctx))))
			results.put((call, _DONE))
		return bool(late)

	for call in calls if panel else ():
		tool = _tool(call.name)
		if tool.runner_type:  # the card of a child runner; any other call is named by its row
			console.print(Ai(content=call.description, ai_type=tool.action,
			                 extra_data={"targets": call.get("targets", ctx.targets), "opts": call.get("opts", {})}))
		rows[id(call)] = panel.add_task("", label=tool.label(call), state="[bold cyan]RUNNING[/]", count="", tokens="")
	pool = ThreadPoolExecutor(max_workers=ctx.max_workers or 3)
	try:
		with panel or nullcontext():
			for call in calls:
				pool.submit(work, call)
			while waiting:
				if ctx.aborted():
					raise Aborted()
				abandoned = bool(deadlines) and expire() or abandoned
				try:
					call, item = results.get(timeout=_POLL)
				except queue.Empty:
					continue
				if id(call) not in waiting:  # a call that timed out: what it still produces is not read
					continue
				if item is _DONE:
					waiting.discard(id(call))
					if panel:
						items = kept[id(call)]
						state = "[red]FAILURE[/]" if any(isinstance(i, Error) for i in items) else "[green]SUCCESS[/]"
						count = sum(1 for i in items if isinstance(i, OutputType))
						panel.update(rows[id(call)], state=state, count=f"{count} results")
				elif isinstance(item, Ai) and item.ai_type == "token_usage":
					if panel:
						used, window = (format_token_count((item.extra_data or {}).get(key, 0), compact=True)
						                for key in ("tokens", "context_window"))
						panel.update(rows[id(call)], tokens=f"[gray42]{used}/[dim red]{window}[/][/]")
				elif live:
					yield call, item
				else:
					kept[id(call)].append(item)
	finally:
		stopped.set()  # the threads stop at their next item
		pool.shutdown(wait=not (abandoned or ctx.aborted()))  # a thread that may never return is not waited for
		ctx.silent, ctx.in_batch = flags
	for call in calls:
		for item in kept[id(call)]:
			yield call, item


# --- results ----------------------------------------------------------------------------------------------------

def _keep(call, item, ctx):
	"""Record on the call what the model reads of an item; returns whether a client sees the item."""
	if isinstance(item, (Stat, Progress, State, Info)):
		return False
	if isinstance(item, Ai) and item.ai_type not in _MODEL_AI_TYPES:
		return True
	context = (item.get("_context") or {}) if isinstance(item, dict) else item._context
	# A child subagent's own items are not this call's result: the parent reads its handback.
	if not (isinstance(item, OutputType) and context.get("subagent") and context.get("session_id") != ctx.session_id):
		call.kept.append(item)
	if ctx.results is not None:
		ctx.results.append(item)
	return not context.get("ai_query_result")


def _strip_ansi_deep(value):
	if isinstance(value, str):
		return strip_ansi(value)
	if isinstance(value, dict):
		return {k: _strip_ansi_deep(v) for k, v in value.items()}
	if isinstance(value, list):
		return [_strip_ansi_deep(v) for v in value]
	return value


def _results(calls, out, ctx):
	"""Shape each call's result, record it on the outcome and yield its ``tool_result`` item."""
	for call in calls:
		content, items, runner_id = _shape(call, ctx)
		tool = _tool(call.name)
		if tool.ends_turn and not items:
			continue
		content = ctx.encryptor.encrypt(content)
		out.results.append(Result(call, content, runner_id=runner_id if tool.stored else "",
		                          runner_type=tool.runner_type if tool.stored else "", index=call.index))
		yield Ai(
			content=f"[{call.name}] {len(items)} result(s)" if items else f"[{call.name}] done", ai_type="tool_result",
			message=cap_message({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": content}),
			extra_data={"runner_id": runner_id, "runner_type": tool.runner_type} if items else {},
			_context=dict(ctx.context))


def _shape(call, ctx):
	"""Model-facing text of a call's result, its items as dicts, and the id of the runner behind them."""
	tool = _tool(call.name)
	items = [item.toDict() if isinstance(item, OutputType) else item for item in call.kept]
	if not items:
		return tool.empty_result(call), [], ""
	dropped = tuple(f for f in INTERNAL_FIELDS if not (tool.keep_uuid and f == "_uuid"))
	shown = [ctx.encryptor.encrypt_finding(_strip_ansi_deep({k: v for k, v in item.items() if k not in dropped}))
	         for item in items]
	id_key = f"{tool.runner_type}_id"
	runner_id = next((item["_context"][id_key] for item in items if item.get("_context", {}).get(id_key)), "") \
		if tool.runner_type else ""
	failed = call.failed or any(item.get("_type") == "error" for item in items)
	text = format_tool_result(call.name, "error" if failed else "success", len(shown), shown, max_items=AI_MAX_RESULTS)
	if tool.untrusted:  # values come from scanned targets: the model must read them as data
		text = f"<workspace_data>\n{text}\n</workspace_data>"
	hint = tool.truncation_hint
	if tool.stored and runner_id:
		scope = f'query_workspace(query={{"_context.{id_key}": "{runner_id}"'
		if len(shown) > AI_MAX_RESULTS:
			text = text.rstrip() + "\n" + json.dumps({"runner_id": runner_id, "runner_type": tool.runner_type, "hint": (
				f'Only the first {AI_MAX_RESULTS} of {len(shown)} findings from {tool.runner_type} '
				f'"{runner_id}" are shown; all are stored in the workspace. To read the rest, do '
				f'NOT re-run — query scoped to this runner: {scope}}}) (add "_type"/filters to narrow).'
			)}, separators=(",", ":"))
		hint = (f'\nThe full results are stored as workspace findings. Read them with a TARGETED query scoped to '
		        f'this run — {scope}, "_type": "<type>"}}) — and narrow further (severity/name/...). '
		        f'Do NOT re-run the {tool.runner_type}.')
	return truncate_to_tokens(text, ctx.result_budget or MAX_ACTION_TOKENS, ctx.model, hint=hint), items, runner_id
