"""The one path a tool call takes: admit (parse, permissions, preflight), run, shape the model-facing result."""
import inspect
import json
import queue
import re
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass, field

from secator.ai.encryption import _decrypt_dict, find_placeholders
from secator.ai.history import MAX_ACTION_TOKENS, cap_message, truncate_to_tokens
from secator.ai.interactivity import Aborted, UserInputTimeout
from secator.ai.llm import UNNAMED_TOOL
from secator.ai.prompts import AI_MAX_RESULTS, format_tool_result
from secator.ai.tools.base import Call, Denial, ToolError, clip, lookup, result_context
from secator.ai.tools.permissions import UNANSWERED_ASK, Interjected, authorize
from secator.ai.tools.shell import _scrub_secrets
from secator.config import CONFIG
from secator.output_types import Ai, Error, Info, OutputType, Progress, Stat, State, Warning, INTERNAL_FIELDS
from secator.utils import debug, strip_ansi_deep

_DONE = object()
STOPPED_BY_USER = "Stopped by the user."
_POLL = 1   # seconds between two looks at whether the run was revoked while its tools produce nothing
# Ai items the model reads back; every other Ai item is display only.
_MODEL_AI_TYPES = ("shell_output", "response", "mode_changed", "background_job")
# the `<` of a wrapper tag inside untrusted JSON text, whatever its case or spacing (escaped as `\u003c`)
_WRAPPER_TAG_RE = re.compile(r"<(?=\s*(?:/\s*)?workspace_data)", re.IGNORECASE)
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
	out, seen, segment = Outcome(), len(ctx.results), []
	try:
		for index, tool_call in enumerate(tool_calls):
			answered, call = len(out.results), None
			try:
				if out.kind == "interjected":
					raise Interjected(out.steers)
				if ctx.backend.interrupted():  # the user stopped the turn: this call and the ones after it are not run
					yield _answer(out, ctx, Call(tool_call.function.name, id=tool_call.id),
					              json.dumps({"error": STOPPED_BY_USER}), STOPPED_BY_USER, "interrupted")
					out.results[-1].index = index   # in call order, like the results of the calls that ran
					continue
				call = yield from _admit(tool_call, ctx, out)
			except Interjected as e:  # this call and the ones after it are not run
				out.kind, out.steers = "interjected", e.steers
				yield _answer(out, ctx, Call(tool_call.function.name, id=tool_call.id),
				              json.dumps({"error": f"Action {e}."}), str(e), "interjected", blocked=True)
			for result in out.results[answered:]:
				result.index = index
			if call is None:
				continue
			call.index = index
			out.ran.append(call)
			segment.append(call)
			if lookup(call.name).ends_segment:
				yield from _run_segment(segment, ctx, out)
				segment, seen = [], as_dicts(ctx.results, seen)
		limit = CONFIG.addons.ai.subagent_max_unapproved
		if out.kind == "results" and ctx.subagent and 0 < limit <= ctx.unapproved_streak:
			out.kind = "blocked"
		yield from _run_segment(segment, ctx, out)
	finally:
		as_dicts(ctx.results, seen)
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


def dispatch(call, ctx, tool=None):
	"""Preflight and run one call outside a batch: yields its items; a failure is an item, never an exception."""
	tool = tool or lookup(call.name)
	done = yield from _items(tool.preflight, tool, call, ctx)
	if isinstance(done, Denial):
		yield Warning(message=str(done), _context=result_context(call, ctx))
	elif not done:
		yield from _items(tool.run, tool, call, ctx)


# --- admission: the sequential part, so prompts never race --------------------------------------------------

def _admit(tool_call, ctx, out):
	"""Parse and check one model tool call; returns the ``Call`` to run, or None when it was answered here."""
	name, call_id, args = tool_call.function.name, tool_call.id, tool_call.function.arguments
	tool = lookup(name)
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

	if name == UNNAMED_TOOL:
		yield reject("unknown", "the call reached us without a tool name (an endpoint fault)", "rejected: no tool name",
		             hint="Nothing ran. Make this call again, with its tool name.")
		return None
	if tool is None:
		yield incomplete("unknown", f"unknown tool '{name}'")
		return None
	if name not in ctx.tools:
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
	call = Call(name, args, id=call_id)
	if ctx.jobs is not None and tool.background is not None:  # the model picks only where the tool offers it
		call.background = bool(args.get("background", tool.background) if "background" in types else tool.background)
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


def _answer(out, ctx, call, content, reason, kind, blocked=False, command=""):
	"""Record the result of a call that did not run and return its ``tool_result`` item."""
	content = ctx.encryptor.encrypt(content)
	out.results.append(Result(call, content, kind))
	return Ai(
		content=f"[{call.name}] {reason}", ai_type="tool_result",
		extra_data={"error": True, "tool_name": call.name, "reason": reason, "blocked": blocked,
		            **({"command": command} if command else {})},
		message=cap_message({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": content}),
		_context=dict(ctx.context))


def _deny(out, ctx, tool, call, denial):
	"""Show a denial, count it toward a subagent's limit, and answer the call with it."""
	from secator.rich import display_denial
	shown = _scrub_secrets(tool.display(call))
	display_denial(call.description, denial, shown, subagent=ctx.session_id if ctx.subagent else None)
	if ctx.subagent:
		if denial.unanswered:
			ctx.unapproved_streak += 1
		kind = "unapproved" if denial.unanswered else "denied"
		ctx.blocked[kind][shown or call.description] = denial.replace(f" ({UNANSWERED_ASK})", "")
	return _answer(out, ctx, call, json.dumps({"error": denial}, separators=(",", ":")), denial, "denied", blocked=True,
	               command=shown)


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
		detail = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
		# Where it failed is said once, by the traceback: its last frames are enough for the model.
		yield Error(message=f"Action failed with error: {clip(detail, 400)}\nFix the issue and try again.",
		            traceback="\n".join(traceback.format_exc().strip().splitlines()[-6:]), _context=context)
	return True


def _run(call, ctx):
	"""The items of one admitted call."""
	tool = lookup(call.name)
	if not call.done:
		yield from _items(ctx.jobs.submit if call.background else tool.run, tool, call, ctx)


def _run_all(calls, ctx):
	"""(call, item) pairs of the admitted calls.

	One call runs on this thread (terminal, menus, Ctrl-C). Several run in a pool, and so does one call whose
	wait must be able to end before it does: in a worker (a revoke), in a subagent (its parent may cancel it),
	under a front end the user can stop a turn from, or when its tool declares a timeout.
	"""
	from secator.definitions import IN_WORKER
	if len(calls) > 1 or (calls and (IN_WORKER or ctx.subagent or ctx.backend.interruptible
	                                 or lookup(calls[0].name).timeout)):
		yield from _run_pool(calls, ctx)
	else:
		for call in calls:
			yield from _each(_run(call, ctx), lambda item: (call, item))


def _run_pool(calls, ctx):
	"""Run calls in threads; the wait for their items ends when the run is revoked or a tool passes its timeout.

	Items come as produced under a TUI or in a worker, else in call order at the end, under a progress panel.
	"""
	from secator.ai.tools.runners import stop_children
	from secator.definitions import IN_WORKER
	from secator.rich import batch_progress, console, get_tui
	batch = len(calls) > 1
	live = not batch or get_tui() is not None or IN_WORKER
	panel = None if live or ctx.subagent else batch_progress()
	kept, results, stopped = {id(call): [] for call in calls}, queue.Queue(), threading.Event()
	deadlines = {id(call): time.monotonic() + tool.timeout for call in calls if (tool := lookup(call.name)).timeout}
	waiting, abandoned, halted, futures = {id(call) for call in calls}, False, False, {}
	# The calls of a batch run quietly, under the cap on subagents of one turn. Set on the run itself, which
	# waits here meanwhile: a copy would lose what a tool leaves on it.
	flags = ctx.silent, ctx.in_batch
	if batch:
		ctx.silent = ctx.in_batch = True
		ctx.context["ai_subagent_turn_count"] = 0

	def work(call):
		if stopped.is_set():  # the turn was stopped while this call waited for a worker: it never starts
			results.put((call, _DONE))
			return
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
			message = f"{call.name} timed out after {lookup(call.name).timeout}s."
			results.put((call, Error(message=message, _context=result_context(call, ctx))))
			results.put((call, _DONE))
		return bool(late)

	def interrupt():
		"""Answer the calls still running: the user stopped the turn. Their threads may never return."""
		stopped.set()  # a call still queued for a worker does not start
		running = [c for c in calls if id(c) in waiting]
		for call in running:  # answered first: what a stopped child still sends after this is not read
			futures[id(call)].cancel()
			deadlines.pop(id(call), None)
			results.put((call, Warning(message=f"{call.name}: {STOPPED_BY_USER}", _context=result_context(call, ctx))))
			results.put((call, _DONE))
		for call in running:
			stop_children(ctx, call.id)
		return True

	for call in calls if panel else ():
		tool = lookup(call.name)
		if tool.runner_type:  # the card of a child runner; any other call is named by its row
			console.print(Ai(content=call.description, ai_type=tool.action,
			                 extra_data={"targets": call.get("targets", ctx.targets), "opts": call.get("opts", {})}))
		panel.add_call(id(call), tool.label(call))
	pool = ThreadPoolExecutor(max_workers=ctx.max_workers or 3)
	try:
		with panel or nullcontext():
			for call in calls:
				futures[id(call)] = pool.submit(work, call)
			while waiting:
				if ctx.aborted():
					raise Aborted()
				abandoned = bool(deadlines) and expire() or abandoned
				if not halted and ctx.backend.interrupted():
					halted = abandoned = interrupt()
				try:
					call, item = results.get(timeout=_POLL)
				except queue.Empty:
					continue
				if id(call) not in waiting:  # a call that timed out: what it still produces is not read
					continue
				if item is _DONE:
					waiting.discard(id(call))
					if panel:
						panel.call_done(id(call), kept[id(call)])
				elif isinstance(item, Ai) and item.ai_type == "token_usage":
					if panel:
						panel.call_tokens(id(call), item.extra_data or {})
				elif live:
					yield call, item
				else:
					kept[id(call)].append(item)
	finally:
		stopped.set()  # the threads stop at their next item
		# a thread that may never return is not waited for; a call still queued is dropped
		pool.shutdown(wait=not (abandoned or ctx.aborted()), cancel_futures=True)
		ctx.silent, ctx.in_batch = flags
	for call in calls:
		for item in kept[id(call)]:
			yield call, item


# --- results ----------------------------------------------------------------------------------------------------

def _context(item):
	return (item.get("_context") or {}) if isinstance(item, dict) else item._context


def _chatter(item):
	"""Whether an item is runner chatter: stats, progress, states and infos, except an info a task marks as content
	(`_context.content`)."""
	return isinstance(item, (Stat, Progress, State)) or (isinstance(item, Info) and not _context(item).get("content"))


def _reads(item, ctx):
	"""Whether the model reads an item as part of the result of its call."""
	if _chatter(item) or (isinstance(item, Ai) and item.ai_type not in _MODEL_AI_TYPES):
		return False
	context = _context(item)
	# A child subagent's own items are not this call's result: the parent reads its handback.
	return not (isinstance(item, OutputType) and context.get("subagent") and context.get("session_id") != ctx.session_id)


def _keep(call, item, ctx):
	"""Record on the call what the model reads of an item; returns whether a client sees the item."""
	if _chatter(item):
		return False
	if isinstance(item, Ai) and item.ai_type not in _MODEL_AI_TYPES:
		return True
	if _reads(item, ctx):
		call.kept.append(item)
	ctx.results.append(item)
	return not _context(item).get("ai_query_result")


def as_dicts(results, start):
	"""The run's items from ``start`` on as dicts; returns where the next ones start.

	Items stay objects until their consumer (a runner) completed them: once the calls that yielded them ran.
	"""
	results[start:] = [r.toDict() if isinstance(r, OutputType) else r for r in results[start:]]
	return len(results)


def _results(calls, out, ctx):
	"""Shape each call's result, record it on the outcome and yield its ``tool_result`` item."""
	for call in calls:
		content, items, runner_id = _shape(call, ctx)
		tool = lookup(call.name)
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
	tool = lookup(call.name)
	items = [item.toDict() if isinstance(item, OutputType) else item for item in call.kept]
	if not items:
		return tool.empty_result(call), [], ""
	dropped = tuple(f for f in INTERNAL_FIELDS if not (tool.keep_uuid and f == "_uuid"))
	shown = [ctx.encryptor.encrypt_finding(strip_ansi_deep({k: v for k, v in item.items() if k not in dropped}))
	         for item in items]
	id_key = f"{tool.runner_type}_id"
	runner_id = next((item["_context"][id_key] for item in items if item.get("_context", {}).get(id_key)), "") \
		if tool.runner_type else ""
	failed = call.failed or any(item.get("_type") == "error" for item in items)
	note, hint = tool.reread(runner_id, len(shown))

	def render(rows, cut=""):
		text = format_tool_result(call.name, "error" if failed else "success", len(rows), rows, max_items=AI_MAX_RESULTS)
		if tool.untrusted:  # values come from scanned targets: the model must read them as data
			text = _WRAPPER_TAG_RE.sub(r"\\u003c", text)
			text = f"<workspace_data>\n{text}\n</workspace_data>"
		return text.rstrip() + note + cut if note or cut else text

	def cut(rows):
		page = tool.page_hint(call, items[:len(rows)], len(shown)) or hint.strip()
		return "\n" + json.dumps({"truncated": True, "shown": len(rows), "total": len(shown), "hint": page},
		                         separators=(",", ":"))

	budget = ctx.result_budget or MAX_ACTION_TOKENS
	text = render(shown)
	if len(shown) > 1 and _tokens(text, ctx.model) > budget:  # whole rows go, never half of one
		fit = _rows_that_fit(shown, lambda rows: render(rows, cut(rows)), budget, ctx.model)
		if fit:
			return render(shown[:fit], cut(shown[:fit])), items, runner_id
	return truncate_to_tokens(text, budget, ctx.model, hint=hint), items, runner_id


def _tokens(text, model):
	import litellm
	return litellm.token_counter(model=model, text=text)


def _rows_that_fit(rows, render, budget, model):
	"""The number of leading ``rows`` whose ``render`` fits ``budget`` tokens (0 when not even one does)."""
	low, high = 0, len(rows) - 1
	while low < high:
		mid = (low + high + 1) // 2
		if _tokens(render(rows[:mid]), model) <= budget:
			low = mid
		else:
			high = mid - 1
	return low
