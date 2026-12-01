"""The agent of the ai task: a state machine over one model and one tool pipeline."""
import sys
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from secator.ai import interactivity
from secator.ai.history import STEER_PREFIX, ChatHistory, cap_message, get_context_window
from secator.ai.interactivity import Aborted, Prompt, UserInputTimeout, approve
from secator.ai.llm import call_llm, format_llm_status
from secator.ai.mode import detect_mode
from secator.ai.prompts import (
	MODES, build_subagent_permissions, format_continue, get_mode_config, get_system_prompt, load_prompt, normalize_mode)
from secator.ai.session import (
	DISMISS_ANSWER, Session, claim_turn, list_sessions, load, pii_map_update, release_turn, save)
from secator.ai.tools.base import USAGE_COUNTERS, ActionContext, build_tool_schemas
from secator.ai.tools.pipeline import execute
from secator.ai.tools.runners import stop_children
from secator.config import CONFIG
from secator.output_types import Ai, Error, Info, Warning
from secator.utils import debug, format_token_count

State = Enum("State", "START PREPARE MODEL TOOLS SETTLE WAIT DONE FAILED PARKED ABORTED")
TERMINAL = (State.DONE, State.FAILED, State.PARKED, State.ABORTED)

# Iterations of a run whose cap is switched off: a model that loops still ends.
CEILING = 1000
# How often each thing may happen before the run stops doing it.
LIMITS = {
	"rate_limit": 3,          # retries of a rate-limited call, in a row
	"empty": 5,               # empty replies in a row
	"overflow": 3,            # shrinks of the window for one call
	"same_answer": 3,         # identical answers with no tool run between
	"query_extension": 3,     # extra iterations for a turn that ends on a workspace query
	"extension": 200,         # extensions of the budget, whoever asks: a channel that re-serves a message still ends
}
NUDGE = "Continue: make the tool calls you announced now, or call `stop` if you are done or need the user's input."
NO_API_KEY = 'Please set a valid API key with `secator config set addons.ai.api_key <KEY>`'
NO_CONNECTION = 'Check api_base and connectivity: `secator config set addons.ai.api_base <URL>`'
EMPTY_GIVE_UP = (
	"{n} consecutive empty responses — {reason}. Not a lack of tool-calling support. If it persists, try a "
	"different model or provider — e.g. route Anthropic directly instead of via OpenRouter, which can moderate "
	"offensive-security content on some routes.")


@dataclass
class Budget:
	"""Every counter that bounds a run: its iterations, and what may repeat."""
	limit: int = 0
	used: int = 0
	counts: dict = field(default_factory=dict)

	def __post_init__(self):
		self.limit = self.limit if self.limit and self.limit > 0 else CEILING

	@property
	def spent(self):
		return self.used >= self.limit

	def extend(self, n=1):
		"""Add ``n`` iterations; False once the run has used up its extensions."""
		granted = self.grant("extension")
		self.limit += n * granted
		return granted

	def strike(self, name):
		"""Count one more ``name`` in a row; whether its limit is reached."""
		self.counts[name] = self.counts.get(name, 0) + 1
		return self.counts[name] >= LIMITS[name]

	def grant(self, name, limit=None):
		"""Whether ``name`` may happen once more; counted when it may."""
		allowed = self.counts.get(name, 0) < (LIMITS[name] if limit is None else limit)
		self.counts[name] = self.counts.get(name, 0) + allowed
		return allowed

	def clear(self, *names):
		for name in names:
			self.counts.pop(name, None)


@dataclass
class Run(ActionContext):
	"""One run: what its tools see (``ActionContext``) and what the agent keeps between states."""
	history: ChatHistory = field(default_factory=ChatHistory)
	budget: Budget = field(default_factory=Budget)
	prompt: str = ""              # the last message of the user
	session_name: str = ""
	resume: bool = False          # start from a saved local session the user picks
	intent_model: str = ""
	temperature: float = 0.7
	window: int = 0               # token budget of a request; shrunk when the provider says it overflowed
	extra_tools: Any = None
	workspace: str = ""           # reports folder of the run
	workspace_name: str = ""
	context_includes: list = field(default_factory=list)
	context_warnings: bool = True
	emit: Callable = None         # stores an item that is not part of the stream (placeholder map, turn marker)
	relocate: Callable = None     # moves the run to the reports folder of a resumed session
	schemas: list = field(default_factory=list)   # tools offered to the model in the current mode
	calls: list = field(default_factory=list)     # tool calls of the last reply
	stop: Any = None              # `stopped` doc of a `stop` call: the end of the turn, and its prompt
	question: str = ""            # text the turn ended on, put back to the user
	model_once: str = ""          # model of the next call only (the fallback after a refusal)
	compact: bool = False         # the user asked for a compaction
	resumed: bool = False         # the conversation was read back from the store
	announced: bool = False
	progress: int = 0             # tool calls run so far
	last_answer: tuple = ("", -1)   # the last answer and the progress it was given at
	map_size: int = 0             # size of the placeholder map when it was last stored


def is_revoked(task_id):
	"""Whether this Celery task was revoked on this worker (never outside one)."""
	state = sys.modules.get("celery.worker.state")
	return bool(task_id and state) and task_id in state.revoked


def system_prompt(ctx, mode):
	"""The system prompt of ``mode`` for this run."""
	permissions = ""
	if ctx.subagent and not ctx.dangerous:  # nobody can approve anything for a subagent: it is told what is allowed
		permissions = build_subagent_permissions(
			ctx.permission_engine, isolated=ctx.isolated, max_unapproved=CONFIG.addons.ai.subagent_max_unapproved)
	return get_system_prompt(
		mode, workspace_path=ctx.workspace, backend=ctx.backend, in_scope=ctx.in_scope, out_of_scope=ctx.out_of_scope,
		isolated=ctx.isolated, is_subagent=ctx.subagent, workspace_name=ctx.workspace_name,
		workspace_id=ctx.context.get("workspace_id"), context_includes=ctx.context_includes,
		subagent_permissions=permissions)


class Agent:
	"""Drives one run through its states; everything it produces is an item it yields."""

	def __init__(self, ctx):
		self.ctx, self.frontend = ctx, ctx.backend
		self.state, self.live = State.START, False
		self.claim = ""  # the delivery this run took: how it ended is recorded when the run ends
		self.steps = {
			State.START: self.start, State.PREPARE: self.prepare, State.MODEL: self.model,
			State.TOOLS: self.tools, State.SETTLE: self.settle, State.WAIT: self.wait}
		self.replies = {
			"tools": self._on_tools, "end": self._on_text, "length": self._on_text, "refusal": self._on_refusal,
			"overflow": self._on_overflow, "rate_limit": self._on_rate_limit, "auth": self._on_auth,
			"connection": self._on_connection, "error": self._on_error}

	# --- driver ---------------------------------------------------------------------------------------------

	def run(self):
		state = State.START
		try:
			while state not in TERMINAL:
				self.state = state
				state = State.ABORTED if self.ctx.aborted() else (yield from self.steps[state]())
		except UserInputTimeout as e:
			state = State.PARKED
			self.frontend.say(Warning(message=str(e)))  # the prompt stays pending: answering it starts the task again
		except Aborted:
			state = State.ABORTED
		except Exception as e:
			state = State.FAILED
			yield Error.from_exception(e)
		finally:
			self.finish(state)

	def finish(self, state):
		"""End the run whatever ended it. Never yields: it also runs when the generator is closed."""
		ctx = self.ctx
		self.state = state if state in TERMINAL else State.ABORTED
		steps = [self.save, self.frontend.park]
		if self.state is State.ABORTED:  # what the run started does not outlive it
			steps.insert(0, lambda: stop_children(ctx))
		if ctx.isolated:
			from secator.ai.tools.shell import _teardown_sandbox_container
			steps.append(lambda: _teardown_sandbox_container(ctx))
		if self.claim:  # an aborted run did not complete its delivery: it can be delivered again
			steps.append(lambda: release_turn(
				ctx.get_query_engine(), ctx.session_id, ctx.context["celery_id"], self.claim,
				self.state is not State.ABORTED, ctx.emit))
		for step in steps if self.live else ():
			try:
				step()
			except Exception as e:  # noqa: BLE001 - one failing step does not skip the others
				debug(f'finish: {type(e).__name__}: {e}', sub='runner.ai')

	def save(self):
		if not self.frontend.persistent:  # there, the store docs are the conversation
			save(self.ctx.history, self.ctx.workspace, session_id=self.ctx.session_id)

	def pause(self, seconds):
		interactivity.pause(seconds, self.ctx.aborted)

	# --- START ----------------------------------------------------------------------------------------------

	def start(self):
		ctx = self.ctx
		if ctx.resume:
			return (yield from self._resume())
		session, delivery = Session(), ctx.context.get("celery_id") if self.frontend.persistent else None
		if self.frontend.persistent:
			session = load(ctx.session_id, ctx.get_query_engine(), ctx.encryptor, delivery)
		if session.completed:
			yield Info(message="This turn already ran to its end: nothing to do.")
			return State.DONE
		if not ctx.prompt and not session.found:
			ctx.prompt = self.frontend.initial_prompt() or ""
			if not ctx.prompt:
				yield Info(message="No prompt provided. Exiting.")
				return State.DONE
		claim = uuid.uuid4().hex
		if delivery and not claim_turn(ctx.get_query_engine(), ctx.session_id, delivery, claim, ctx.emit):
			yield Info(message="This turn is already being run: nothing to do.")
			return State.DONE
		self.claim, self.live = claim if delivery else "", True
		self._restore(session)
		if session.answer:  # given after the run that asked ended: recorded now, as a run that got it would have
			yield Ai(content=session.answer, ai_type="prompt", message=dict(ctx.history.messages[-1]))
		new = bool(ctx.prompt) and not session.delivered  # a delivery that recorded its prompt has it in the store
		ctx.session_name = ctx.session_name or (ctx.prompt[:80] + '...' if len(ctx.prompt) > 80 else ctx.prompt)
		if not session.found:
			ctx.session_name = ctx.encryptor.decrypt(ctx.session_name)
		ctx.context["session_name"] = ctx.session_name
		if ctx.subagent:
			ctx.context["subagent"] = ctx.session_name
		if ctx.mode_is_auto and new:
			self._detect(ctx.prompt)
		self.set_mode(ctx.mode or "chat")
		if new:
			yield self._user_turn(ctx.prompt, content=ctx.encryptor.decrypt(ctx.prompt))
		last = ctx.history.messages[-1]
		# A run started without a message after a turn that ended has nothing to answer: the user is waited for.
		idle = not new and not session.answer and last["role"] == "assistant" and not last.get("tool_calls")
		return State.SETTLE if idle else State.PREPARE

	def _restore(self, session):
		"""Take over a loaded session: its history, placeholders, approvals and mode."""
		ctx = self.ctx
		ctx.resumed = session.found
		ctx.history = session.history
		ctx.history.model = ctx.model
		ctx.encryptor.pii_map.update(session.pii_map)
		ctx.encryptor.hash_map.update(session.hash_map)
		for ptype, value, answer in session.approvals:
			approve(ctx.permission_engine, ptype, value, broad=answer == "allow_all")
		if ctx.mode_is_auto and session.mode:  # a mode given with this run wins over the stored one
			ctx.mode = session.mode
			ctx.mode_is_auto = ctx.context["ai_mode_is_auto"] = not session.pinned

	def _resume(self):
		"""Start from a saved local session the user picks; the next message is asked for."""
		ctx = self.ctx
		with self.frontend.status("[bold orange3]Loading sessions…[/]"):
			sessions = list_sessions(workspace=ctx.workspace_name)
		if not sessions:
			yield Warning(message="No previous AI sessions found.")
		saved = self.frontend.pick_session(sessions) if sessions else None
		if saved is None:
			return State.DONE
		ctx.session_name = ctx.context["session_name"] = saved["name"]
		ctx.workspace = saved["folder"]
		ctx.relocate(saved["folder"])
		if saved["session_id"]:
			ctx.session_id = ctx.context["session_id"] = saved["session_id"]
			self.frontend.on_session(ctx)
		with self.frontend.status("[bold orange3]Loading session…[/]"):
			session = load(ctx.session_id, ctx.get_query_engine(), ctx.encryptor, saved=saved)
		if not session.found:
			yield Error(message="Failed to restore session.")
			return State.DONE
		self._restore(session)
		ctx.resumed = False  # a local session: the first message is still to come
		self.set_mode(ctx.mode or "chat")
		self._save_map()  # under this run's session id, where the next resume looks for it
		self.frontend.replay(saved)
		self.live = True
		return State.WAIT

	# --- mode -----------------------------------------------------------------------------------------------

	def set_mode(self, mode, pinned=None):
		"""The one place the mode changes: the tools offered and the system prompt follow."""
		ctx = self.ctx
		ctx.mode = mode
		if pinned is not None:
			ctx.mode_is_auto = ctx.context["ai_mode_is_auto"] = not pinned
		ctx.schemas = build_tool_schemas(
			mode, is_subagent=ctx.subagent, backend=self.frontend, mode_is_auto=ctx.mode_is_auto,
			extra_tools=ctx.extra_tools)
		ctx.tools = {schema["function"]["name"] for schema in ctx.schemas}
		ctx.history.set_system(ctx.encryptor.encrypt(system_prompt(ctx, mode)))

	def _detect(self, prompt):
		"""Let the mode of an auto conversation follow ``prompt``; the iteration cap follows the mode."""
		ctx = self.ctx
		selection = load_prompt("modes/_selection.md")

		def classify(text):
			with self.frontend.status("[bold orange3]Detecting intent...[/]"):
				return self._side(f"{selection}\n{ctx.encryptor.encrypt(text)}", ctx.intent_model, "intent detection")

		ctx.mode, notice = detect_mode(prompt, ctx.mode, classify)
		if notice:
			self.frontend.say(Info(message=notice))
		floor = CONFIG.addons.ai.max_iterations
		ctx.budget.limit = CEILING if floor <= 0 else max(
			ctx.budget.limit, get_mode_config(ctx.mode).get("max_iterations", 0), floor)

	def _switch(self, requested, prompt):
		"""A mode the user asks for: pinned, or back to following the conversation (``auto``)."""
		if requested == "auto":
			self.ctx.mode_is_auto = True
			self._detect(prompt)
			self.set_mode(self.ctx.mode, pinned=False)
		else:
			self.set_mode(normalize_mode(requested), pinned=True)

	# --- PREPARE --------------------------------------------------------------------------------------------

	def prepare(self):
		ctx = self.ctx
		if not ctx.announced:
			ctx.announced = True
			yield Info(message=(
				f"Resumed session from DB ({len(ctx.history.messages)} messages), model: {ctx.model}, mode: {ctx.mode}"
				if ctx.resumed else f"Using model: {ctx.model}, mode: {ctx.mode}"))
		self._steers()
		yield from self._control()
		if ctx.budget.spent:
			yield Info(message=f"Reached max iterations ({ctx.budget.used}/{ctx.budget.limit})")
			return State.SETTLE
		ctx.budget.used += 1
		yield from self._compact(force=ctx.compact)
		ctx.compact = False
		if ctx.subagent:
			yield Ai(content='', ai_type="token_usage", extra_data={
				"tokens": ctx.history.count_tokens(ctx.model), "context_window": get_context_window(ctx.model)})
		self._save_map()
		self.frontend.report()
		return State.MODEL

	def _steers(self, steers=None, prefix=STEER_PREFIX):
		"""Add the messages the user sent while the agent worked; whether there were any.

		The message is recorded on the steer itself: no other item carries it.
		"""
		ctx = self.ctx
		steers = self.frontend.steers() if steers is None else steers
		for steer in steers:
			message = {"role": "user", "content": ctx.encryptor.encrypt(prefix + steer.text)}
			ctx.history.messages.append(message)
			self.frontend.consume(steer, message)
		if steers and ctx.budget.spent:
			ctx.budget.extend()  # the message gets a model call
		return bool(steers)

	def _control(self):
		ctx = self.ctx
		control = self.frontend.control()
		if "dangerous" in control:
			ctx.dangerous = bool(control["dangerous"])
			state = "bypassed — guardrails OFF (scope filtering off)" if ctx.dangerous else "enforced"
			yield Ai(content=f"Permission guardrails {state} (user toggle).", ai_type="note")
		requested = normalize_mode(control.get("mode") or "")
		known = requested == "auto" or requested in MODES
		if known and (not ctx.mode_is_auto if requested == "auto" else (ctx.mode_is_auto or requested != ctx.mode)):
			self._switch(requested, ctx.prompt)
			yield Ai(content=ctx.mode or "auto", ai_type="mode_changed")
		name = str(control.get("session_name") or "").strip()
		if name:
			ctx.session_name = ctx.context["session_name"] = name
		ctx.compact = ctx.compact or bool(control.get("compact"))

	def _compact(self, force=False):
		"""Shrink the history when it nears the window, or when the user asks."""
		ctx, history = self.ctx, self.ctx.history
		if not (force or history.should_compact(ctx.model)):
			return
		old = history.count_tokens(ctx.model)
		status = f"[bold orange3]Compacting chat history...[/] [gray42] • {format_token_count(old, icon='arrow_up')}[/]"
		with self.frontend.status(status):
			summary, kept, error = history.compact(
				ctx.model, lambda prompt: self._side(prompt, ctx.model, "compaction"), force=force)
		if error:
			yield Warning(message=f"The chat history could not be summarised ({error}): going on without a summary.")
		new = history.count_tokens(ctx.model)
		if summary or new < old:
			yield Ai(
				content=f"Chat history compacted: {old} -> {new} estimated tokens", ai_type="chat_compacted",
				message=cap_message({k: summary[k] for k in ("role", "content")}) if summary else {},
				extra_data={"kept_from": kept} if summary else {})

	def _save_map(self):
		"""Store the placeholder map when it grew. A subagent works on its parent's and stores none."""
		ctx, encryptor = self.ctx, self.ctx.encryptor
		size = len(encryptor.pii_map) + len(encryptor.hash_map)
		if ctx.subagent or not encryptor.pii_map or size == ctx.map_size:
			return
		try:
			item = pii_map_update(ctx.get_query_engine(), ctx.session_id, encryptor)
		except Exception as e:  # noqa: BLE001 - tried again at the next state that saves it
			return debug(f'placeholder map not stored: {e}', sub='runner.ai')
		if item is not None:
			ctx.emit(item)
		ctx.map_size = size

	# --- MODEL ----------------------------------------------------------------------------------------------

	def account(self, usage):
		"""Add the usage of one model call to the run's totals. Called before anything else can happen."""
		for usage_key, context_key, cast in USAGE_COUNTERS:
			self.ctx.context[context_key] = cast(self.ctx.context.get(context_key) or 0) + cast(usage.get(usage_key) or 0)

	def _side(self, prompt, model, purpose):
		"""A model call outside the conversation (intent, summary), accounted like any other."""
		ctx = self.ctx
		reply = call_llm(
			[{"role": "user", "content": prompt}], model, 0.3, ctx.api_base, ctx.api_key, purpose=purpose,
			wait=self.pause)
		self.account(reply.usage)
		return reply

	def model(self):
		ctx = self.ctx
		messages = ctx.history.to_messages(ctx.window)
		by_role = ctx.history.count_tokens_by_role(ctx.model)
		status = format_llm_status(by_role["total"], get_context_window(ctx.model), by_role, model=ctx.model)
		model, ctx.model_once = ctx.model_once or ctx.model, ""
		with self.frontend.status(status):
			reply = call_llm(
				messages, model, ctx.temperature, ctx.api_base, ctx.api_key, tools=ctx.schemas, wait=self.pause)
		self.account(reply.usage)
		return (yield from self.replies[reply.stop](reply))

	def _response(self, reply, content, **fields):
		"""The ``response`` item of a model call: it carries the call's own model and usage."""
		budget = self.ctx.budget
		return Ai(content=content, ai_type="response", mode=self.ctx.mode, model=reply.model, extra_data={
			"iteration": budget.used, "max_iterations": budget.limit,
			**{key: reply.usage.get(key) for key in ("tokens", "prompt_tokens", "completion_tokens", "cost")}}, **fields)

	def _assistant(self, reply):
		"""Add the reply to the history; its ``response`` item."""
		ctx = self.ctx
		message = {"role": "assistant", "content": ctx.encryptor.encrypt(reply.content)}
		if reply.tool_calls:
			message["tool_calls"] = [{"id": tc.id, "type": "function", "function": {
				"name": tc.function.name, "arguments": tc.function.arguments}} for tc in reply.tool_calls]
			if not message["content"]:
				del message["content"]
		ctx.history.messages.append(message)
		ctx.budget.clear("empty", "rate_limit", "overflow")
		return self._response(reply, ctx.encryptor.decrypt(reply.content) or '', summary=not reply.tool_calls,
		                      message=cap_message(message))

	def _on_tools(self, reply):
		self.ctx.budget.clear("nudge")
		self.ctx.calls = reply.tool_calls
		yield self._assistant(reply)
		return State.TOOLS

	def _on_text(self, reply):
		ctx = self.ctx
		if not reply.content:
			return (yield from self._on_empty(reply))
		yield self._assistant(reply)
		# A model that announces work in text and stops is sent back to do it. A chat answers in text, and
		# the text of a subagent is its handback.
		if (reply.content.strip() and ctx.mode != "chat" and not ctx.subagent and not ctx.budget.spent
				and ctx.budget.grant("nudge", CONFIG.addons.ai.text_only_nudges)):
			ctx.history.add_user(ctx.encryptor.encrypt(NUDGE))
			return State.PREPARE
		ctx.stop, ctx.question = None, ctx.encryptor.decrypt(reply.content) or ""
		return State.SETTLE

	def _on_empty(self, reply):
		yield Warning(message=f"LLM returned an {reply.error}")
		if self.ctx.budget.strike("empty"):
			yield Error(message=EMPTY_GIVE_UP.format(n=LIMITS["empty"], reason=reply.error))
			return State.FAILED
		self.pause(min(2 ** self.ctx.budget.counts["empty"], 8))
		return State.PREPARE

	def _on_refusal(self, reply):
		"""A declined call is billed and shown; it is tried once on the fallback model, else the user is asked."""
		ctx = self.ctx
		category = reply.category or "refusal"
		yield self._response(reply, f"'{reply.model}' declined this turn ({category}).")
		fallback = ctx.fallback_model
		# A refusal to show reasoning is about the request, not the model.
		if fallback and fallback != reply.model and reply.model == ctx.model and category != "reasoning_extraction":
			yield Warning(message=f"'{reply.model}' declined this turn ({category}); retrying it on '{fallback}'.")
			ctx.model_once = fallback
			return State.MODEL
		yield Warning(message=reply.error)
		ctx.stop, ctx.question = None, ""
		return State.SETTLE

	def _on_overflow(self, reply):
		"""The provider's window is smaller than the one the history is trimmed to: send three quarters of it."""
		ctx = self.ctx
		if not ctx.budget.grant("overflow"):
			yield Error(message=reply.error)
			return State.FAILED
		sent = min(ctx.history.count_tokens(ctx.model), ctx.history._trim_budget(ctx.window))
		ctx.window = int(sent * 0.75)
		yield Warning(message=(
			f"Prompt over the context window of '{ctx.model}': retrying with history trimmed to {ctx.window} tokens."))
		return State.MODEL

	def _on_rate_limit(self, reply):
		attempts = LIMITS["rate_limit"] + 1
		if not self.ctx.budget.grant("rate_limit"):
			yield Error(message=(
				f"Rate limit exceeded on {attempts} consecutive attempts - aborting. Check your provider quota/billing."))
			return State.FAILED
		yield Warning(message=(
			f"Rate limit exceeded (attempt {self.ctx.budget.counts['rate_limit']}/{attempts}) - "
			"retrying in the next iteration"))
		return State.PREPARE

	def _on_auth(self, reply):
		yield Error(message=reply.error)
		yield Error(message=NO_API_KEY)
		return State.FAILED

	def _on_connection(self, reply):
		yield Error(message=f"Cannot connect to model '{reply.model}': {reply.error}")
		yield Error(message=NO_CONNECTION)
		return State.FAILED

	def _on_error(self, reply):
		yield Error(message=reply.error)
		return State.FAILED

	# --- TOOLS ----------------------------------------------------------------------------------------------

	def tools(self):
		ctx = self.ctx
		ctx.result_budget = ctx.history.get_action_budget(ctx.model)
		ctx.stop = None
		outcome = yield from self._watch(execute(ctx.calls, ctx))
		for result in outcome.results:
			ctx.history.add_tool_result(
				result.call.name, result.call.id, result.content, runner_id=result.runner_id,
				runner_type=result.runner_type)
		ctx.progress += sum(1 for call in outcome.ran if call.name != "stop")
		self._save_map()
		if outcome.kind == "blocked":
			yield self._handback()
			return State.DONE
		if outcome.kind == "interjected":  # the user wrote instead of answering an approval: that is the next turn
			self._steers(outcome.steers)
			return State.PREPARE
		return self._after_results(outcome)

	def _watch(self, batch):
		"""Pass the items of a batch on; a mode change or a stop among them takes effect as it passes."""
		while True:
			try:
				item = next(batch)
			except StopIteration as done:
				return done.value
			if isinstance(item, Ai) and item.ai_type == "stopped":
				self.ctx.stop = item
				self.frontend.adopt(item)
			elif isinstance(item, Ai) and item.ai_type == "mode_changed":
				self.set_mode(item.content)
				self.frontend.say(Info(message=f"Switched to {item.content} mode"))
			yield item

	def _after_results(self, outcome):
		ctx, budget = self.ctx, self.ctx.budget
		if ctx.stop is not None:
			return State.SETTLE
		if not outcome.ran:
			instruction = outcome.retry_instruction()
		else:
			instruction = load_prompt("constraints/tool_result_analysis.md")
			if outcome.ran[-1].name == "query_workspace" and budget.grant("query_extension"):
				budget.extend()
		if not budget.spent or not outcome.ran:
			ctx.history.add_user(ctx.encryptor.encrypt(format_continue(budget.used, budget.limit, instruction)))
		return State.PREPARE

	def _handback(self):
		"""What a subagent hands back when its calls keep needing an approval nobody can give."""
		ctx = self.ctx

		def lines(blocked):
			shown = [f"- {display}: {reason}" for display, reason in list(blocked.items())[:20]]
			return shown + ([f"- ... and {len(blocked) - 20} more"] if len(blocked) > 20 else [])

		parts = [
			f"Stopped early: {ctx.unapproved_streak} actions in a row were denied because they need user "
			"approval, and this subagent runs non-interactively (nobody can approve them).",
			"Blocked, needs approval:", *lines(ctx.blocked["unapproved"])]
		if ctx.blocked["denied"]:
			parts += ["Denied by guardrail rules or scope (approval won't change these):", *lines(ctx.blocked["denied"])]
		parts.append(
			"To go on: get the user's approval for the blocked commands/targets/paths, then re-run the subagent "
			"declaring them (run_subagent `commands` / `targets`), or do that work yourself.")
		content = "\n".join(parts)
		ctx.history.add_assistant(ctx.encryptor.encrypt(content))
		return Ai(content=content, ai_type="response", mode=ctx.mode, model=ctx.model, summary=True, extra_data={
			"blocked_unapproved": list(ctx.blocked["unapproved"]), "blocked_denied": list(ctx.blocked["denied"])})

	# --- SETTLE and WAIT ------------------------------------------------------------------------------------

	def settle(self):
		yield from ()
		ctx = self.ctx
		if self._steers():  # the user already said what is next
			self.frontend.withdraw(ctx.stop)
			return State.PREPARE
		self._save_map()
		self.save()
		return State.WAIT if self.frontend.interactive else State.DONE

	def wait(self):
		ctx = self.ctx
		stop = ctx.stop
		prompt = Prompt("stopped", ctx.question or "What's next?") if stop is None else Prompt(
			"stopped", stop.content, list(stop.choices or []), bool(stop.multiple), doc=stop,
			uuid=stop.extra_data["prompt_uuid"])
		answer = yield from self.frontend.ask(prompt)
		if answer is None:
			return State.DONE
		if answer.steers:  # a message instead of an answer: the turn is over, it is no interjection
			ctx.stop, ctx.question = None, ""
			self._steers(answer.steers, prefix="")
			return State.PREPARE
		if answer.compact:
			yield from self._compact(force=True)
			return State.WAIT
		ctx.stop, ctx.question = None, ""  # asked: whatever ends the next turn is a new question
		text = ctx.encryptor.decrypt(answer.text).strip().casefold()
		if answer.text == DISMISS_ANSWER or not text:  # nothing was said: it is never a message
			# A local run has no other way to get the next message than to wait for it here.
			return State.DONE if self.frontend.persistent else State.WAIT
		if (text, ctx.progress) != ctx.last_answer:
			ctx.budget.clear("same_answer")
		ctx.last_answer = (text, ctx.progress)
		if ctx.budget.strike("same_answer"):
			yield Warning(message="Stopping: the same answer was provided to repeated follow-ups; the run isn't progressing.")
			return State.DONE
		if not ctx.budget.extend(answer.extend):
			yield Warning(message=f"Stopping: this run was extended {LIMITS['extension']} times. Start it again to go on.")
			return State.DONE
		ctx.budget.clear("nudge")
		previous, ctx.prompt = (ctx.mode, ctx.mode_is_auto), answer.text
		turn = self._user_turn(answer.text, content=answer.text)
		if answer.mode:
			self._switch(answer.mode, answer.text)
		elif ctx.mode_is_auto:
			self._detect(answer.text)
			self.set_mode(ctx.mode)
		by_role = ctx.history.count_tokens_by_role(ctx.model)
		turn.extra_data = {"tokens": by_role["total"], "context_window": get_context_window(ctx.model), "by_role": by_role}
		yield turn
		if (ctx.mode, ctx.mode_is_auto) != previous:
			self.frontend.say(Info(message=f"Switched to {ctx.mode} mode"))
			yield Ai(content=ctx.mode, ai_type="mode_changed")
		return State.PREPARE

	def _user_turn(self, text, **fields):
		"""Add a message of the user to the history; its ``prompt`` item."""
		message = {"role": "user", "content": self.ctx.encryptor.encrypt(text)}
		self.ctx.history.messages.append(message)
		return Ai(ai_type="prompt", message=dict(message), **fields)
