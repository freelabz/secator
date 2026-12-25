"""The agent of the ai task: a state machine over one model and one tool pipeline."""
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable

from secator.ai import interactivity
from secator.ai.commands import Action
from secator.ai.history import ChatHistory, cap_message, get_context_window
from secator.ai.interactivity import Aborted, Prompt, UserInputTimeout, approve, format_llm_status
from secator.ai.llm import call_llm
from secator.ai.mode import detect_mode
from secator.ai.prompts import (
	MODES, first_message, format_continue, get_mode_config, load_prompt, normalize_mode, system_prompt)
from secator.ai.session import DISMISS_ANSWER, list_sessions, pii_map_update
from secator.ai.tools import build_tool_schemas
from secator.ai.tools.base import USAGE_COUNTERS, ActionContext
from secator.ai.tools.jobs import Jobs, wake
from secator.ai.tools.pipeline import STOPPED_BY_USER, execute
from secator.ai.tools.runners import stop_children
from secator.ai.tools.subagent import (
	awaiting_decision, blocked_handback, request_notes, requests_block, subagent_requests)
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
# Longest wait between two rate-limited calls, whatever the provider asks: a quota that resets later ends the run.
RATE_LIMIT_MAX_WAIT = 120
# Growth of the history after a failed summary before compaction is tried again on its own.
RECOMPACT_GROWTH = 1.1
NUDGE = "Continue: make the tool calls you announced now, or call `stop` if you are done or need the user's input."
# Reply.stop of a call that cannot be made again -> the errors that say so
FAILURES = {
	"auth": ("{error}", 'Please set a valid API key with `secator config set addons.ai.api_key <KEY>`'),
	"connection": ("Cannot connect to model '{model}': {error}",
	               'Check api_base and connectivity: `secator config set addons.ai.api_base <URL>`'),
	"error": ("{error}",),
}
# The usage a call's record carries: the keys of the run's totals, and the charge the provider reported.
CALL_USAGE = tuple(key for key, _, _ in USAGE_COUNTERS) + ("provider_cost",)
EXTENSIONS_SPENT = f"Stopping: this run was extended {LIMITS['extension']} times. Start it again to go on."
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
	jobs: Jobs = field(default_factory=Jobs)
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
	compact: bool = False         # the user asked for a compaction
	compact_failed: int = 0       # tokens of the history when its summary last failed
	resumed: bool = False         # the conversation was read back from the store
	announced: bool = False       # the resumed session was shown to the user
	progress: int = 0             # tool calls run so far
	last_answer: tuple = ("", -1)   # the last answer and the progress it was given at
	map_size: int = 0             # size of the placeholder map when it was last stored
	records: list = field(default_factory=list)   # `usage` items of the calls made outside a state's output
	answering: bool = False       # the fallback model answers the messages of the latest provider block
	output_caps: dict = field(default_factory=dict)   # (api_base, model) -> output cap a length retry raised


class Agent:
	"""Drives one run through its states; everything it produces is an item it yields."""

	def __init__(self, ctx):
		self.ctx, self.frontend = ctx, ctx.backend
		self.state, self.live = State.START, False
		self.steps = {
			State.START: self.start, State.PREPARE: self.prepare, State.MODEL: self.model,
			State.TOOLS: self.tools, State.SETTLE: self.settle, State.WAIT: self.wait}
		self.replies = {
			"tools": self._on_tools, "end": self._on_text, "length": self._on_text, "refusal": self._on_refusal,
			"overflow": self._on_overflow, "rate_limit": self._on_rate_limit, "blocked": self._on_blocked,
			"unavailable": self._on_unavailable, **dict.fromkeys(FAILURES, self._on_failure)}
		self.actions = {
			Action.WAKE: self._woken, Action.STEERS: self._interjected, Action.COMPACT: self._compact_now,
			Action.FALLBACK: self._fallback, Action.RESET: self._reset_iterations}

	# --- driver ---------------------------------------------------------------------------------------------

	def run(self):
		state = State.START
		try:
			while state not in TERMINAL:
				self.state = state
				state = State.ABORTED if self.ctx.aborted() else (yield from self.steps[state]())
				yield from self._records()  # in the stream, so they carry the totals of their time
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
		# A subagent's permission request nobody will answer any more is a denial (a stopped subagent denies its own).
		steps = [lambda: [ctx.emit(item) for item in self._records()], lambda: ctx.jobs.close(ctx),
		         lambda: [request.resolve(None) for _, request in subagent_requests(ctx)], self.frontend.save,
		         self.frontend.park]
		if self.state is State.ABORTED:  # what the run started does not outlive it
			steps.insert(0, lambda: stop_children(ctx))
		if ctx.isolated:
			from secator.ai.tools.shell import _teardown_sandbox_container
			steps.append(lambda: _teardown_sandbox_container(ctx))
		# An aborted run did not complete its delivery: it can be delivered again.
		steps.append(lambda: self.frontend.release(completed=self.state is not State.ABORTED))
		for step in steps if self.live else ():
			try:
				step()
			except Exception as e:  # noqa: BLE001 - one failing step does not skip the others
				debug(f'finish: {type(e).__name__}: {e}', sub='runner.ai')

	def pause(self, seconds):
		interactivity.pause(seconds, self.ctx.aborted)

	# --- START ----------------------------------------------------------------------------------------------

	def start(self):
		ctx = self.ctx
		if ctx.resume:
			return (yield from self._resume())
		session = self.frontend.load()
		if session.completed:
			yield Info(message="This turn already ran to its end: nothing to do.")
			return State.DONE
		if not ctx.prompt and not session.found:
			ctx.prompt = self.frontend.initial_prompt() or ""
			if not ctx.prompt:
				yield Info(message="No prompt provided. Exiting.")
				return State.DONE
		if not self.frontend.claim():
			yield Info(message="This turn is already being run: nothing to do.")
			return State.DONE
		self.live = True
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
		self._follow(ctx.prompt if new else "")
		if new:
			# The targets are added to the OPENING message of a conversation only, so the model has them from the
			# start; later turns of a resumed session already carry them and are left as the user wrote them.
			text = first_message(ctx.prompt, ctx.targets) if not session.found else ctx.prompt
			yield self._user_turn(text, content=ctx.encryptor.decrypt(text))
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
		ctx.encryptor.add_hosts(v for ph, v in session.pii_map.items() if ph.startswith("[HOST:"))
		for ptype, value, answer in session.approvals:
			approve(ctx.permission_engine, ptype, value, broad=answer == "allow_all")
		if ctx.mode_is_auto and session.mode:  # a mode given with this run wins over the stored one
			ctx.mode = session.mode
			ctx.mode_is_auto = ctx.context["ai_mode_is_auto"] = not session.pinned
		ctx.jobs.lose(session.lost_jobs, ctx)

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
		# The id its store docs carry: what this run adds joins them, and a later resume shows them all.
		session_id = saved["session_id"] or saved.get("store_session_id")
		if session_id:
			ctx.session_id = ctx.context["session_id"] = session_id
			self.frontend.on_session(ctx)
		with self.frontend.status("[bold orange3]Loading session…[/]"):
			session = self.frontend.load(saved)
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

	def _follow(self, text, requested=""):
		"""The mode of a new user message: the one ``requested`` (pinned), else the one the message calls for in a
		conversation whose mode follows it (``auto``). The iteration cap follows a detected mode."""
		ctx = self.ctx
		if requested and requested != "auto":
			return self.set_mode(normalize_mode(requested), pinned=True)
		if requested or (ctx.mode_is_auto and text and not ctx.subagent):  # a subagent starts in its given mode
			selection = load_prompt("modes/_selection.md")

			def classify(text):
				with self.frontend.status("[bold orange3]Detecting intent...[/]", "Detecting intent"):
					return self._side(f"{selection}\n{ctx.encryptor.encrypt(text)}", ctx.intent_model, "intent detection")

			ctx.mode, notice = detect_mode(text, ctx.mode, classify)
			if notice:
				self.frontend.say(Info(message=notice))
			ctx.budget.limit = max(ctx.budget.limit, self._mode_limit())
		self.set_mode(ctx.mode or "chat", pinned=False if requested else None)

	def _mode_limit(self):
		"""The iteration cap of the current mode: its own, raised to the config floor; a floor of 0 or less is no cap."""
		floor = CONFIG.addons.ai.max_iterations
		return CEILING if floor <= 0 else max(get_mode_config(self.ctx.mode).get("max_iterations", 0), floor)

	# --- PREPARE --------------------------------------------------------------------------------------------

	def prepare(self):
		ctx = self.ctx
		if ctx.resumed and not ctx.announced:
			ctx.announced = True
			yield Info(message=f"Resumed session ({len(ctx.history.messages)} messages)")
		yield from ctx.jobs.drain(ctx)
		yield from request_notes(ctx)
		self._steers(self.frontend.steers())
		yield from self._control()
		if (yield from self._stopped()):
			return State.SETTLE
		if ctx.budget.spent:
			yield Info(message=f"Reached max iterations ({ctx.budget.used}/{ctx.budget.limit}). Send a message to "
			           "continue (it grants more), or type /iterations reset for a fresh batch.")
			return State.SETTLE
		ctx.budget.used += 1
		yield from self._compact(force=ctx.compact)
		ctx.compact = False
		if ctx.subagent:
			yield Ai(content='', ai_type="token_usage", extra_data={
				"tokens": ctx.history.count_tokens(ctx.active_model), "context_window": get_context_window(ctx.active_model)})
		self._save_map()
		self.frontend.save()  # every step, not only at the end of a turn: a run killed mid-turn resumes from here
		self.frontend.report()
		return State.MODEL

	def _stopped(self):
		"""Whether the user stopped the turn, said once. Only the agent takes the request: the pipeline reads it."""
		stopped = self.frontend.interrupted(clear=True)
		if stopped:
			yield Info(message=STOPPED_BY_USER)
		return stopped

	def _steers(self, steers, prefix=None):
		"""Add messages the user (a subagent: its parent) sent while the agent worked; whether there were any.

		The message is recorded on the steer itself: no other item carries it.
		"""
		ctx = self.ctx
		prefix = self.frontend.steer_prefix if prefix is None else prefix
		for steer in steers:
			message = {"role": "user", "content": ctx.encryptor.encrypt(prefix + steer.text)}
			ctx.history.messages.append(message)
			self.frontend.consume(steer, message)
		if steers:
			self._heard()
		if steers and ctx.budget.spent:
			ctx.budget.extend()  # the message gets a model call
		return bool(steers)

	def _heard(self):
		"""A message of the user: wakes count from zero again, and the jobs that ended are its turn's to report."""
		self.ctx.budget.clear("wake")
		self.ctx.jobs.announce()

	def _control(self):
		ctx = self.ctx
		control = self.frontend.control()
		if "dangerous" in control:
			ctx.dangerous = ctx.context["ai_dangerous"] = bool(control["dangerous"])
			state = "bypassed — guardrails OFF (scope filtering off)" if ctx.dangerous else "enforced"
			yield Ai(content=f"Permission guardrails {state} (user toggle).", ai_type="note")
		requested = normalize_mode(control.get("mode") or "")
		known = requested == "auto" or requested in MODES
		if known and (not ctx.mode_is_auto if requested == "auto" else (ctx.mode_is_auto or requested != ctx.mode)):
			self._follow(ctx.prompt, requested)
			yield Ai(content=ctx.mode or "auto", ai_type="mode_changed")
		name = str(control.get("session_name") or "").strip()
		if name:
			ctx.session_name = ctx.context["session_name"] = name
		ctx.compact = ctx.compact or bool(control.get("compact"))

	def _compact(self, force=False):
		"""Shrink the history when it nears the window, or when the user asks."""
		ctx, history, model = self.ctx, self.ctx.history, self.ctx.active_model
		if not (force or history.should_compact(model)):
			return
		old = history.count_tokens(model)
		if not force and old < ctx.compact_failed * RECOMPACT_GROWTH:  # each attempt is a billed model call
			return
		status = f"[bold orange3]Compacting chat history...[/] [gray42] • {format_token_count(old, icon='arrow_up')}[/]"
		with self.frontend.status(status, "Compacting the conversation"):
			summary, kept, error = history.compact(
				model, lambda prompt: self._side(prompt, model, "compaction"), force=force, window=ctx.window)
		ctx.compact_failed = old if error else 0
		if error:
			yield Warning(message=f"The chat history could not be summarised ({error}): going on without a summary.")
		new = history.count_tokens(model)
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
		"""A model call outside the conversation (intent, summary), accounted and recorded like any other."""
		ctx = self.ctx
		reply = call_llm(
			[{"role": "user", "content": prompt}], model, 0.3, ctx.api_base, ctx.api_key, purpose=purpose,
			wait=self.pause, notify=self.frontend.say, output_caps=ctx.output_caps)
		self.account(reply.usage)
		if reply.usage:
			ctx.records.append(self._usage(reply, purpose))
		return reply

	def _records(self):
		"""The ``usage`` items of the calls made outside a state's output, once each."""
		while self.ctx.records:
			yield self.ctx.records.pop(0)

	def _usage(self, reply, purpose):
		"""The ``usage`` item of a model call that no ``response`` item records."""
		return Ai(content='', ai_type='usage', model=reply.model, extra_data={
			'purpose': purpose, **{key: reply.usage.get(key) for key in CALL_USAGE}})

	def model(self):
		ctx = self.ctx
		if (yield from self._stopped()):  # also after a fallback or an overflow, which call again directly
			return State.SETTLE
		model = ctx.active_model
		messages = self._with_jobs(ctx.history.to_messages(ctx.window, ctx.answering))
		by_role = ctx.history.count_tokens_by_role(model)
		status = format_llm_status(
			by_role["total"], get_context_window(model), by_role, model=model, fallback=bool(ctx.model_override))
		with self.frontend.status(status, "Thinking"):
			stream = self.frontend.partial if self.frontend.streams and CONFIG.addons.ai.stream else None
			reply = call_llm(
				messages, model, ctx.temperature, ctx.api_base, ctx.api_key, tools=ctx.schemas, wait=self.pause,
				notify=self.frontend.say, on_text=stream, output_caps=ctx.output_caps)
		self.account(reply.usage)
		return (yield from self.replies[reply.stop](reply))

	def _with_jobs(self, messages):
		"""The messages with the status of the background jobs at their end; never stored in the history."""
		status = "\n\n".join(filter(None, (self.ctx.jobs.status(), requests_block(self.ctx))))
		if not status:
			return messages
		status, last = self.ctx.encryptor.encrypt(status), messages[-1]
		if last["role"] == "user" and isinstance(last.get("content"), str):
			return [*messages[:-1], {**last, "content": f"{last['content']}\n\n{status}"}]
		return [*messages, {"role": "user", "content": status}]

	def _response(self, reply, content, **fields):
		"""The ``response`` item of a model call: it carries the call's own model and usage."""
		budget = self.ctx.budget
		return Ai(content=content, ai_type="response", mode=self.ctx.mode, model=reply.model, extra_data={
			"iteration": budget.used, "max_iterations": budget.limit,
			**{key: reply.usage.get(key) for key in CALL_USAGE}}, **fields)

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
		ctx.jobs.lost = ""  # the model answered the turn that told it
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
		# A model that announces work in text and stops is sent back to do it. A chat answers in text, the text
		# of a subagent is its handback, and a model that waits for its background jobs ends its turn.
		if (reply.content.strip() and ctx.mode != "chat" and not ctx.subagent and not ctx.budget.spent
				and not ctx.jobs.running() and ctx.budget.grant("nudge", CONFIG.addons.ai.text_only_nudges)):
			ctx.history.add_user(ctx.encryptor.encrypt(NUDGE))
			return State.PREPARE
		ctx.stop, ctx.question = None, ctx.encryptor.decrypt(reply.content) or ""
		return State.SETTLE

	def _on_empty(self, reply):
		if reply.usage:
			yield self._usage(reply, "main")
		yield Warning(message=f"LLM returned an {reply.error}")
		if self.ctx.budget.strike("empty"):
			yield Error(message=EMPTY_GIVE_UP.format(n=LIMITS["empty"], reason=reply.error))
			return State.FAILED
		self.pause(min(2 ** self.ctx.budget.counts["empty"], 8))
		return State.PREPARE

	def _on_refusal(self, reply):
		"""A declined call is billed and shown; the whole turn switches to the fallback, else the user is asked."""
		ctx = self.ctx
		category = reply.category or "refusal"
		yield self._response(reply, f"'{reply.model}' declined this turn ({category}).")
		# A refusal to show reasoning is about the request, not the model, so it never switches.
		if category != "reasoning_extraction" and (yield from self._failover(reply, "refused")):
			return State.MODEL
		yield from self._settle_with_hint(reply)
		ctx.stop, ctx.question = None, ""
		return State.SETTLE

	def _on_blocked(self, reply):
		"""A provider content block: re-sending is pointless, so switch to the fallback at once, else ask or fail.

		The messages the call was the first to send are withheld from every later call, the fallback's answer to
		them this turn aside: sent again, they would be blocked again.
		"""
		blocked = self.ctx.history.block()
		if blocked:
			what = "the last message" if blocked == 1 else f"the last {blocked} messages"
			yield Ai(content=f"Withheld from later turns: the provider blocked {what}.", ai_type="message_blocked",
			         model=reply.model)
		state = yield from self._unusable(reply, "blocked")
		self.ctx.answering = state is State.MODEL
		return state

	def _on_unavailable(self, reply):
		"""The model cannot serve this turn (unknown/retired, 5xx, overloaded, timeout): switch, else ask or fail."""
		return (yield from self._unusable(reply, "unavailable"))

	def _unusable(self, reply, reason):
		ctx = self.ctx
		if reply.usage:  # a response that is not a chat completion is still billed
			yield self._usage(reply, "main")
		if (yield from self._failover(reply, reason)):
			return State.MODEL
		# No usable fallback: an interactive run asks (it must not fail silently); otherwise it ends as it did before.
		if not self.frontend.interactive:
			for text in FAILURES["error"]:
				yield Error(message=text.format(model=reply.model, error=reply.error))
			return State.FAILED
		yield from self._settle_with_hint(reply, unavailable=reason != "blocked")
		ctx.stop, ctx.question = None, ""
		return State.SETTLE

	def _failover(self, reply, reason):
		"""Switch the rest of this turn to the fallback model when one is usable; whether it switched.

		A usable fallback is configured, differs from the model that just failed, and is not already in use
		(so a fallback that also fails does not loop). The switch is a persisted ``model_changed`` marker plus
		one notice; it lasts until the next user turn clears it.
		"""
		ctx = self.ctx
		fallback = ctx.fallback_model
		if ctx.model_override or not fallback or fallback == reply.model:
			return False
		ctx.model_override, ctx.override_reason = fallback, reason
		ctx.history.model = fallback  # trim and count against the fallback's window from the first request
		yield Ai(content=fallback, ai_type="model_changed", extra_data={
			"from": reply.model, "reason": reason, "until": "turn"})
		why = "is unavailable right now" if reason == "unavailable" else (
			"was content-blocked" if reason == "blocked" else "declined this turn")
		yield Warning(message=(
			f"'{reply.model}' {why}; continuing this turn on '{fallback}'. "
			f"Your next answer to the end-of-turn prompt goes back to '{reply.model}'."))
		return True

	def _settle_with_hint(self, reply, unavailable=False):
		"""No usable fallback: end the turn with a short, actionable hint instead of a silent stop."""
		ctx = self.ctx
		why = f"'{reply.model}' is unavailable right now" if unavailable else f"'{reply.model}' declined this turn"
		can_fallback = ctx.fallback_model and ctx.fallback_model != reply.model and not ctx.model_override
		hint = (f"Use /fallback to switch to '{ctx.fallback_model}', or restart with --model to pick another model."
		        if can_fallback else
		        "Restart with --model to pick another model, or set --fallback-model to fail over automatically.")
		yield Info(message=f"{why}. {hint}")

	def _on_overflow(self, reply):
		"""The provider's window is smaller than the one the history is trimmed to: send three quarters of it,
		summarised first. What still does not fit is trimmed when the call is made."""
		ctx = self.ctx
		if not ctx.budget.grant("overflow"):
			yield Error(message=reply.error)
			return State.FAILED
		sent = min(ctx.history.count_tokens(ctx.active_model), ctx.history._trim_budget(ctx.window))
		ctx.window = int(sent * 0.75)
		yield Warning(message=(
			f"Prompt over the context window of '{ctx.active_model}': retrying with history compacted or trimmed "
			f"to {ctx.window} tokens."))
		yield from self._compact(force=True)
		return State.MODEL

	def _on_rate_limit(self, reply):
		"""Wait as long as the provider asks, else longer after each limited call, then call again."""
		budget, attempts = self.ctx.budget, LIMITS["rate_limit"] + 1
		if not budget.grant("rate_limit"):
			yield Error(message=(
				f"Rate limit exceeded on {attempts} consecutive attempts - aborting. Check your provider quota/billing."))
			return State.FAILED
		n = budget.counts["rate_limit"]
		delay = min(reply.retry_after or 15 * 2 ** (n - 1), RATE_LIMIT_MAX_WAIT)
		yield Warning(message=f"Rate limit exceeded (attempt {n}/{attempts}) - retrying in {delay:g}s")
		self.pause(delay)
		return State.PREPARE

	def _on_failure(self, reply):
		if reply.usage:  # a response that is not a chat completion
			yield self._usage(reply, "main")
		for text in FAILURES[reply.stop]:
			yield Error(message=text.format(model=reply.model, error=reply.error))
		return State.FAILED

	# --- TOOLS ----------------------------------------------------------------------------------------------

	def tools(self):
		ctx = self.ctx
		ctx.result_budget = ctx.history.get_action_budget(ctx.active_model)
		ctx.stop = None
		self._save_map()     # the reply's placeholders are stored before the history that references them
		self.frontend.save()  # the reply that asked for the calls outlives a run killed while they run
		outcome = yield from self._watch(execute(ctx.calls, ctx))
		for result in outcome.results:
			ctx.history.add_tool_result(
				result.call.name, result.call.id, result.content, runner_id=result.runner_id,
				runner_type=result.runner_type)
		ctx.progress += sum(1 for call in outcome.ran if call.name != "stop")
		self._save_map()
		if outcome.kind == "blocked":
			yield blocked_handback(ctx)
			return State.DONE
		if outcome.kind == "interjected":  # the user wrote instead of answering an approval: that is the next turn
			self._steers(outcome.steers)
			return State.PREPARE
		if (yield from self._stopped()):  # the results are recorded; the model is not called again
			return State.SETTLE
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

	# --- SETTLE and WAIT ------------------------------------------------------------------------------------

	def settle(self):
		yield from ()
		ctx = self.ctx
		if self._steers(self.frontend.steers()):  # the user already said what is next
			self.frontend.withdraw(ctx.stop)
			return State.PREPARE
		self._save_map()
		self.frontend.save()
		# Nobody will come back for the jobs: the run waits for them, unless the model stopped it or its budget is spent.
		waits = ctx.stop is None and not ctx.budget.spent and ctx.jobs.pending()
		return State.WAIT if self.frontend.interactive or waits else State.DONE

	def wait(self):
		ctx = self.ctx
		if not self.frontend.interactive:  # a job to report, a message to read, or a subagent to answer: one more turn
			if ctx.jobs.wait(self.pause, wake=lambda: self.frontend.steers() or awaiting_decision(ctx)):
				yield self._wake()
			return State.PREPARE
		stop = ctx.stop
		prompt = Prompt("stopped", ctx.question or "What's next?") if stop is None else Prompt(
			"stopped", stop.content, list(stop.choices or []), bool(stop.multiple), doc=stop,
			uuid=stop.extra_data["prompt_uuid"])
		# Ended jobs may take the turn: bounded per user message, and never past the budget.
		ai, wakes = CONFIG.addons.ai, ctx.budget.counts.get("wake", 0)
		prompt.wake = ai.background_wake and not ctx.budget.spent and wakes < ai.background_max_wakes
		answer = yield from self.frontend.ask(prompt)
		if answer is None:
			return State.DONE
		if answer.action is not None:
			return (yield from self.actions[answer.action](answer))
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
			yield Warning(message=EXTENSIONS_SPENT)
			return State.DONE
		ctx.budget.clear("nudge")
		self._heard()
		if ctx.model_override:  # a new user turn ends the fallback: the next call is back on the model they chose
			yield Ai(content=ctx.model, ai_type="model_changed", extra_data={
				"from": ctx.model_override, "reason": "cleared", "until": "turn"})
			ctx.model_override, ctx.override_reason = "", ""
			ctx.history.model = ctx.model  # trim and count against the chosen model's window again
			ctx.answering = False  # what the fallback answered and the provider blocked is withheld from now on
		previous, ctx.prompt = (ctx.mode, ctx.mode_is_auto), answer.text
		turn = self._user_turn(answer.text, content=answer.text)
		if answer.mode or ctx.mode_is_auto:
			self._follow(answer.text, answer.mode)
		by_role = ctx.history.count_tokens_by_role(ctx.model)
		turn.extra_data = {"tokens": by_role["total"], "context_window": get_context_window(ctx.model), "by_role": by_role}
		yield turn
		if (ctx.mode, ctx.mode_is_auto) != previous:
			self.frontend.say(Info(message=f"Switched to {ctx.mode} mode"))
			yield Ai(content=ctx.mode, ai_type="mode_changed")
		return State.PREPARE

	def _woken(self, answer):
		"""The front end withdrew the prompt to take a turn: for the background jobs that ended, the model reports
		them; for a subagent waiting on a permission, it answers the request. Then it asks again."""
		self.ctx.stop, self.ctx.question = None, ""
		self.ctx.budget.grant("wake", CONFIG.addons.ai.background_max_wakes)
		if self.ctx.jobs.ready():  # jobs actually ended; a request-only wake just takes the turn to answer it
			yield self._wake()
		return State.PREPARE

	def _interjected(self, answer):
		"""A message instead of an answer: the turn is over, it is no interjection."""
		yield from ()
		self.ctx.stop, self.ctx.question = None, ""
		self._steers(answer.steers, prefix="")
		return State.PREPARE

	def _compact_now(self, answer):
		"""``/compact`` at the end of a turn: compact, then ask again."""
		yield from self._compact(force=True)
		return State.WAIT

	def _reset_iterations(self, answer):
		"""``/iterations reset``: the run goes on, its count back at zero under the cap it started with."""
		ctx, limit = self.ctx, self._mode_limit()
		if not ctx.budget.grant("extension"):
			yield Warning(message=EXTENSIONS_SPENT)
			return State.DONE
		ctx.stop, ctx.question = None, ""
		ctx.budget.used, ctx.budget.limit = 0, limit
		ctx.budget.clear("nudge")
		yield Info(message=f"Iterations reset: 0/{limit}.")
		ctx.history.add_user(ctx.encryptor.encrypt(NUDGE))  # the turn ended on the model's reply: it goes on from there
		return State.PREPARE

	def _fallback(self, answer):
		"""``/fallback``: re-run the last turn on the fallback model, dropping the declined reply and the nudges
		after it. The fallback stays on for the whole re-run turn; the next user turn goes back to the model."""
		ctx = self.ctx
		fallback, history, nudge = ctx.fallback_model, ctx.history.messages, ctx.encryptor.encrypt(NUDGE)
		if ctx.model_override:  # already on the fallback for this turn: nothing to re-run, no extra cost
			yield Info(message=f"Already on '{ctx.model_override}' for this turn; your next message goes back to '{ctx.model}'.")
			return State.WAIT
		if not fallback or not any(m["role"] == "assistant" for m in history):
			yield Warning(message=(
				"Nothing to retry yet: /fallback re-runs the last turn on the fallback model." if fallback else
				"No fallback model set: use --fallback-model or `secator config set addons.ai.fallback_model <model>`."))
			return State.WAIT
		while (history[-1]["role"] == "user" and history[-1].get("content") == nudge
		       or history[-1]["role"] == "assistant" and "tool_calls" not in history[-1]):
			history.pop()
		yield Ai(content=fallback, ai_type="model_changed", extra_data={
			"from": ctx.model, "reason": "user", "until": "turn"})
		yield Warning(message=f"Retrying the last turn on '{fallback}' for the rest of this turn.")
		ctx.stop, ctx.question = None, ""
		ctx.model_override, ctx.override_reason = fallback, "user"
		ctx.history.model = fallback  # trim and count against the fallback's window
		ctx.budget.clear("nudge")
		return State.MODEL

	def _wake(self):
		"""Tell the model about the jobs that ended; the ``wake`` item that records it in the conversation."""
		ctx, ends = self.ctx, self.ctx.jobs.announce(woken=True)
		content, text = wake(ends)
		message = {"role": "user", "content": ctx.encryptor.encrypt(text)}
		ctx.history.messages.append(message)
		return Ai(content=content, ai_type="wake", message=dict(message),
		          extra_data={"jobs": [asdict(end) for end in ends], "source": "job_end"})

	def _user_turn(self, text, **fields):
		"""Add a message of the user to the history; its ``prompt`` item."""
		message = {"role": "user", "content": self.ctx.encryptor.encrypt(text)}
		self.ctx.history.messages.append(message)
		return Ai(ai_type="prompt", message=dict(message), **fields)
