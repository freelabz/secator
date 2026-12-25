"""Front ends of the ai task: how a run asks its user, hears from them, and shows what it does."""
import random
import shutil
import threading
import time
import uuid
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar, NamedTuple, Optional

from rich.markup import escape

from secator.ai import commands
from secator.ai.commands import Action
from secator.ai.guardrails.approvals import choices as approval_choices, prompt as permission_menu, rules_for
from secator.ai.history import output_token_reservation, STEER_PREFIX, get_context_window, tokens_by_category
from secator.ai.prompts import MODES, format_continue, normalize_mode
from secator.ai.session import (  # noqa: F401
	DISMISS_ANSWER, Session, claim_turn, load, print_session_results, read_events, release_turn, save, session_choices,
	show_session_picker, shown_history)
from secator.ai.tools import STOP_TOOL_SCHEMA, STOP_TOOL_SCHEMA_SIMPLE
from secator.ai.tools.subagent import awaiting_decision, request_notes
from secator.ai.tools.verdicts import FINDING_ACTIONS
from secator.definitions import IN_WORKER, LLM_SPINNER_MESSAGES
from secator.output_types import Ai, Error, Info, Warning
from secator.rich import console, get_tui, maybe_status
from secator.utils import debug, format_token_count


class UserInputTimeout(Exception):
	"""A prompt went unanswered. It is not denied: the run ends, the prompt stays pending and answerable."""


class Aborted(BaseException):
	"""The run was revoked while it waited. Not an ``Exception``: no tool or model call turns it into a result."""


@dataclass
class Prompt:
	"""One question to the user: the end of a turn (``stopped``) or an approval (``permission``)."""
	kind: str
	question: str
	choices: list = field(default_factory=list)
	multiple: bool = False
	ptype: str = ""      # permission: what is asked for (shell, target, read, write, subagent, stop_runner)
	value: str = ""
	command: str = ""    # permission: the call it is asked for, as shown to the user
	doc: Any = None      # the `stopped` item the `stop` tool already yielded for this question
	solo: bool = False   # shown without the conversation (a list to pick from)
	wake: bool = False   # stopped: background jobs that end may take the turn instead of the user (``Action.WAKE``)
	uuid: str = field(default_factory=lambda: str(uuid.uuid4()))


@dataclass
class Steer:
	"""A message the user sent while the agent worked."""
	text: str
	uuid: str = ""


@dataclass
class Answer:
	text: str
	extend: int = 1        # iterations the answer buys
	mode: str = ""         # mode the user switches to with it
	action: Optional[Action] = None   # not an answer: what the agent is asked for instead
	steers: tuple = ()     # with ``Action.STEERS``: the messages the user sent instead


def pause(seconds, aborted):
	"""Sleep, waking every second to see whether the run was revoked."""
	deadline = time.monotonic() + seconds
	while True:
		if aborted():
			raise Aborted()
		left = deadline - time.monotonic()
		if left <= 0:
			return
		time.sleep(min(left, 1))


class Offer(NamedTuple):
	"""One approval offered for a permission ask: picked, it grants its rules (None: it denies)."""
	label: str
	rules: Optional[list]

	def __str__(self):
		return self.label


def approve(engine, ptype, value, broad=False, rules=None):
	"""Turn an approval into rules of the engine: the ``rules`` of the offer picked, else those for this value,
	or (``broad``) for what contains it."""
	engine.add_runtime_allow(rules_for(engine, ptype, value, broad=broad) if rules is None else rules)
	if ptype == "shell":
		engine.approved_shell_commands.add(value.strip())


DENY = "Deny"


class Frontend:
	"""Nobody to talk to: the base of every front end, and the one of an autonomous run (``Auto``)."""
	interactive = False    # someone can answer
	persistent = False     # the store is the conversation: read back at start, prompts are docs in it
	local = False          # on the user's own machine: what the run writes there, the user can open
	owns_display = False   # draws the items itself: the runner prints nothing
	steer_prefix = STEER_PREFIX   # how a message it hears is put in the conversation
	interruptible = False  # the user can stop a turn: every tool call runs where its wait can end
	streams = False        # shows the model's reply as it is written (see ``partial``)
	run = None
	events = None          # the notices saved with the session; None leaves the saved ones as they are

	def __init__(self):
		self._warned = set()   # the context thresholds already offered (see ``_context_offer``)

	def on_session(self, run):
		"""Bind to the run (again when it takes over the id of a resumed session)."""
		self.run = run

	def load(self, saved=None):
		"""What the run starts from: nothing, or the ``saved`` local session the user picked."""
		if saved is None:
			return Session()
		return load(self.run.session_id, self.run.get_query_engine(), self.run.encryptor, saved=saved)

	def claim(self):
		"""Take the delivery of this run; False when another run already took it."""
		return True

	def release(self, completed):
		"""Record how the delivery this run took ended."""

	def save(self):
		"""Save the conversation where the next run finds it: its history file."""
		save(self.run.history, self.run.workspace, session_id=self.run.session_id, events=self.events,
		     name=self.run.session_name)

	def ask(self, prompt):
		"""Put ``prompt`` to the user. A generator: yields the items to store, returns an ``Answer`` or None."""
		yield from ()
		return None

	def steers(self):
		"""Messages the user sent while the agent worked."""
		return []

	def consume(self, steer, message=None):
		"""Record that a steer was read, with the message it became in the conversation."""

	def control(self):
		"""Changes the user asked for since the last call: ``mode``, ``dangerous``, ``session_name``, ``compact``."""
		return {}

	def interrupted(self, clear=False):
		"""Whether the user asked to stop the turn; ``clear`` takes the request: only the agent does."""
		return False

	def partial(self, text):
		"""The model's reply so far, while it is written; display only (the full reply comes as an item)."""

	def adopt(self, doc):
		"""Take the ``stopped`` item of a `stop` call as this front end's own prompt."""

	def withdraw(self, doc):
		"""A prompt the run no longer waits on."""

	def initial_prompt(self):
		"""The first message, when the run was started without one."""
		if IN_WORKER:
			return None
		from secator.rich import FullScreenPrompt
		targets = ', '.join(self.run.targets) if self.run.targets else 'no target'
		return FullScreenPrompt(
			title=f"What do you want to do? ({targets})",
			placeholder="e.g. Scan for vulnerabilities on this target...").show()

	def pick_session(self, sessions):
		return show_session_picker(sessions=sessions)

	def replay(self, saved):
		"""Show a resumed session to the user."""
		print_session_results(saved)

	def report(self):
		"""Show where the run stands (mode, context use)."""

	def extra_tools(self):
		"""The `stop` tool: it offers choices only when someone can pick one."""
		return [STOP_TOOL_SCHEMA if self.interactive else STOP_TOOL_SCHEMA_SIMPLE]

	def park(self):
		"""The run ends: nothing waits on its prompts any more."""

	def say(self, item):
		"""A notice for whoever watches the run; not part of the conversation."""
		console.print(item)

	def shown(self, item):
		"""An item of the run itself (not of a runner it started), on its way to the user."""
		if isinstance(item, Ai) and item.ai_type == "chat_compacted":
			self.events = []  # the turns they were shown among are summarised: they are not replayed either

	def status(self, text, short=""):
		"""The spinner line while the run works; ``short`` is the plain message of a status line kept terse."""
		if self.run is not None and self.run.subagent and get_tui() is not None:
			return nullcontext()  # the TUI status line is the parent's: a subagent is one of its background jobs
		return maybe_status(text, spinner="dots")

	def _context_offer(self):
		"""``(percent, tokens, usable)`` the first time the history passes half, then three quarters, of the
		window: the moment to offer a compaction. None otherwise."""
		run = self.run
		usable = get_context_window(run.model) - output_token_reservation()
		if not run.context_warnings or usable <= 0:
			return None
		tokens = run.history.count_tokens(run.model)
		threshold = next((t for t in (50, 75) if tokens / usable * 100 >= t and t not in self._warned), None)
		if threshold is None:
			return None
		self._warned.add(threshold)
		return threshold, tokens, usable

	def _granted(self, prompt, answer):
		"""The answer to a permission prompt as allow / deny: ``allow`` grants the narrowest rules, ``allow_all``
		the broadest."""
		if answer.text not in ("allow", "allow_all"):
			return self._grant(prompt, None)
		engine = self.run.permission_engine
		return self._grant(prompt, rules_for(engine, prompt.ptype, prompt.value, broad=answer.text == "allow_all"))

	def _grant(self, prompt, rules):
		"""Allow with the ``rules`` of the approval the user picked, added to the engine; None denies."""
		if rules is None:
			return Answer("deny")
		approve(self.run.permission_engine, prompt.ptype, prompt.value, rules=rules)
		return Answer("allow")


@dataclass
class Request:
	"""A permission a subagent needs, put to its parent: the prompt its user would have seen, then the answer."""
	id: str
	prompt: Prompt
	answer: Any = None          # the parent's ``Answer``; None when it ended unanswered (a denial)
	shown: bool = False         # the parent's front end showed it
	offered: bool = False       # the parent model was given a turn with it in <subagent_requests>
	done: threading.Event = field(default_factory=threading.Event, repr=False)
	lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

	def resolve(self, answer):
		"""Answer it, once; False when it already had its answer."""
		with self.lock:
			if self.done.is_set():
				return False
			self.answer = answer
			self.done.set()
			return True


@dataclass
class ParentChannel:
	"""How a subagent and the parent that spawned it talk, in the parent's process: the parent posts messages and
	answers, the subagent files permission requests and marks what it read. Both threads change it under ``lock``."""
	inbox: list = field(default_factory=list)      # the parent's messages, oldest first
	read: int = 0                                  # how many of them the subagent read
	ended: bool = False                            # the subagent's run is over: it reads no more (see ``close``)
	requests: list = field(default_factory=list)   # the subagent's permission requests, oldest first
	lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
	# Decides a permission when nobody is needed: True (rules allow it), False (nobody can approve), None (ask).
	decide: Optional[Callable[[Prompt], Optional[bool]]] = field(default=None, repr=False)
	# The channels of the subagent runs of this process, by session id: a live object no runner option carries.
	live: ClassVar[dict] = {}

	@contextmanager
	def opened(self, session_id):
		"""The channel of the subagent run of ``session_id`` while the block runs; closed when it ends."""
		ParentChannel.live[session_id] = self
		try:
			yield self
		finally:
			ParentChannel.live.pop(session_id, None)
			self.close()

	def close(self):
		"""The subagent's run is over: a later message is refused, not lost. Returns how many it never read."""
		with self.lock:
			self.ended = True
			return len(self.inbox) - self.read

	def post(self, text="", request=None, answer=None):
		"""Deliver a message of the parent and its answer to ``request``, together; False when the run ended."""
		with self.lock:
			if self.ended:
				return False
			if text:  # before the answer: the subagent reads it at the turn the answer resumes
				self.inbox.append(text)
			if request is not None:
				request.resolve(answer)
			return True

	def unread(self):
		with self.lock:
			return self.inbox[self.read:]

	def mark_read(self):
		with self.lock:
			self.read += 1

	def request(self, prompt):
		"""File a permission request of the subagent; returns it."""
		with self.lock:
			request = Request(f"r-{len(self.requests) + 1}", prompt)
			self.requests.append(request)
			return request

	def pending(self):
		"""The permission requests that wait for an answer."""
		with self.lock:
			return [request for request in self.requests if not request.done.is_set()]


class Subagent(Frontend):
	"""A subagent: its parent's messages are read like a user's, its approvals are asked to its parent."""
	steer_prefix = "[Message from your parent agent]: "

	def __init__(self, channel):
		super().__init__()
		self.channel = channel

	def load(self, saved=None):
		"""Its own stored conversation: nothing at its spawn, where it left off when its parent resumes it."""
		return load(self.run.session_id, self.run.get_query_engine(), self.run.encryptor, subagent=True)

	def ask(self, prompt):
		"""A permission goes to the parent: answered at once when that needs nobody, else the call waits for its
		answer, and a stop denies it. Nothing else is asked."""
		if prompt.kind != "permission":
			yield from ()
			return None
		decided = self.channel.decide(prompt) if self.channel.decide else None
		if decided is not None:  # the parent's rules allow it, or nobody can: as if it had not been asked
			return self._granted(prompt, Answer("allow")) if decided else None
		request = self.channel.request(prompt)
		shown = {"request_id": request.id, "command": prompt.command or prompt.value}
		yield Ai(content=f"Asked the parent agent: {prompt.question}", ai_type="note", extra_data=shown)
		while not request.done.wait(1):
			if self.run.aborted():
				request.resolve(None)
		answer = None if self.run.aborted() else request.answer   # stopped meanwhile: nothing more starts
		allowed = answer is not None and answer.text == "allow"
		yield Ai(content=f"Parent {'approved' if allowed else 'denied'}: {prompt.question}", ai_type="note",
		         extra_data=shown)
		return None if answer is None else self._granted(prompt, answer)

	def steers(self):
		return [Steer(text) for text in self.channel.unread()]

	def consume(self, steer, message=None):
		self.channel.mark_read()
		# Shown as read (the model's copy, in ``message``, keeps its placeholders), like a user's own prompt.
		self.run.emit(Ai(content=self.run.encryptor.decrypt(steer.text), ai_type="steer", status="consumed",
		                 message=message or {}, extra_data={"from": "parent"}))


class Cli(Frontend):
	"""The terminal: menus."""
	interactive = local = True

	def ask(self, prompt):
		yield from ()
		if prompt.kind == "permission":
			return self._permission(prompt)
		run = self.run
		while True:
			picked = prompt_user(
				run.history, max_iterations=run.budget.limit, choices=prompt.choices, mode=run.mode, model=run.model)
			if picked is None:
				return None
			text = picked.get("answer", "")
			done = self.command(text)
			if done is None:
				action = Action.COMPACT if picked.get("compact") else None
				return Answer(text, picked.get("extra_iters", 1), picked.get("switch_mode") or "", action)
			if isinstance(done, Answer):
				return done

	def command(self, text):
		"""A slash command typed as the answer (see ``commands``): the ``Answer`` it stands for, True when it
		was carried out here (the user is asked again), None when the text is not a command."""
		parsed = commands.parse(text)
		if parsed is None:
			return None
		name, arg = parsed
		action, misuse = commands.COMMANDS[name].action, commands.misuse(name, arg)
		if misuse:
			self.say(misuse)
		elif action is not None:
			return Answer("", action=action)
		elif name == "/export":
			try:
				self.say(Info(message=f"Conversation saved to {commands.export(self.run, arg.lower() or 'md')}"))
			except (OSError, ValueError) as e:
				self.say(Error(message=f"Export failed: {e}"))
		elif name == "/name" and arg:  # given now: the next save keeps it, even when no step follows
			self.run.session_name = self.run.context["session_name"] = arg
			self.say(Info(message=f"Session renamed to {arg}"))
		elif name == "/name":
			self.say(commands.usage(name))
		else:
			self.say(commands.help_text())
		return True

	def _permission(self, prompt):
		if prompt.ptype in ("stop_runner", "subagent"):  # one-shot yes / no: no rule to grant
			from secator.rich import InteractiveMenu
			labels = (["Stop it", "Deny (keep it running)"] if prompt.ptype == "stop_runner"
			          else ["Allow for this subagent", "Deny (don't spawn it)"])
			picked = InteractiveMenu(
				prompt.question, [{"label": label} for label in labels], description=prompt.command).show()
			return Answer("allow" if picked is not None and picked[0] == 0 else "deny")
		rules = permission_menu(
			self.run.permission_engine, prompt.ptype, prompt.value, question=prompt.question, command=prompt.command)
		return self._grant(prompt, rules)

	def control(self):
		"""The commands typed since the last step; a compaction offered when the context passes half, then three
		quarters, of the window."""
		offer = self._context_offer()
		if offer is None:
			return {}
		threshold, tokens, usable = offer
		from secator.rich import InteractiveMenu
		picked = InteractiveMenu(
			f"Context window {threshold}% full ({tokens}/{usable} tokens).",
			[{"label": "Continue"}, {"label": "Compact"}]).show()
		return {"compact": True} if picked is not None and picked[0] == 1 else {}


class Tui(Frontend):
	"""The full-screen terminal application: it draws the items, takes the input and holds the controls."""
	interactive = local = owns_display = interruptible = streams = True
	PARTIAL_EVERY = 0.05   # seconds between two repaints of a reply being written

	def __init__(self):
		super().__init__()
		self.events = []   # the notices the run showed, replayed with the conversation on resume
		self._painted = 0.0
		self._app = None

	def partial(self, text):
		now = time.monotonic()
		if text and now - self._painted < self.PARTIAL_EVERY:   # the next chunk repaints it
			return
		self._painted = now
		get_tui().tui_partial(text)

	def on_session(self, run):
		self.run, self._app = run, get_tui()   # the app: still there for the save made when it quits
		get_tui().tui_set_saver(self.save)
		get_tui().set_findings_source(run.context.get("workspace_id", ""), dict(run.context), run.session_id)
		get_tui().tui_set_model_source(self._model_view)
		get_tui().tui_set_usage_source(self._usage)
		get_tui().tui_set_exporter(lambda fmt: commands.export(self.run, fmt))
		get_tui().tui_set_decrypt(run.encryptor.decrypt)
		get_tui().tui_set_meta(workspace=run.workspace_name)

	def _model_view(self):
		"""Copy of the history as the model gets it, for display."""
		return {"messages": [dict(m) for m in list(self.run.history.messages)], "encrypted": self.run.encryptor.enabled}

	def _usage(self):
		"""The context use of the history by kind of content, and the run's totals, for display."""
		run, model = self.run, self.run.active_model
		keys = ("ai_tokens", "ai_cached_tokens", "ai_cache_write_tokens", "ai_cost")
		totals = {key: run.context.get(key) or 0 for key in keys}
		return {"model": model, "window": get_context_window(model), "totals": totals,
		        "categories": tokens_by_category(list(run.history.messages), model)}

	def ask(self, prompt):
		yield from ()
		if prompt.kind != "permission":  # an approval asked mid-turn keeps the turn's verb
			self._verb = ""  # a new turn, a new verb
			if self.run is not None:   # for the turn's cost
				get_tui().tui_set_meta(cost=self.run.context.get("ai_cost") or 0)
		offers = self._offers(prompt) if prompt.kind == "permission" else None
		stopped = prompt.kind == "stopped"
		picked = get_tui().tui_ask_user(
			prompt.question, offers or prompt.choices, prompt.kind, multiple=prompt.multiple,
			command=prompt.command or prompt.value, solo=prompt.solo, ask_type=prompt.ptype,
			poll=(lambda: self._poll(prompt)) if stopped else None, commands=stopped)
		if (picked or {}).get("woken"):
			return Answer("", action=Action.WAKE)
		answer = (picked or {}).get("answer")
		if answer is None or isinstance(answer, Answer):   # dismissed, or a slash command the application took
			return answer
		if offers:   # the offer picked; anything else denies
			return self._grant(prompt, answer.rules if isinstance(answer, Offer) else None)
		return Answer(answer)

	# a one-shot ask grants no rule: its single approval is named after what it does
	_ONE_SHOT = {"stop_runner": "Stop it", "subagent": "Allow this subagent"}

	def _offers(self, prompt):
		"""The approvals of a permission ask, narrowest first, then Deny."""
		offers = approval_choices(self.run.permission_engine, prompt.ptype, prompt.value)
		if not offers:
			offers = [(self._ONE_SHOT.get(prompt.ptype, "Allow once"), [])]
		return [Offer(label, rules) for label, rules in offers] + [Offer(DENY, None)]

	def _poll(self, prompt):
		"""While the user is asked: show what the jobs produce; whether ended jobs may take the turn."""
		self._drain_jobs()
		# A subagent waiting for a permission decision takes the turn too, so the parent answers it instead
		# of blocking until a job happens to end.
		return (prompt.wake and self.run.jobs.ready()) or awaiting_decision(self.run)

	def _drain_jobs(self):
		"""Show what the background jobs produce while the user is asked, not only at the next turn."""
		try:
			for item in (*self.run.jobs.drain(self.run), *request_notes(self.run)):
				self.run.emit(item)
		except Exception as e:  # noqa: BLE001 - draining must never crash the wait and fail the run
			debug(f'draining background jobs while waiting failed: {e}', sub='runner.ai')

	def steers(self):
		return [Steer(text) for text in get_tui().tui_poll_steers()]

	def control(self):
		offer = self._context_offer()
		if offer is not None:   # offered, not asked: the turn goes on, /compact takes it up
			threshold, tokens, usable = offer
			get_tui().tui_note(
				f"Context {threshold}% full ({format_token_count(tokens, compact=True)} of "
				f"{format_token_count(usable, compact=True)} tokens) · /compact summarizes the conversation so far")
		return get_tui().tui_poll_control() or {}

	def interrupted(self, clear=False):
		return get_tui().tui_interrupted(clear)

	def initial_prompt(self):
		picked = get_tui().tui_ask_user("What do you want to do?", [], "stopped")
		return (picked or {}).get("answer") or ""

	def pick_session(self, sessions):
		by_choice = session_choices(sessions, max(40, shutil.get_terminal_size().columns - 4))
		picked = get_tui().tui_ask_user("Resume which session?", list(by_choice), "stopped", solo=True)
		return by_choice.get((picked or {}).get("answer"))

	def load(self, saved=None):
		if saved is not None:  # before its history: no save can drop them
			self.events = read_events(saved["folder"])
		return super().load(saved)

	def save(self):
		if self.run.history.messages:  # none while a resumed session loads: a quit then leaves it as it was
			# A rename typed since the last step is not applied to the run yet: it is saved all the same.
			name = (self._app.tui_pending_control() or {}).get("session_name") if self._app is not None else ""
			save(self.run.history, self.run.workspace, session_id=self.run.session_id, events=self.events,
			     name=name or self.run.session_name)

	def shown(self, item):
		"""Keep the run's notices and finding actions with the session, for its replay: they never reach the model."""
		super().shown(item)
		if isinstance(item, (Info, Warning, Error)) or (isinstance(item, Ai) and item.ai_type in FINDING_ACTIONS):
			self.events.append({"at": len(self.run.history.messages), **item.toDict()})

	def replay(self, saved):
		run = self.run
		messages, shift = shown_history(run.history.messages, run.get_query_engine(), run.session_id, run.encryptor)
		events = [{**e, "at": (e.get("at") or 0) + shift} for e in self.events]
		get_tui().tui_replay_history(messages, decrypt=self.run.encryptor.decrypt, events=events)

	# The status line's verb while the model works: one per turn, so the line stays calm.
	VERBS = ("Thinking", "Hacking the mainframe", "Connecting the dots", "Reading between the lines")
	_verb = ""

	def status(self, text, short=""):
		# The model and the token counts are in the meta bar: the status line keeps a short message.
		if short != "Thinking":
			return maybe_status(short or text)
		# The model is called again after each tool: the verb stays up for the whole turn, the
		# end-of-turn prompt clears it.
		self._verb = self._verb or random.choice(self.VERBS)
		get_tui().tui_set_status(self._verb)
		return nullcontext()

	def report(self):
		run = self.run
		usable = get_context_window(run.model) - output_token_reservation()
		get_tui().tui_set_meta(
			dangerous=run.dangerous, mode=run.mode or "auto", mode_is_auto=run.mode_is_auto,
			ctx_pct=run.history.count_tokens(run.model) / usable * 100 if usable > 0 else None, model=run.model)
		if run.session_name:
			get_tui().tui_set_session_name(run.session_name)

	def say(self, item):
		# Notices already have an item of their own in the conversation; warnings (a retried model call) do not.
		if isinstance(item, Warning):
			self.shown(item)
			item._source = get_tui()._parent_source or "ai"  # a retry before the first item: shown as a line of the run
			get_tui().tui_render(item)


class Remote(Frontend):
	"""A client that reads and writes the store: prompts are docs it answers, its messages are ``steer`` docs."""
	interactive = persistent = True
	poll_interval = 5

	def __init__(self, timeout=600):
		super().__init__()
		self.timeout = timeout
		self._raised = set()   # prompt ids of this run: parked when it ends
		self._read = set()     # steer ids this run read: never served twice, whatever the store says
		self._claim = ""       # the delivery this run took
		self._mode = None      # mode asked for with the last steer or answer

	def initial_prompt(self):
		return None

	def on_session(self, run):
		self.run, self.engine = run, run.get_query_engine()

	def load(self, saved=None):
		return load(self.run.session_id, self.engine, self.run.encryptor, self.run.context.get("celery_id"))

	def claim(self):
		delivery, claim = self.run.context.get("celery_id"), uuid.uuid4().hex
		if delivery and claim_turn(self.engine, self.run.session_id, delivery, claim, self.run.emit):
			self._claim = claim
		return not delivery or bool(self._claim)

	def release(self, completed):
		if self._claim:
			release_turn(
				self.engine, self.run.session_id, self.run.context["celery_id"], self._claim, completed, self.run.emit)

	def save(self):
		"""The store docs are the conversation."""

	def _query(self, **match):
		return {"_type": "ai", "_context.session_id": self.run.session_id, **match}

	def _search(self, **match):
		"""Docs of the session; a store that fails has none this time, and is asked again at the next poll."""
		try:
			return sorted(self.engine.search(self._query(**match)) or [], key=lambda d: d.get("_timestamp") or 0)
		except Exception as e:  # noqa: BLE001
			from secator.query._base import QueryBackendError
			if isinstance(e, QueryBackendError):  # e.g. rejected credentials: say so instead of waiting in silence
				console.print(Warning(message=f'Store poll failed: {e.message}'))
			debug(f'store poll failed: {e}', sub='runner.ai')
			return []

	def _update(self, match, values):
		try:
			self.engine.update(self._query(**match), {"$set": values})
		except Exception as e:  # noqa: BLE001 - the doc keeps its state: a later update or the next run sets it
			debug(f'store update failed: {e}', sub='runner.ai')

	@staticmethod
	def _mode_of(doc):
		"""The mode a steer or an answer asks to switch to, if any."""
		mode = normalize_mode(doc.get("switch_mode")) if isinstance(doc.get("switch_mode"), str) else ""
		return mode if mode == "auto" or mode in MODES else ""

	def _expire(self, kind, **match):
		"""A new prompt replaces the pending ones of its kind (never another kind: both can be waited on)."""
		self._update({"ai_type": kind, "status": "pending", **match}, {"status": "timed_out"})

	def adopt(self, doc):
		if doc.choices:  # without choices a `stop` is a summary: the run waits for a message, not an answer
			self._expire("stopped")
			doc.status = "pending"
			self._raised.add(doc.extra_data["prompt_uuid"])

	def withdraw(self, doc):
		if doc is not None and doc.status == "pending":
			self._expire("stopped", **{"extra_data.prompt_uuid": doc.extra_data["prompt_uuid"]})

	def ask(self, prompt):
		waited = prompt.doc is None or prompt.doc.status == "pending"
		if prompt.doc is None:
			self._expire(prompt.kind)
			self._raised.add(prompt.uuid)
			yield Ai(
				content=prompt.question, ai_type=prompt.kind, status="pending", choices=list(prompt.choices),
				multiple=prompt.multiple, _timestamp=time.time(), extra_data={
					"permission_type": prompt.ptype, "value": prompt.value, "command": prompt.command,
					"choices": list(prompt.choices), "multiple": prompt.multiple, "prompt_uuid": prompt.uuid})
		answer = self._wait(prompt, waited)
		return self._granted(prompt, answer) if prompt.kind == "permission" and answer.action is None else answer

	def _wait(self, prompt, waited):
		"""The one wait loop: an answer to the prompt, a message, or background jobs that ended; else a timeout.

		A prompt that is ``waited`` on stays pending past the timeout (``UserInputTimeout``); after a `stop`
		without choices only a message is waited for, and its absence ends the run (None).
		"""
		answered = {"ai_type": prompt.kind, "status": "answered", "extra_data.prompt_uuid": prompt.uuid}
		elapsed = 0
		while True:
			docs = self._search(**answered) if waited else []
			if docs and docs[-1].get("answer") is not None:
				return Answer(docs[-1]["answer"], mode=self._mode_of(docs[-1]))
			steers = self.steers()
			woken = not steers and ((prompt.wake and self.run.jobs.ready()) or awaiting_decision(self.run))
			if steers or woken:
				if waited:
					self._expire(prompt.kind, **{"extra_data.prompt_uuid": prompt.uuid})
				return Answer("", action=Action.STEERS if steers else Action.WAKE, steers=tuple(steers))
			if elapsed >= self.timeout:
				break
			pause(self.poll_interval, self.run.aborted)
			# Nobody is idle while background jobs run: the timeout counts from the end of the last one.
			elapsed = 0 if self.run.jobs.running() else elapsed + self.poll_interval
		if waited:
			raise UserInputTimeout(f"No answer for {prompt.kind} prompt after {self.timeout}s; worker exiting")
		return None

	def steers(self):
		steers = []
		for doc in self._search(ai_type="steer", status="pending"):
			text = doc.get("content") or doc.get("answer")
			if doc.get("_uuid") and text and doc["_uuid"] not in self._read:  # without an id it is never marked as read
				self._mode = self._mode_of(doc) or self._mode
				steers.append(Steer(text, doc["_uuid"]))
		return steers

	def consume(self, steer, message=None):
		self._read.add(steer.uuid)
		values = {"status": "consumed", "extra_data.consumed_at": time.time()}
		self._update({"ai_type": "steer", "_uuid": steer.uuid}, {**values, **({"message": message} if message else {})})

	def control(self):
		mode, self._mode = self._mode, None
		return {"mode": mode} if mode else {}

	def park(self):
		"""Stamp this run's prompts that are still pending: answerable, but no run is waiting."""
		for prompt_uuid in sorted(self._raised):  # one update per prompt: some drivers update one doc per call
			self._update({"status": "pending", "extra_data.prompt_uuid": prompt_uuid}, {"extra_data.run_ended": True})


def _format_token_breakdown(token_count, ctx_window, by_role):
	"""``(tokens, context window, per-role tokens)`` as rich markup."""
	roles = ' | '.join(
		f'[orange4]{role}[/]:{format_token_count(by_role[role], compact=True)}'
		for role in ('system', 'user', 'assistant', 'tool') if role in by_role)
	token_str = format_token_count(token_count, icon='arrow_up', compact=True)
	return token_str, format_token_count(ctx_window, compact=True), roles


def format_llm_status(token_count, ctx_window, by_role, model=None, fallback=False):
	"""The spinner line shown during a model call: a message, the model (tagged on the fallback) and the token counts."""
	token_str, ctx_str, role_str = _format_token_breakdown(token_count, ctx_window, by_role)
	name = (escape(model.rsplit('/', 1)[-1] or model) + (" (fallback)" if fallback else "")) if model else ""
	model_str = f"{name} • " if model else ""
	return (
		f"[bold orange3]{random.choice(LLM_SPINNER_MESSAGES)}[/]"
		f" [gray42] • {model_str}{token_str}/[dim red]{ctx_str}[/] ({role_str})[/]"
	)


def create_frontend(kind, timeout=600):
	"""The front end of a run: ``local``, ``tui``, ``remote``; any other kind has nobody to talk to."""
	return Remote(timeout) if kind == "remote" else {"local": Cli, "tui": Tui}.get(kind, Frontend)()


def prompt_user(history, max_iterations=10, choices=None, mode="chat", *, model):
	"""The end-of-turn menu of the terminal: ``{"answer", "extra_iters", "switch_mode"}``, ``{"compact"}`` or None."""
	if IN_WORKER:
		return None
	from secator.rich import InteractiveMenu
	choices = list(choices or [])
	by_role = history.count_tokens_by_role(model)
	window = get_context_window(model)
	token_str, ctx_str, role_str = _format_token_breakdown(by_role['total'], window, by_role)
	title = f"What's next? [gray42]• {token_str}/[dim red]{ctx_str}[/] ({role_str})[/]"
	options = [{"label": choice, "input": True, "action": "choice", "selectable": True} for choice in choices]
	if len(choices) >= 2:
		options.append({"label": "All of the above", "input": True, "action": "all_choices"})
	options += [
		{"label": f"Continue to {mode}", "input": True, "action": "continue"},
		{"label": "Summarize", "input": True, "action": "summarize", "default": "Summarize all findings so far"}]
	used = by_role["total"] / (window - output_token_reservation()) * 100 if window > output_token_reservation() else 0
	if used >= 25:
		options.append({"label": f"Compact context ({used:.0f}% full)", "action": "compact"})
	options.append({"label": "Exit", "action": "exit"})
	try:
		picked = InteractiveMenu(title, options).show()
	except (KeyboardInterrupt, EOFError):
		return None
	if picked is None:
		return None
	index, value = picked
	action = "all_choices" if isinstance(index, list) else options[index].get("action")
	selected = [options[i]["label"] for i in index if options[i].get("selectable")] if isinstance(index, list) \
		else choices
	if action == "all_choices" and selected:
		numbered = ', '.join(f"{i}) {c}" for i, c in enumerate(selected, 1))
		more = f". Additional instructions: {value}" if value else ""
		return {"answer": f"Do all of the following: {numbered}{more}", "extra_iters": max_iterations}
	if action == "continue":
		return {"answer": value or format_continue(0, max_iterations), "extra_iters": max_iterations}
	if action == "summarize":
		return {"answer": value or "Summarize all findings so far and provide a final report.", "extra_iters": 1,
		        "switch_mode": "chat"}
	if action == "choice":
		label = options[index]["label"]
		return {"answer": f"{label}: {value}" if value else label, "extra_iters": 1}
	if action == "compact":
		return {"compact": True}
	return None
