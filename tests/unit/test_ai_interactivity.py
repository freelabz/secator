"""Front ends of the ai task: what each one yields and returns for a prompt, and what it hears from its user."""
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytest.importorskip("litellm")

from secator.ai.agent import Agent, Budget, Run, State  # noqa: E402
from secator.ai.guardrails import PermissionEngine, Rule  # noqa: E402
from secator.ai.history import output_token_reservation, STEER_PREFIX, ChatHistory  # noqa: E402
from secator.ai import interactivity  # noqa: E402
from secator.ai.commands import Action  # noqa: E402
from secator.ai.interactivity import (  # noqa: E402
	DISMISS_ANSWER, Aborted, Answer, Cli, Frontend, Prompt, Remote, Steer, Tui, UserInputTimeout, approve,
	create_frontend, pause)
from secator.output_types import Ai, Error, Info, Warning  # noqa: E402
from secator.rich import set_tui  # noqa: E402

MODEL = "gpt-4o-mini"
SESSION = "s1"
ANSWERS = ["allow", "allow_all", "deny"]


def drive(gen, store=None):
	"""Run a generator to its end: ``(items, return value)``. Items are stored like a runner stores them."""
	items = []
	try:
		while True:
			item = next(gen)
			items.append(item)
			if store is not None:
				store.add(item.ai_type, item.status, content=item.content, extra_data=dict(item.extra_data))
	except StopIteration as stop:
		return items, stop.value


def _get(doc, key):
	for part in key.split("."):
		doc = doc.get(part) if isinstance(doc, dict) else None
	return doc


def _set(doc, key, value):
	*parents, last = key.split(".")
	for part in parents:
		doc = doc.setdefault(part, {})
	doc[last] = value


class Store:
	"""The docs of a workspace, with the two calls a front end makes and what a client does to them."""

	def __init__(self):
		self.docs, self.searches, self.updates, self.error = [], [], [], None

	def search(self, query, limit=None, include_internal=False):
		self.searches.append(dict(query))
		if self.error:
			raise self.error
		return [doc for doc in self.docs if all(_get(doc, key) == value for key, value in query.items())]

	def update(self, query, update):
		self.updates.append((dict(query), update))
		if self.error:
			raise self.error
		for doc in [doc for doc in self.docs if all(_get(doc, key) == value for key, value in query.items())]:
			for key, value in update["$set"].items():
				_set(doc, key, value)

	def add(self, ai_type, status, session=SESSION, **fields):
		doc = {"_type": "ai", "ai_type": ai_type, "status": status, "_context": {"session_id": session},
		       "_timestamp": len(self.docs), "_uuid": f"doc-{len(self.docs)}", "extra_data": {}, **fields}
		self.docs.append(doc)
		return doc

	def answer(self, prompt_uuid, text, **fields):
		"""A client answers a prompt."""
		doc = next(d for d in self.docs if d["extra_data"].get("prompt_uuid") == prompt_uuid)
		doc.update(status="answered", answer=text, **fields)

	def status(self, ai_type):
		return [doc["status"] for doc in self.docs if doc["ai_type"] == ai_type]


class FakeTui:
	"""The application behind the ``Tui`` front end: scripted input, recorded calls."""

	def __init__(self):
		self.calls, self.answers, self.steers, self.control, self.model_source = [], [], [], None, None
		self.rendered, self._parent_source = [], "ai"

	def set_findings_source(self, workspace_id, context, session_id):
		self.calls.append(("findings_source", workspace_id, context, session_id))

	def tui_set_model_source(self, source):
		self.model_source = source

	def tui_set_saver(self, save):
		self.save = save

	def tui_set_usage_source(self, source):
		self.usage_source = source

	def tui_set_exporter(self, exporter):
		self.exporter = exporter

	def tui_note(self, text):
		self.calls.append(("note", text))

	def tui_set_decrypt(self, decrypt, session_id=None):
		self.decrypt = decrypt

	def tui_ask_user(self, question, choices, prompt_type="stopped", multiple=False, command="", poll=None, **context):
		self.calls.append(("ask", question, [str(choice) for choice in choices], prompt_type, multiple, command, context))
		if poll is not None:  # the user takes a while to answer
			poll()
		answer = self.answers.pop(0)
		if answer and "pick" in answer:   # the application answers an approval with the choice at that position
			return {"answer": choices[answer["pick"]]}
		return answer

	def tui_render(self, item):
		self.rendered.append(item)

	def tui_poll_steers(self):
		steers, self.steers = self.steers, []
		return steers

	def tui_poll_control(self):
		control, self.control = self.control, None
		return control

	def tui_pending_control(self):
		return dict(self.control or {})

	def tui_replay_history(self, messages, decrypt=None, events=()):
		self.calls.append(("replay", messages, decrypt, events))

	def tui_set_meta(self, **meta):
		self.calls.append(("meta", meta))

	def tui_set_session_name(self, name):
		self.calls.append(("session_name", name))


class Menu:
	"""Stands in for a terminal menu: records what it is shown and returns the scripted pick."""
	shown, picks = [], []

	def __init__(self, title, options, description=None):
		Menu.shown.append((title, [option["label"] for option in options], description))

	def show(self):
		return Menu.picks.pop(0)


@pytest.fixture
def menu():
	Menu.shown, Menu.picks = [], []
	with patch("secator.rich.InteractiveMenu", Menu):
		yield Menu


@pytest.fixture
def tui():
	app = FakeTui()
	set_tui(app)
	yield app
	set_tui(None)


@pytest.fixture
def waits():
	"""The pauses of a waiting front end: none is slept, each one runs the next step of the scripted client."""
	class Waits(list):
		steps = []

		def __call__(self, seconds, aborted):
			self.append(seconds)
			if self.steps:
				self.steps.pop(0)()

	recorded = Waits()
	with patch("secator.ai.interactivity.pause", recorded):
		yield recorded


def engine(**config):
	return PermissionEngine(config, targets=["scanme.example.com"], workspace="/tmp/ws")


def make_run(frontend, store=None, **fields):
	"""A run bound to ``frontend``, on ``store``."""
	fields.setdefault("permission_engine", engine())
	run = Run(
		targets=["scanme.example.com"], model=MODEL, backend=frontend, session_id=SESSION,
		context={"session_id": SESSION, "workspace_id": "ws1"}, emit=lambda item: None,
		relocate=lambda folder: None, _query_engine=store, **fields)
	frontend.on_session(run)
	return run


def remote(timeout=10, **fields):
	"""``(front end, store)`` of a run a client follows through the store."""
	frontend, store = Remote(timeout=timeout), Store()
	make_run(frontend, store, **fields)
	return frontend, store


def usable_window(tokens):
	"""A context window that leaves ``tokens`` tokens once the room of the reply is taken off."""
	return patch("secator.ai.interactivity.get_context_window", return_value=output_token_reservation() + tokens)


def history_of(tokens):
	"""A history counting ``tokens`` tokens for the run's model."""
	return ChatHistory(messages=[{"role": "user", "content": "x", "_token_count": tokens, "_token_model": MODEL}])


# --- the protocol of every front end -------------------------------------------------------------------------

@pytest.mark.parametrize("kind, cls, interactive, persistent, local, owns_display", [
	("auto", Frontend, False, False, False, False),
	("unknown", Frontend, False, False, False, False),
	("local", Cli, True, False, True, False),
	("tui", Tui, True, False, True, True),
	("remote", Remote, True, True, False, False),
])
def test_create_frontend(kind, cls, interactive, persistent, local, owns_display):
	frontend = create_frontend(kind, timeout=60)
	assert type(frontend) is cls
	assert (frontend.interactive, frontend.persistent, frontend.local, frontend.owns_display) == (
		interactive, persistent, local, owns_display)


def test_create_frontend_gives_the_remote_its_timeout():
	assert (create_frontend("remote", timeout=60).timeout, create_frontend("remote").timeout) == (60, 600)


@pytest.mark.parametrize("cls, choices", [(Frontend, False), (Cli, True), (Tui, True), (Remote, True)])
def test_extra_tools_is_the_stop_tool(cls, choices):
	"""It offers choices only when someone can pick one."""
	schema, = cls().extra_tools()
	assert schema["function"]["name"] == "stop"
	assert ("choices" in schema["function"]["parameters"]["properties"]) is choices


@pytest.mark.parametrize("prompt", [
	Prompt("stopped", "What next?", ["A", "B"]),
	Prompt("permission", "Shell `nmap` requires approval", ANSWERS, ptype="shell", value="nmap"),
])
def test_auto_asks_nobody(prompt):
	frontend = Frontend()
	run = make_run(frontend)
	assert drive(frontend.ask(prompt)) == ([], None)
	assert run.permission_engine.runtime_allow == []
	assert (frontend.steers(), frontend.control()) == ([], {})
	item = Ai(content="done", ai_type="stopped")
	for nothing in (frontend.consume(Steer("x", "u1")), frontend.adopt(item), frontend.withdraw(item), frontend.park()):
		assert nothing is None
	assert item.status != "pending"


@pytest.mark.parametrize("in_worker, expected", [(False, "scan the web server"), (True, None)])
def test_initial_prompt_is_asked_on_the_terminal_only(in_worker, expected):
	shown = []

	class FullScreenPrompt:
		def __init__(self, title, placeholder):
			shown.append(title)

		def show(self):
			return "scan the web server"

	frontend = Frontend()
	make_run(frontend)
	with patch("secator.rich.FullScreenPrompt", FullScreenPrompt), patch.object(interactivity, "IN_WORKER", in_worker):
		assert frontend.initial_prompt() == expected
	assert shown == ([] if in_worker else ["What do you want to do? (scanme.example.com)"])


def test_say_prints_a_notice_except_where_the_front_end_draws(tui):
	notice, info = Warning(message="heads up"), Info(message="switched mode")
	frontend = Tui()
	make_run(frontend)
	with patch.object(interactivity.console, "print") as printed:
		frontend.say(notice)
		frontend.say(info)  # notices that have an item of their own in the conversation are not drawn twice
		assert printed.call_count == 0
		Cli().say(notice)
	printed.assert_called_once_with(notice)
	assert tui.rendered == [notice] and notice._source == "ai"  # a line of the run itself


# --- pause and approve ---------------------------------------------------------------------------------------

class Clock:
	"""A clock that only moves when it is slept on."""

	def __init__(self):
		self.now, self.sleeps = 100.0, []

	def monotonic(self):
		return self.now

	def sleep(self, seconds):
		self.sleeps.append(round(seconds, 3))
		self.now += seconds


@pytest.mark.parametrize("seconds, sleeps", [(0, []), (0.5, [0.5]), (2.5, [1, 1, 0.5])])
def test_pause_sleeps_one_second_at_a_time(seconds, sleeps):
	clock = Clock()
	with patch.object(interactivity, "time", clock):
		pause(seconds, lambda: False)
	assert clock.sleeps == sleeps


@pytest.mark.parametrize("revoked_after, sleeps", [(0, []), (2, [1, 1])])
def test_pause_ends_with_aborted_when_the_run_is_revoked(revoked_after, sleeps):
	clock = Clock()
	with patch.object(interactivity, "time", clock), pytest.raises(Aborted):
		pause(10, lambda: len(clock.sleeps) >= revoked_after)
	assert clock.sleeps == sleeps


def test_aborted_is_not_an_exception():
	"""A tool or a model call that catches ``Exception`` does not turn a revoked run into a result."""
	assert not issubclass(Aborted, Exception)


def _decisions(permission_engine, *commands):
	return [permission_engine.check_action({"action": "shell", "command": command}).decision for command in commands]


# Not a code host: those are always allowed, and would never be asked for.
SAME_URL = "git clone https://poc-host.example/o/r"
SAME_HOST = "git clone https://poc-host.example/x/y"
OTHER_HOST = "git clone https://other-host.example/x/y"


@pytest.mark.parametrize("broad, decisions", [
	(False, ["allow", "ask", "ask"]),    # this value
	(True, ["allow", "allow", "ask"]),   # what contains it: the host
])
@pytest.mark.shell_parser
def test_approve_a_target(broad, decisions):
	permission_engine = engine(allow=["shell(git)", "write(*)"], deny=[], ask=[])
	assert _decisions(permission_engine, SAME_URL) == ["ask"]
	approve(permission_engine, "target", "https://poc-host.example/o/r", broad=broad)
	assert _decisions(permission_engine, SAME_URL, SAME_HOST, OTHER_HOST) == decisions


@pytest.mark.parametrize("broad, rules, name_allowed", [
	(False, [], False),                  # this command line only: the next `nmap` is asked for again
	(True, [("shell", "nmap")], True),   # every `nmap`
])
def test_approve_a_shell_command(broad, rules, name_allowed):
	permission_engine = PermissionEngine(config={})
	approve(permission_engine, "shell", " nmap -sV ", broad=broad)
	assert [(rule.ptype, rule.pattern) for rule in permission_engine.runtime_allow] == rules
	assert permission_engine.approved_shell_commands == {"nmap -sV"}
	assert (permission_engine.check_value("shell", "nmap").decision == "allow") is name_allowed


# --- Cli -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("picked, answer", [
	(None, None),
	({"answer": "do x", "extra_iters": 1}, Answer("do x")),
	({"answer": "go on", "extra_iters": 10}, Answer("go on", extend=10)),
	({"answer": "sum up", "extra_iters": 1, "switch_mode": "chat"}, Answer("sum up", mode="chat")),
	({"answer": "do x", "extra_iters": 1, "switch_mode": None}, Answer("do x")),
	({"compact": True}, Answer("", action=Action.COMPACT)),
])
def test_cli_stopped_prompt_is_the_end_of_turn_menu(picked, answer):
	frontend = Cli()
	run = make_run(frontend, budget=Budget(7), mode="scan")
	with patch("secator.ai.interactivity.prompt_user", return_value=picked) as prompt_user:
		assert drive(frontend.ask(Prompt("stopped", "What next?", ["A", "B"]))) == ([], answer)  # no doc: nothing to store
	prompt_user.assert_called_once_with(run.history, max_iterations=7, choices=["A", "B"], mode="scan", model=MODEL)


@pytest.mark.parametrize("ptype, labels", [
	("stop_runner", ["Stop it", "Deny (keep it running)"]),
	("subagent", ["Allow for this subagent", "Deny (don't spawn it)"]),
])
@pytest.mark.parametrize("pick, answer", [((0, ""), "allow"), ((1, ""), "deny"), (None, "deny")])
def test_cli_one_shot_permission_is_a_yes_or_no(menu, ptype, labels, pick, answer):
	frontend = Cli()
	run = make_run(frontend)
	menu.picks = [pick]
	prompt = Prompt("permission", "Really?", ANSWERS, ptype=ptype, value="t1", command="the call")
	assert drive(frontend.ask(prompt)) == ([], Answer(answer))
	assert menu.shown == [("Really?", labels, "the call")]
	assert run.permission_engine.runtime_allow == []  # nothing to grant: the answer is for this call


@pytest.mark.parametrize("ptype, value, rules, verdict", [
	("target", "x", [Rule("target", "x")], "allow"),
	("target", "x", None, "deny"),
	("shell", "nmap -sV", [], "allow"),   # this command only: approved as a whole, no rule
])
def test_cli_permission_is_the_approval_menu(ptype, value, rules, verdict):
	frontend = Cli()
	run = make_run(frontend, permission_engine=PermissionEngine(config={}))
	prompt = Prompt("permission", "Requires approval", ANSWERS, ptype=ptype, value=value, command="the call")
	with patch("secator.ai.interactivity.permission_menu", return_value=rules) as permission_menu:
		assert drive(frontend.ask(prompt)) == ([], Answer(verdict))
	permission_menu.assert_called_once_with(
		run.permission_engine, ptype, value, question="Requires approval", command="the call")
	assert run.permission_engine.runtime_allow == (rules or [])
	assert run.permission_engine.approved_shell_commands == ({value} if ptype == "shell" else set())


# The usable window is 1000 tokens: a history of n * 10 tokens fills n percent of it.
@pytest.mark.parametrize("fills, picks, controls, titles", [
	([40], [], [{}], []),
	([50], [(0, "")], [{}], ["Context window 50% full (500/1000 tokens)."]),
	([50], [(1, "")], [{"compact": True}], ["Context window 50% full (500/1000 tokens)."]),
	([50], [None], [{}], ["Context window 50% full (500/1000 tokens)."]),
	# each threshold is offered once
	([50, 60, 74], [(0, "")], [{}, {}, {}], ["Context window 50% full (500/1000 tokens)."]),
	([50, 75], [(0, ""), (1, "")], [{}, {"compact": True}], [
		"Context window 50% full (500/1000 tokens).", "Context window 75% full (750/1000 tokens)."]),
	# a history that jumps past both is warned about twice, at the lower one first
	([80, 80, 80], [(0, ""), (0, "")], [{}, {}, {}], [
		"Context window 50% full (800/1000 tokens).", "Context window 75% full (800/1000 tokens)."]),
])
def test_cli_context_warning_menu(menu, fills, picks, controls, titles):
	frontend = Cli()
	run = make_run(frontend)
	menu.picks = list(picks)
	with usable_window(1000):
		for fill, control in zip(fills, controls):
			run.history = history_of(fill * 10)
			assert frontend.control() == control
	assert menu.shown == [(title, ["Continue", "Compact"], None) for title in titles]


@pytest.mark.parametrize("fields, window", [
	({"context_warnings": False}, 1000),   # switched off
	({}, 0),                               # a window smaller than what is kept for the reply
])
def test_cli_context_warning_is_not_shown(menu, fields, window):
	frontend = Cli()
	make_run(frontend, history=history_of(900), **fields)
	with usable_window(window):
		assert frontend.control() == {}
	assert menu.shown == []


# --- Tui -------------------------------------------------------------------------------------------------------

def test_tui_on_session_gives_the_application_its_sources(tui):
	from secator.ai.encryption import SensitiveDataEncryptor
	frontend = Tui()
	history = ChatHistory(messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}])
	run = make_run(frontend, history=history, encryptor=SensitiveDataEncryptor(), workspace_name="acme-demo")
	assert tui.calls == [("findings_source", "ws1", run.context, SESSION), ("meta", {"workspace": "acme-demo"})]
	view = tui.model_source()
	assert view == {"messages": history.messages, "encrypted": True}
	view["messages"][1]["content"] = "edited by the display"
	view["messages"].append({"role": "user", "content": "added by the display"})
	assert history.messages == [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]


@pytest.mark.parametrize("picked, answer", [
	({"answer": "A"}, Answer("A")),
	({"answer": DISMISS_ANSWER}, Answer(DISMISS_ANSWER)),
	({"answer": None}, None),
	(None, None),
])
def test_tui_stopped_prompt(tui, picked, answer):
	frontend = Tui()
	make_run(frontend)
	tui.answers = [picked]
	prompt = Prompt("stopped", "What next?", ["A", "B"], multiple=True, solo=True)
	assert drive(frontend.ask(prompt)) == ([], answer)
	assert tui.calls[-1] == (
		"ask", "What next?", ["A", "B"], "stopped", True, "", {"solo": True, "ask_type": "", "commands": True})


@pytest.mark.parametrize("action", list(Action))
def test_tui_command_answer_is_passed_on(tui, action):
	"""A slash command the application took answers the end-of-turn prompt as a typed request, never as text."""
	frontend = Tui()
	make_run(frontend)
	tui.answers = [{"answer": Answer("", action=action)}]
	assert drive(frontend.ask(Prompt("stopped", "What next?"))) == ([], Answer("", action=action))


def test_tui_typed_command_text_is_a_message(tui):
	"""Text that reaches the front end is a message: the application handles the commands it knows."""
	frontend = Tui()
	make_run(frontend)
	tui.answers = [{"answer": "/compact please"}]
	assert drive(frontend.ask(Prompt("stopped", "What next?"))) == ([], Answer("/compact please"))


SHELL_OFFERS = ["Allow this command", "Allow all 'nmap' commands", "Deny"]


@pytest.mark.parametrize("picked, answer, rules, name_allowed", [   # the TUI answers with the offer picked
	({"pick": 0}, "allow", [], False),
	({"pick": 1}, "allow", [("shell", "nmap")], True),
	({"pick": 2}, "deny", [], False),
	({"answer": "1"}, "deny", [], False),   # not an offer
	({"answer": "Allow this command"}, "deny", [], False),   # a label is not an answer: two can read alike
])
def test_tui_permission_prompt_offers_the_rules_it_grants(tui, picked, answer, rules, name_allowed):
	"""The TUI is offered the approvals the terminal menu shows, narrowest first, each named after its rule."""
	frontend = Tui()
	run = make_run(frontend, permission_engine=PermissionEngine(config={}))
	tui.answers = [picked]
	prompt = Prompt("permission", "Shell `nmap -sV` requires approval", ANSWERS, ptype="shell", value="nmap -sV")
	assert drive(frontend.ask(prompt)) == ([], Answer(answer))
	# the value stands in for the call when the prompt names none
	assert tui.calls[-1] == (
		"ask", prompt.question, SHELL_OFFERS, "permission", False, "nmap -sV",
		{"solo": False, "ask_type": "shell", "commands": False})
	assert [(rule.ptype, rule.pattern) for rule in run.permission_engine.runtime_allow] == rules
	assert run.permission_engine.approved_shell_commands == ({"nmap -sV"} if answer == "allow" else set())
	assert (run.permission_engine.check_value("shell", "nmap").decision == "allow") is name_allowed


@pytest.mark.parametrize("ptype, offers", [
	("subagent", ["Allow this subagent", "Deny"]),     # one-shot: no "always", no rule
	("stop_runner", ["Stop it", "Deny"]),
	("target", ["Allow example.com:8443 only", "Allow example.com (any port)", "Deny"]),
])
def test_tui_permission_offers_by_kind(tui, ptype, offers):
	frontend = Tui()
	make_run(frontend, permission_engine=PermissionEngine(config={}))
	tui.answers = [{"pick": 0}]
	value = "example.com:8443" if ptype == "target" else "x"
	assert drive(frontend.ask(Prompt("permission", "?", ANSWERS, ptype=ptype, value=value))) == ([], Answer("allow"))
	assert tui.calls[-1][2] == offers


def test_tui_end_of_turn_prompt_shows_background_job_items_while_it_waits(tui):
	frontend, emitted, card = Tui(), [], Ai(content="nmap", ai_type="task")
	run = make_run(frontend)
	run.emit, run.jobs = emitted.append, SimpleNamespace(drain=lambda ctx: iter([card]))
	tui.answers = [{"answer": "go on"}, {"answer": "allow"}]
	assert drive(frontend.ask(Prompt("stopped", "What next?")))[1] == Answer("go on")
	assert emitted == [card]  # stored and shown before the user answered
	drive(frontend.ask(Prompt("permission", "Allow?", ANSWERS, ptype="shell", value="id")))
	assert emitted == [card]  # an approval is asked from inside a batch: the jobs are left to the next turn


def test_tui_permission_prompt_dismissed_is_no_answer(tui):
	frontend = Tui()
	run = make_run(frontend, permission_engine=PermissionEngine(config={}))
	tui.answers = [None]
	prompt = Prompt("permission", "Allow?", ANSWERS, ptype="shell", value="nmap", command="run_shell nmap")
	assert drive(frontend.ask(prompt)) == ([], None)
	assert tui.calls[-1][5] == "run_shell nmap"
	assert run.permission_engine.approved_shell_commands == set()


def test_tui_steers_and_control_are_polled_from_the_application(tui):
	frontend = Tui()
	make_run(frontend)
	tui.steers, tui.control = ["focus on the API", "skip port 80"], {"mode": "exploit", "dangerous": True}
	assert frontend.steers() == [Steer("focus on the API"), Steer("skip port 80")]
	assert frontend.control() == {"mode": "exploit", "dangerous": True}
	assert (frontend.steers(), frontend.control()) == ([], {})


@pytest.mark.parametrize("picked, prompt", [({"answer": "scan it"}, "scan it"), ({"answer": None}, ""), (None, "")])
def test_tui_initial_prompt(tui, picked, prompt):
	frontend = Tui()
	make_run(frontend)
	tui.answers = [picked]
	assert frontend.initial_prompt() == prompt
	assert tui.calls[-1] == ("ask", "What do you want to do?", [], "stopped", False, "", {})


def test_tui_pick_session_is_a_list_shown_without_the_conversation(tui):
	sessions = [
		{"name": name, "prompt": prompt, "mtime": 0, "targets": ["example.com"], "folder": "/r/ws/tasks/1"}
		for name, prompt in (("first", "first"), ("second", "second"))]
	frontend = Tui()
	make_run(frontend)
	tui.answers = [None]
	assert frontend.pick_session(sessions) is None
	_, question, choices, kind, _, _, context = tui.calls[-1]
	assert (question, kind, context, len(choices)) == ("Resume which session?", "stopped", {"solo": True}, 2)
	tui.answers = [{"answer": choices[1]}]
	assert frontend.pick_session(sessions) is sessions[1]


def test_tui_replay_shows_the_history_of_the_run_with_its_notices(tui, tmp_path):
	frontend = Tui()
	run = make_run(frontend, history=history_of(10), workspace=str(tmp_path))
	frontend.shown(Warning(message="LLM call failed (attempt 1/3)"))
	frontend.save()
	resumed = Tui()  # the run that resumes it: the notices are read with the session, before its history
	make_run(resumed, history=ChatHistory(), workspace=str(tmp_path / "new"))
	saved = {"name": "saved", "folder": str(tmp_path)}
	with patch.object(interactivity, "load", return_value=interactivity.Session()):
		resumed.load(saved)
	resumed.save()  # quitting while it loads: nothing to save, the saved session stays
	assert not (tmp_path / "new").exists()
	resumed.run.history = run.history
	resumed.replay(saved)
	assert tui.calls[-1] == ("replay", run.history.messages, resumed.run.encryptor.decrypt, resumed.events)
	assert [(e["at"], e["_type"], e["message"]) for e in resumed.events] == [
		(1, "warning", "LLM call failed (attempt 1/3)")]


def test_tui_replay_shows_the_turns_a_summary_stands_for(tui):
	"""The model resumes from the summary; the user sees the stored turns it stands for before it."""
	store, summary = Store(), "Summary of previous iterations:\n\nscanned"
	for ai_type, message in (("prompt", {"role": "user", "content": "scan example.com"}),
	                         ("response", {"role": "assistant", "content": "port 80 is open"}),
	                         ("prompt", {"role": "user", "content": "and 192.0.2.1?"}),
	                         ("chat_compacted", {"role": "user", "content": summary})):
		store.add(ai_type, "", message=message, extra_data={"kept_from": 0} if ai_type == "chat_compacted" else {})
	frontend = Tui()
	history = ChatHistory(messages=[
		{"role": "system", "content": "sys"}, {"role": "user", "content": "scan example.com"},
		{"role": "user", "content": summary}, {"role": "user", "content": "go on"}])
	make_run(frontend, store, history=history)
	frontend.events = [{"at": 3, "_type": "info", "message": "Using model: x"}]
	frontend.replay({"name": "saved"})
	_, messages, _, events = tui.calls[-1]
	assert [m["content"] for m in messages] == [
		"scan example.com", "port 80 is open", "and 192.0.2.1?", summary, "go on"]
	assert [e["at"] for e in events] == [4]   # still before "go on"


def test_tui_saves_a_rename_the_run_has_not_taken_yet(tui, tmp_path):
	"""A rename typed at the prompt is applied at the next step: a quit before it still keeps it."""
	frontend = Tui()
	make_run(frontend, history=history_of(10), workspace=str(tmp_path), session_name="hello")
	tui.control = {"session_name": "Acme recon"}
	tui.save()
	assert json.loads((tmp_path / "session.json").read_text()) == {"session_id": SESSION, "name": "Acme recon"}
	tui.control = None
	tui.save()
	assert json.loads((tmp_path / "session.json").read_text())["name"] == "hello"


def test_tui_keeps_the_runs_notices_out_of_the_history(tui, tmp_path):
	"""Notices are saved next to the history, at the number of messages before them; the model never gets them.
	A compaction summarises the turns they were shown among: they go with them."""
	frontend = Tui()
	run = make_run(frontend, history=history_of(10), workspace=str(tmp_path))
	messages = list(run.history.messages)
	frontend.say(Warning(message="retrying"))
	run.history.messages.append({"role": "assistant", "content": "done"})
	frontend.shown(Error(message="boom"))
	frontend.shown(Info(message="Using model: x"))
	frontend.shown(Ai(content="reply", ai_type="response"))  # in the history already
	assert [(e["at"], e["_type"]) for e in frontend.events] == [(1, "warning"), (2, "error"), (2, "info")]
	assert tui.rendered[-1].message == "retrying"
	tui.save()  # the application saves once more when the user quits
	assert json.loads((tmp_path / "events.json").read_text()) == frontend.events
	assert json.loads((tmp_path / "history.json").read_text()) == [*messages, {"role": "assistant", "content": "done"}]
	frontend.shown(Ai(content="compacted", ai_type="chat_compacted"))
	assert frontend.events == []


def test_tui_keeps_the_finding_actions_for_the_replay(tui, tmp_path):
	"""A finding action is saved with its call id: the replay shows it as its row, the model never gets it."""
	frontend = Tui()
	make_run(frontend, history=history_of(10), workspace=str(tmp_path))
	frontend.shown(Ai(content="Marked", ai_type="mark_vuln_fixed", extra_data={"status": "FIXED"},
	                  _context={"tool_call_id": "c1"}))
	frontend.shown(Ai(content="Note added", ai_type="add_note"))
	(event,) = frontend.events
	assert (event["ai_type"], event["extra_data"]["status"], event["_context"]["tool_call_id"]) == (
		"mark_vuln_fixed", "FIXED", "c1")


def test_compaction_clears_the_saved_notices_on_every_frontend(tmp_path):
	"""A headless run does not keep notices, but a compaction it does still drops the ones saved with the session."""
	(tmp_path / "events.json").write_text(json.dumps([{"at": 1, "_type": "warning", "message": "old"}]))
	frontend = Frontend()
	make_run(frontend, history=history_of(10), workspace=str(tmp_path))
	frontend.shown(Warning(message="not kept"))
	frontend.save()
	assert json.loads((tmp_path / "events.json").read_text())[0]["message"] == "old"
	frontend.shown(Ai(content="compacted", ai_type="chat_compacted"))
	frontend.save()
	assert json.loads((tmp_path / "events.json").read_text()) == []


def test_saves_are_serialised(tmp_path):
	"""The run's thread and a quit save the same files: each save is whole, so the last one holds the latest state."""
	from secator.ai import session
	held = []
	write = session._atomic_write_json

	def spy(path, obj):
		held.append(session._SAVE_LOCK.locked())
		write(path, obj)
	with patch.object(session, "_atomic_write_json", spy):
		session.save(history_of(10), str(tmp_path), session_id=SESSION, events=[])
	assert held and all(held)


@pytest.mark.parametrize("fields, window, meta, named", [
	({"mode": "scan", "mode_is_auto": False, "dangerous": True, "session_name": "recon"}, 1000,
	 {"dangerous": True, "mode": "scan", "mode_is_auto": False, "ctx_pct": 25.0, "model": MODEL}, ["recon"]),
	({"mode": "", "mode_is_auto": True}, 0,
	 {"dangerous": False, "mode": "auto", "mode_is_auto": True, "ctx_pct": None, "model": MODEL}, []),
])
def test_tui_report_shows_where_the_run_stands(tui, fields, window, meta, named):
	frontend = Tui()
	make_run(frontend, history=history_of(250), **fields)
	del tui.calls[:]
	with usable_window(window):
		frontend.report()
	assert tui.calls == [("meta", meta)] + [("session_name", name) for name in named]


# --- Remote: prompts -------------------------------------------------------------------------------------------

def test_remote_initial_prompt_is_never_asked():
	assert Remote().initial_prompt() is None


@pytest.mark.parametrize("prompt, extra", [
	(Prompt("stopped", "Here is my summary."),
	 {"permission_type": "", "value": "", "command": "", "choices": [], "multiple": False}),
	(Prompt("stopped", "What next?", ["A", "B"], multiple=True),
	 {"permission_type": "", "value": "", "command": "", "choices": ["A", "B"], "multiple": True}),
	(Prompt("permission", "Shell `nmap` requires approval", ANSWERS, ptype="shell", value="nmap",
	        command="nmap -p 80 a.io"),
	 {"permission_type": "shell", "value": "nmap", "command": "nmap -p 80 a.io", "choices": ANSWERS, "multiple": False}),
])
def test_remote_ask_yields_a_pending_prompt_and_waits_on_its_id(waits, prompt, extra):
	frontend, store = remote()
	waits.steps = [lambda: store.answer(prompt.uuid, "deny")]
	(item,), answer = drive(frontend.ask(prompt), store)
	assert answer == Answer("deny")
	assert (item.ai_type, item.status, item.content) == (prompt.kind, "pending", prompt.question)
	assert (item.choices, item.multiple) == (prompt.choices, prompt.multiple)
	assert item.extra_data == {**extra, "prompt_uuid": prompt.uuid}
	assert waits == [Remote.poll_interval]
	# an answer to another prompt of the session never resolves this one
	assert store.searches[0] == {
		"_type": "ai", "_context.session_id": SESSION, "ai_type": prompt.kind, "status": "answered",
		"extra_data.prompt_uuid": prompt.uuid}


@pytest.mark.parametrize("doc, mode", [
	({"switch_mode": "exploit"}, "exploit"),
	({"switch_mode": "auto"}, "auto"),
	({"switch_mode": "no-such-mode"}, ""),
	({"switch_mode": ["scan"]}, ""),
	({}, ""),
])
def test_remote_answer_carries_the_mode_asked_with_it(waits, doc, mode):
	frontend, store = remote()
	prompt = Prompt("stopped", "What next?")
	waits.steps = [lambda: store.answer(prompt.uuid, "go on", **doc)]
	assert drive(frontend.ask(prompt), store)[1] == Answer("go on", mode=mode)


def test_remote_ask_returns_the_newest_answer(waits):
	frontend, store = remote()
	prompt = Prompt("stopped", "What next?")
	for timestamp, text in ((200.0, "fresh"), (100.0, "stale")):
		store.add("stopped", "answered", answer=text, _timestamp=timestamp, extra_data={"prompt_uuid": prompt.uuid})
	assert drive(frontend.ask(prompt), store)[1] == Answer("fresh")
	assert waits == []


def test_remote_ask_ignores_the_answer_to_another_prompt(waits):
	"""An approval of an earlier ask must not approve the next one."""
	frontend, store = remote(timeout=5)
	store.add("permission", "answered", answer="allow", extra_data={"prompt_uuid": "uuid-shell"})
	prompt = Prompt("permission", "Target x requires approval", ANSWERS, ptype="target", value="x")
	with pytest.raises(UserInputTimeout):
		drive(frontend.ask(prompt), store)


@pytest.mark.parametrize("timeout, polls", [(10, 2), (5, 1), (0, 0)])
def test_remote_unanswered_prompt_times_out_and_stays_pending(waits, timeout, polls):
	frontend, store = remote(timeout=timeout)
	with pytest.raises(UserInputTimeout, match=f"No answer for stopped prompt after {timeout}s"):
		drive(frontend.ask(Prompt("stopped", "What next?")), store)
	assert waits == [Remote.poll_interval] * polls
	assert store.status("stopped") == ["pending"]  # not denied, not expired: it can still be answered
	assert store.updates == [({"_type": "ai", "_context.session_id": SESSION, "ai_type": "stopped", "status": "pending"},
	                          {"$set": {"status": "timed_out"}})]  # only the prompts it replaced


def test_remote_answer_during_the_last_wait_is_not_lost(waits):
	frontend, store = remote(timeout=5)
	prompt = Prompt("stopped", "What next?")
	waits.steps = [lambda: store.answer(prompt.uuid, "landed late")]
	assert drive(frontend.ask(prompt), store)[1] == Answer("landed late")
	assert waits == [5]


@pytest.mark.parametrize("kind, other", [("permission", "stopped"), ("stopped", "permission")])
def test_remote_new_prompt_replaces_the_pending_ones_of_its_kind_only(waits, kind, other):
	"""Both kinds can be waited on at once: replacing the other would leave it without an answer."""
	frontend, store = remote()
	for ai_type in (kind, other):
		store.add(ai_type, "pending", extra_data={"prompt_uuid": f"old-{ai_type}"})
	store.add(kind, "pending", session="another", extra_data={"prompt_uuid": "theirs"})
	prompt = Prompt(kind, "Again?", ANSWERS if kind == "permission" else [], ptype="shell", value="nmap")
	waits.steps = [lambda: store.answer(prompt.uuid, "deny")]
	drive(frontend.ask(prompt), store)
	assert {doc["extra_data"]["prompt_uuid"]: doc["status"] for doc in store.docs} == {
		f"old-{kind}": "timed_out", f"old-{other}": "pending", "theirs": "pending", prompt.uuid: "answered"}


@pytest.mark.parametrize("picked, answer, rules, name_allowed", [
	("allow", "allow", [], False),
	("allow_all", "allow", [("shell", "nmap")], True),
	("deny", "deny", [], False),
	("yes please", "deny", [], False),
])
def test_remote_permission_answer_grants_what_it_allows(waits, picked, answer, rules, name_allowed):
	frontend, store = remote(permission_engine=PermissionEngine(config={}))
	permission_engine = frontend.run.permission_engine
	prompt = Prompt("permission", "Shell `nmap -sV` requires approval", ANSWERS, ptype="shell", value="nmap -sV")
	waits.steps = [lambda: store.answer(prompt.uuid, picked)]
	assert drive(frontend.ask(prompt), store)[1] == Answer(answer)
	assert [(rule.ptype, rule.pattern) for rule in permission_engine.runtime_allow] == rules
	assert permission_engine.approved_shell_commands == ({"nmap -sV"} if answer == "allow" else set())
	assert (permission_engine.check_value("shell", "nmap").decision == "allow") is name_allowed


@pytest.mark.parametrize("picked, decisions", [
	("allow", ["allow", "ask", "ask"]),
	("allow_all", ["allow", "allow", "ask"]),
	("deny", ["ask", "ask", "ask"]),
])
@pytest.mark.shell_parser
def test_remote_target_approval_is_seen_by_the_next_check(waits, picked, decisions):
	"""Without a rule the check that follows the answer would ask again, for ever."""
	frontend, store = remote(permission_engine=engine(allow=["shell(git)", "write(*)"], deny=[], ask=[]))
	prompt = Prompt(
		"permission", "Target requires approval", ANSWERS, ptype="target", value="https://poc-host.example/o/r")
	waits.steps = [lambda: store.answer(prompt.uuid, picked)]
	drive(frontend.ask(prompt), store)
	assert _decisions(frontend.run.permission_engine, SAME_URL, SAME_HOST, OTHER_HOST) == decisions


# --- Remote: messages of the user ---------------------------------------------------------------------------------

def test_remote_steers_are_the_pending_messages_of_the_session_oldest_first():
	frontend, store = remote()
	store.add("steer", "pending", content="actually focus on the API", _timestamp=2, _uuid="s2")
	store.add("steer", "pending", content="and skip port 80", _timestamp=1, _uuid="s1")
	store.add("steer", "pending", answer="sent as an answer", _timestamp=3, _uuid="s3")
	store.add("steer", "consumed", content="already read", _timestamp=0, _uuid="s0")
	store.add("steer", "pending", content="of another session", session="another", _uuid="s4")
	store.add("steer", "pending", content="", _timestamp=4, _uuid="s5")
	assert frontend.steers() == [
		Steer("and skip port 80", "s1"), Steer("actually focus on the API", "s2"), Steer("sent as an answer", "s3")]
	assert store.searches == [{"_type": "ai", "_context.session_id": SESSION, "ai_type": "steer", "status": "pending"}]
	assert store.updates == []  # read, not consumed yet


def test_remote_steer_without_an_id_is_never_returned():
	"""It could not be marked as read: it would come back at every poll."""
	frontend, store = remote()
	store.add("steer", "pending", content="steer with an id", _timestamp=1, _uuid="u1")
	store.add("steer", "pending", content="steer without one", _timestamp=2, _uuid=None)
	assert frontend.steers() == [Steer("steer with an id", "u1")]


def test_remote_consumed_steer_is_not_read_again():
	frontend, store = remote()
	store.add("steer", "pending", content="first", _uuid="u1")
	store.add("steer", "pending", content="second", _uuid="u2")
	first, second = frontend.steers()
	frontend.consume(first)
	assert frontend.steers() == [second]
	assert store.status("steer") == ["consumed", "pending"]


@pytest.mark.parametrize("modes, control", [
	(["exploit"], {"mode": "exploit"}),
	(["Exploit", "scan"], {"mode": "scan"}),       # the last one asked for
	(["scan", None, "bogus"], {"mode": "scan"}),   # a steer without a valid mode changes nothing
	(["auto"], {"mode": "auto"}),
	([None], {}),
])
def test_remote_control_is_the_mode_asked_with_a_steer(modes, control):
	frontend, store = remote()
	for i, mode in enumerate(modes):
		store.add("steer", "pending", content=f"steer {i}", **({"switch_mode": mode} if mode else {}))
	assert frontend.control() == {}  # nothing was read yet
	frontend.steers()
	assert frontend.control() == control
	assert frontend.control() == {}  # asked for once


@pytest.mark.parametrize("kind", ["stopped", "permission"])
def test_remote_message_instead_of_an_answer_ends_the_wait(waits, kind):
	frontend, store = remote(permission_engine=PermissionEngine(config={}))
	prompt = Prompt(kind, "Allow?", ANSWERS if kind == "permission" else [], ptype="shell", value="nmap")
	waits.steps = [lambda: store.add("steer", "pending", content="change course now", _uuid="steer-1")]
	_, answer = drive(frontend.ask(prompt), store)
	assert answer == Answer("", action=Action.STEERS, steers=(Steer("change course now", "steer-1"),))
	assert store.status(kind) == ["timed_out"]  # the prompt is over: the message is what comes next
	assert store.status("steer") == ["pending"]  # read by whoever takes the message
	assert frontend.run.permission_engine.approved_shell_commands == set()  # a message approves nothing


def test_remote_after_a_stop_without_choices_only_a_message_is_waited_for(waits):
	frontend, store = remote(timeout=10)
	summary = Ai(content="All done.", ai_type="stopped")
	frontend.adopt(summary)
	assert summary.status != "pending" and store.updates == []
	assert drive(frontend.ask(Prompt("stopped", "All done.", doc=summary)), store) == ([], None)  # no message: the end
	assert waits == [5, 5]
	assert all(query["ai_type"] == "steer" for query in store.searches)  # there is no answer to look for
	waits.steps = [lambda: store.add("steer", "pending", content="one more thing", _uuid="u1")]
	_, answer = drive(frontend.ask(Prompt("stopped", "All done.", doc=summary)), store)
	assert answer == Answer("", action=Action.STEERS, steers=(Steer("one more thing", "u1"),))
	frontend.park()
	assert store.updates == []  # nothing of this run is pending


@pytest.mark.parametrize("doc", [None, Ai(content="All done.", ai_type="stopped")])
def test_remote_withdraw_of_nothing_pending_changes_nothing(doc):
	frontend, store = remote()
	store.add("stopped", "pending", extra_data={"prompt_uuid": "old"})
	frontend.withdraw(doc)
	assert store.updates == [] and store.status("stopped") == ["pending"]


def test_remote_revoked_run_stops_waiting():
	frontend, store = remote(aborted=lambda: True)
	with pytest.raises(Aborted):
		drive(frontend.ask(Prompt("stopped", "What next?")), store)
	assert store.status("stopped") == ["pending"]


# --- Remote: the store may fail -----------------------------------------------------------------------------------

def test_remote_store_error_is_no_doc_this_time(waits):
	frontend, store = remote(timeout=10)
	prompt = Prompt("stopped", "What next?")
	store.error = RuntimeError("store down")

	def recover():
		store.error = None
		store.answer(prompt.uuid, "back")

	waits.steps = [recover]
	with patch.object(interactivity.console, "print") as printed:
		assert frontend.steers() == []
		assert drive(frontend.ask(prompt), store)[1] == Answer("back")  # asked again at the next poll
	assert printed.call_count == 0


def test_remote_store_error_never_ends_the_run(waits):
	frontend, store = remote(timeout=5)
	store.error = RuntimeError("store down")
	with pytest.raises(UserInputTimeout):  # the same end as a prompt nobody answered
		drive(frontend.ask(Prompt("stopped", "What next?")), store)
	item = Ai(content="All done.", ai_type="stopped")
	for nothing in (frontend.consume(Steer("x", "u1")), frontend.withdraw(item), frontend.park()):
		assert nothing is None
	assert len(store.updates) == 3  # replace, consume, park: each was tried


def test_remote_rejected_credentials_are_reported():
	from secator.query._base import QueryBackendError
	frontend, store = remote()
	store.error = QueryBackendError("rejected credentials")
	with patch.object(interactivity.console, "print") as printed:
		assert frontend.steers() == []
	warning, = printed.call_args.args
	assert isinstance(warning, Warning) and "Store poll failed" in warning.message
	assert "rejected credentials" in warning.message


# --- Remote: the end of the run -----------------------------------------------------------------------------------

def test_remote_park_stamps_the_pending_prompts_of_this_run(waits):
	"""They stay pending (answerable while no run waits); one update per prompt."""
	frontend, store = remote(timeout=5)
	waits.steps = [lambda: store.answer("u3", "go on")]
	drive(frontend.ask(Prompt("stopped", "What next?", uuid="u3")), store)
	frontend.timeout = 0  # the next two are never answered
	for prompt in (Prompt("stopped", "And now?", uuid="u2"), Prompt("permission", "Allow?", ANSWERS, uuid="u1")):
		with pytest.raises(UserInputTimeout):
			drive(frontend.ask(prompt), store)
	store.add("stopped", "pending", extra_data={"prompt_uuid": "of-an-earlier-run"})
	del store.updates[:]
	frontend.park()
	assert store.updates == [
		({"_type": "ai", "_context.session_id": SESSION, "status": "pending", "extra_data.prompt_uuid": uuid},
		 {"$set": {"extra_data.run_ended": True}}) for uuid in ("u1", "u2", "u3")]
	states = {d["extra_data"]["prompt_uuid"]: (d["status"], d["extra_data"].get("run_ended")) for d in store.docs}
	assert states == {
		"u3": ("answered", None), "u2": ("pending", True), "u1": ("pending", True),
		"of-an-earlier-run": ("pending", None)}
	before = [dict(doc, extra_data=dict(doc["extra_data"])) for doc in store.docs]
	frontend.park()
	assert store.docs == before  # parking twice changes nothing more


# --- the agent and its front end: the end of a turn ------------------------------------------------------------------

class Scripted(Frontend):
	"""A front end whose user answers from a script."""

	def __init__(self, interactive, persistent, answers=()):
		self.interactive, self.persistent, self.answers = interactive, persistent, list(answers)

	def ask(self, prompt):
		yield from ()
		return self.answers.pop(0)


@pytest.mark.parametrize("frontend, state", [
	(Scripted(False, False), State.DONE),   # nobody to wait for
	(Scripted(True, False), State.WAIT),
	(Scripted(True, True), State.WAIT),
])
def test_iteration_cap_ends_the_turn_like_any_other(tmp_path, frontend, state):
	"""A run that can be answered waits for its user at the cap: it is not cut off."""
	run = make_run(frontend, Store(), budget=Budget(limit=1, used=1), workspace=str(tmp_path), mode="chat")
	agent = Agent(run)
	assert drive(agent.prepare())[1] is State.SETTLE
	assert drive(agent.settle()) == ([], state)


def test_message_sent_before_the_end_of_the_turn_resumes_it(tmp_path):
	"""The user already said what is next: the run does not wait on its `stop`."""
	frontend, store = remote(workspace=str(tmp_path))
	store.add("steer", "pending", content="also check port 8443", _uuid="u1")
	run = frontend.run
	assert drive(Agent(run).settle()) == ([], State.PREPARE)
	assert run.history.messages[-1] == {"role": "user", "content": STEER_PREFIX + "also check port 8443"}
	assert frontend.steers() == []
	assert drive(Agent(run).settle()) == ([], State.WAIT)  # nothing more was sent: now it waits


@pytest.mark.parametrize("persistent, answer, state", [
	(False, Answer(DISMISS_ANSWER), State.WAIT),   # a local run can only get its next message here
	(True, Answer(DISMISS_ANSWER), State.DONE),    # there, the next message starts a run
	(False, None, State.DONE),
	(True, None, State.DONE),
])
def test_wait_on_a_dismissed_or_unanswered_prompt(persistent, answer, state):
	frontend = Scripted(True, persistent, [answer])
	run = make_run(frontend, Store(), question="Here is my summary.")
	assert drive(Agent(run).wait()) == ([], state)
	assert [m for m in run.history.messages if m["role"] == "user"] == []


# --- slash commands shared by the front ends ------------------------------------------------------------------
@pytest.mark.parametrize("typed, answer", [
	("/compact", Answer("", action=Action.COMPACT)),
	("/fallback", Answer("", action=Action.FALLBACK)),
	("/retry-fallback", Answer("", action=Action.FALLBACK)),
	("/Iterations RESET", Answer("", action=Action.RESET)),
])
def test_cli_commands_that_stand_for_an_answer(typed, answer):
	frontend = Cli()
	make_run(frontend)
	with patch("secator.ai.interactivity.prompt_user", return_value={"answer": typed}):
		assert drive(frontend.ask(Prompt("stopped", "What next?"))) == ([], answer)


def test_cli_commands_carried_out_ask_again():
	frontend, said = Cli(), []
	frontend.say = said.append
	make_run(frontend)
	picks = [{"answer": "/help"}, {"answer": "/name nightly recon"}, {"answer": "go on"}]
	with patch("secator.ai.interactivity.prompt_user", side_effect=picks):
		assert drive(frontend.ask(Prompt("stopped", "What next?"))) == ([], Answer("go on"))
	out = "\n".join(getattr(item, "message", item) for item in said)
	assert "/compact" in out and "/export [md|html]" in out and "/iterations reset" in out and "nightly recon" in out
	assert frontend.run.session_name == frontend.run.context["session_name"] == "nightly recon"


@pytest.mark.parametrize("typed, said", [
	("/iterations", "Usage: /iterations reset"),
	("/iterations more", "Usage: /iterations reset"),
	("/name", "Usage: /name <name>"),
	("/export pdf", "Export failed: Usage: /export [md|html]"),
])
def test_cli_commands_misused_show_their_usage_and_ask_again(tmp_path, typed, said):
	frontend, shown = Cli(), []
	frontend.say = shown.append
	make_run(frontend, workspace=str(tmp_path))
	with patch("secator.ai.interactivity.prompt_user", side_effect=[{"answer": typed}, {"answer": "go on"}]):
		assert drive(frontend.ask(Prompt("stopped", "What next?"))) == ([], Answer("go on"))
	assert [getattr(item, "message", item) for item in shown] == [said]
	assert not list(tmp_path.iterdir())   # nothing exported


def test_commands_registry():
	from secator.ai import commands
	assert commands.parse("/RETRY-FALLBACK  now ") == ("/fallback", "now")
	assert commands.parse("/etc/hosts") is None and commands.parse("") is None
	assert commands.misuse("/iterations", "Reset") == "" and commands.misuse("/compact", "x") == ""
	assert commands.usage("/compact") == "Usage: /compact"
	listed = commands.help_text().splitlines()
	assert len(listed) == len(commands.COMMANDS) and listed[0].startswith("/compact ")


def test_tui_context_offer_is_a_note_not_a_question(tui):
	frontend = Tui()
	run = make_run(frontend)
	tui.control = {"mode": "scan"}
	with usable_window(1000):
		run.history = history_of(500)
		assert frontend.control() == {"mode": "scan"}   # the turn goes on
		run.history = history_of(600)
		frontend.control()
	notes = [call[1] for call in tui.calls if call[0] == "note"]
	assert len(notes) == 1 and notes[0].startswith("Context 50% full") and "/compact" in notes[0]


def test_export_writes_real_values_with_credentials_masked(tmp_path):
	from secator.ai.commands import export
	from secator.ai.encryption import SensitiveDataEncryptor
	encryptor = SensitiveDataEncryptor()
	hidden = encryptor.encrypt("scanme.example.com")
	frontend = Cli()
	run = make_run(frontend, workspace=str(tmp_path), encryptor=encryptor)
	run.history = ChatHistory(messages=[
		{"role": "system", "content": "you are a pentester"},
		{"role": "user", "content": f"check {hidden}"},
		{"role": "assistant", "content": "Running curl.", "tool_calls": [{"id": "c1", "type": "function", "function": {
			"name": "run_shell", "arguments": '{"command": "curl -H \'Authorization: Bearer s3cr3tT0kenValue\' x"}'}}]},
		{"role": "tool", "tool_call_id": "c1", "content": "api_key=AKIAFAKEFAKEFAKE1234 " + "x" * 5000},
	])
	text = export(run).read_text()
	assert "check scanme.example.com" in text and "you are a pentester" not in text
	assert "s3cr3tT0kenValue" not in text and "AKIAFAKEFAKEFAKE1234" not in text
	assert "Authorization: Bearer [" in text and "more characters)" in text
	html = export(run, "html")
	assert html.name == "session.html" and "<html" in html.read_text().lower()


def test_export_is_private_and_replaces_a_link(tmp_path):
	from secator.ai.commands import export
	kept, reports = tmp_path / "kept.txt", tmp_path / "reports"
	kept.write_text("kept")
	reports.mkdir()
	(reports / "session.md").symlink_to(kept)
	run = make_run(Cli(), workspace=str(reports))
	run.history = ChatHistory(messages=[{"role": "user", "content": "hello"}])
	path = export(run)
	assert kept.read_text() == "kept" and not path.is_symlink() and "hello" in path.read_text()
	assert path.stat().st_mode & 0o777 == 0o600
	path.chmod(0o644)
	with patch.object(type(path), "write_text", side_effect=OSError("disk full")), pytest.raises(OSError):
		export(run)
	assert "hello" in path.read_text()   # a failed export leaves the last one
	assert export(run).stat().st_mode & 0o777 == 0o600 and [p.name for p in reports.iterdir()] == ["session.md"]


def test_tui_approvals_labelled_alike_grant_the_one_picked(tui, tmp_path):
	"""A file named like the wording of the folder-wide approval: the first row still grants the file only."""
	frontend = Tui()
	run = make_run(frontend, permission_engine=PermissionEngine(config={}))
	folder = tmp_path / "private"
	folder.mkdir()
	path = str(folder / "*, sub-folders included")
	tui.answers = [{"pick": 0}]
	assert drive(frontend.ask(Prompt("permission", "?", ANSWERS, ptype="read", value=path))) == ([], Answer("allow"))
	labels = tui.calls[-1][2]
	assert labels[0] == labels[1]   # the two rows read the same
	assert run.permission_engine.check_value("read", str(folder / "other.txt")).decision != "allow"


def test_export_masks_command_line_credentials(tmp_path):
	from secator.ai.commands import export
	frontend = Cli()
	run = make_run(frontend, workspace=str(tmp_path))
	run.history = ChatHistory(messages=[
		{"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
			"name": "run_shell", "arguments": '{"command": "curl -u admin:demo-pass https://example.com"}'}}]},
		{"role": "tool", "tool_call_id": "c1", "content": "hydra --password 'pass with spaces' ssh://example.com"},
	])
	for fmt in ("md", "html"):
		text = export(run, fmt).read_text()
		assert "demo-pass" not in text and "pass with spaces" not in text
		assert "curl -u admin:[REDACTED] https://" in text   # the user and the destination stay
