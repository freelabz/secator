"""Background jobs that end while the TUI waits at its end-of-turn prompt take the turn, unless the user is typing."""
import asyncio
import threading
from types import SimpleNamespace

import pytest

pytest.importorskip("textual")

from secator.ai.commands import Action  # noqa: E402
from secator.ai.interactivity import Answer, Prompt, Tui  # noqa: E402
from secator.rich import set_tui  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.widgets import PromptInput  # noqa: E402


def _idle_builder(release):
	def build():
		release.wait(10)
		if False:  # keep build() a generator, like the real runner builder
			yield
	return build


def _ask(app, choices, ended):
	"""Ask the end-of-turn prompt from a thread, through the TUI front end; the answer lands in ``out``."""
	frontend, out = Tui(), {}
	frontend.run = SimpleNamespace(
		jobs=SimpleNamespace(drain=lambda ctx: iter(()), ready=ended.is_set), emit=print, context={})
	prompt = Prompt("stopped", "What next?", choices, wake=True)

	def ask():
		gen = frontend.ask(prompt)
		try:
			while True:
				next(gen)
		except StopIteration as done:
			out["answer"] = done.value
	thread = threading.Thread(target=ask, daemon=True)
	thread.start()
	return thread, out


async def _body(choices, typed):
	release, ended = threading.Event(), threading.Event()
	app = AITUI(_idle_builder(release), session="ai", mode="chat")
	set_tui(app)
	try:
		async with app.run_test(size=(120, 40)) as pilot:
			await pilot.pause(0.05)
			thread, out = _ask(app, choices, ended)
			await pilot.pause(0.2)
			box = app.query_one("#prompt-input", PromptInput)
			if typed and choices:
				app._choice_to_input("half typed")  # Tab: the pick goes to the input to add details
			elif typed:
				box.text = "half typed"
			ended.set()
			await pilot.pause(1.5)
			if typed:  # the user keeps the turn while typing; clearing the input gives it to the jobs
				assert thread.is_alive() and app._pending_ask is not None
				box.text = ""
				await pilot.pause(1.5)
			thread.join(2)
			assert out == {"answer": Answer("", action=Action.WAKE)}
			assert app._pending_ask is None and app._active_choice is None
			assert app.query_one("#input-box").display and not app.query_one("#choice-host").display
			release.set()  # let the run end while the app is still up
			await pilot.pause(0.1)
	finally:
		release.set()
		set_tui(None)


@pytest.mark.parametrize("choices", [[], ["Scan more", "Report"]], ids=["input", "choices"])
@pytest.mark.parametrize("typed", [False, True], ids=["idle", "typing"])
def test_ended_jobs_take_an_idle_end_of_turn_prompt(choices, typed):
	asyncio.run(_body(choices, typed))


async def _submit_body():
	release, ended = threading.Event(), threading.Event()
	app = AITUI(_idle_builder(release), session="ai", mode="chat")
	set_tui(app)
	try:
		async with app.run_test(size=(120, 40)) as pilot:
			await pilot.pause(0.05)
			thread, out = _ask(app, [], ended)
			await pilot.pause(0.2)
			app.query_one("#prompt-input", PromptInput).text = "what about the login page?"
			ended.set()
			await pilot.pause(1.2)
			app.query_one("#prompt-input", PromptInput).post_message(PromptInput.Submitted("what about the login page?"))
			await pilot.pause(0.3)
			thread.join(2)
			assert out == {"answer": Answer("what about the login page?")}  # the message wins: no wake
			release.set()
			await pilot.pause(0.1)
	finally:
		release.set()
		set_tui(None)


def test_a_message_typed_while_jobs_end_answers_the_prompt():
	asyncio.run(_submit_body())
