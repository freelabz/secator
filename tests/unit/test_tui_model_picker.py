"""`/model` in the ai TUI: pick a provider, then one of its models; the switch is queued for the run."""
import asyncio
import contextlib
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("textual")

from textual.widgets import Input, OptionList, Static  # noqa: E402

from secator.ai import endpoint  # noqa: E402
from secator.tui.ai import AITUI  # noqa: E402
from secator.tui.model_picker import ModelPicker  # noqa: E402
from secator.tui.widgets import PromptInput  # noqa: E402
from tests.unit.test_ai_providers import GW, TOKEN_URL, ai_config  # noqa: E402

PROVIDERS = {
	'tok': {'type': 'anthropic', 'api_key': 'sk-test-token-1', 'default_model': 'claude-x'},
	'oa': {'type': 'openai', 'api_base': GW, 'auth': 'oauth2', 'oauth2_endpoint': TOKEN_URL,
	       'oauth2_client_id': 'client-1', 'oauth2_client_secret': 'client-secret-1', 'models': ['gpt-a', 'gpt-b']},
	'off': {'type': 'openai', 'api_base': GW, 'auth': 'oauth2', 'oauth2_endpoint': TOKEN_URL},
}


def _token():
	r = MagicMock(status_code=200)
	r.json.return_value = {'access_token': 'tok-1', 'expires_in': 300}
	return r


def run(body):
	"""Run ``body(app, pilot)`` in the TUI, with mocked list-models endpoints: tok lists live, oa's listing fails."""
	async def main():
		app = AITUI(None, session="ai", mode="chat")
		live = ['anthropic/claude-x', 'anthropic/claude-y']
		with contextlib.ExitStack() as stack:
			stack.enter_context(ai_config(PROVIDERS, 'tok'))
			stack.enter_context(patch.object(endpoint, '_oauth2_tokens', endpoint.OAuth2TokenCache()))
			stack.enter_context(patch('requests.post', return_value=_token()))
			stack.enter_context(patch('secator.ai.setup._list_provider_models', return_value=live))
			stack.enter_context(patch('secator.ai.setup.fetch_openai_compatible_models', side_effect=ConnectionError('down')))
			async with app.run_test(size=(120, 40)) as pilot:
				await pilot.pause(0.05)
				app._meta["model"] = "tok/claude-x"
				await body(app, pilot)
	asyncio.run(main())


async def send(pilot, app, text):
	app.query_one("#prompt-input", PromptInput).text = text
	await pilot.press("enter")
	await pilot.pause(0.2)


def picker(app):
	found = app.query(ModelPicker)
	return found.first() if found else None


def options(app):
	ol = app.query_one("#picker-list", OptionList)
	return [str(ol.get_option_at_index(i).prompt).split()[0] for i in range(ol.option_count)]


def text(app, wid):
	return str(app.query_one(wid, Static).render())


def notes(app):
	return [str(n.render()) for n in app.query(".note")]


async def type_filter(pilot, value):
	for ch in value:
		await pilot.press(ch)
	await pilot.pause(0.1)


def test_provider_then_model_then_switch():
	async def body(app, pilot):
		await send(pilot, app, "/model")
		assert picker(app) is not None and not app.query_one("#input-box").display
		assert options(app) == ['tok', 'oa', 'off', 'default']
		assert app.query_one("#picker-list", OptionList).highlighted == 0  # the current provider
		await type_filter(pilot, "oa")
		assert options(app) == ['oa']
		await pilot.press("enter")
		await pilot.pause(0.3)
		# its listing failed: the configured list stands in, and says so
		assert options(app) == ['gpt-a', 'gpt-b'] and 'configured list' in text(app, "#picker-note")
		await pilot.press("down", "enter")
		await pilot.pause(0.2)
		assert picker(app) is None and app.query_one("#input-box").display
		assert app.tui_poll_control() == {"model": "oa/gpt-b"}
		assert app._meta["model"] == "oa/gpt-b" and "Model: oa/gpt-b" in notes(app)[-1]
	run(body)


def test_live_models_marked_current_and_default():
	async def body(app, pilot):
		await send(pilot, app, "/model tok")  # straight to the models of a provider
		await pilot.pause(0.3)
		ol = app.query_one("#picker-list", OptionList)
		rows = [str(ol.get_option_at_index(i).prompt) for i in range(ol.option_count)]
		assert rows == ['claude-x  (current)  (default)', 'claude-y'] and text(app, "#picker-note") == ''
		await type_filter(pilot, "y")
		await pilot.press("enter")
		await pilot.pause(0.2)
		assert app.tui_poll_control() == {"model": "tok/claude-y"}
	run(body)


def test_a_filtered_provider_opens_on_its_current_model_and_esc_keeps_it_highlighted():
	async def body(app, pilot):
		app._meta["model"] = "tok/claude-y"
		await send(pilot, app, "/model")
		await type_filter(pilot, "tok")
		await pilot.press("enter")
		await pilot.pause(0.3)
		ol = app.query_one("#picker-list", OptionList)
		assert options(app) == ['claude-x', 'claude-y'] and ol.highlighted == 1
		await pilot.press("escape")
		await pilot.pause(0.1)
		assert options(app)[ol.highlighted] == 'tok'
	run(body)


def test_esc_steps_back_then_closes():
	async def body(app, pilot):
		await send(pilot, app, "/model")
		await pilot.press("enter")  # tok
		await pilot.pause(0.3)
		assert options(app) == ['claude-x', 'claude-y']
		await pilot.press("escape")
		await pilot.pause(0.1)
		assert options(app) == ['tok', 'oa', 'off', 'default'] and 'provider' in text(app, "#picker-title")
		await pilot.press("escape")
		await pilot.pause(0.1)
		assert picker(app) is None and app.query_one("#input-box").display
		assert app.tui_poll_control() == {}
	run(body)


def test_provider_not_logged_in_shows_the_hint():
	async def body(app, pilot):
		await send(pilot, app, "/model")
		await type_filter(pilot, "off")
		await pilot.press("enter")
		await pilot.pause(0.2)
		assert 'sign off in again from `secator ai --setup`' in text(app, "#picker-note")
		assert options(app) == ['off'] and picker(app) is not None  # still on the providers
		await pilot.press("escape")
		await pilot.pause(0.1)
		await send(pilot, app, "/model off/gpt-a")
		assert 'sign off in again from `secator ai --setup`' in notes(app)[-1]
		assert app.tui_poll_control() == {}
	run(body)


def test_direct_reference_switches_at_once():
	async def body(app, pilot):
		await send(pilot, app, "/model oa/openai/gpt-x")
		assert picker(app) is None
		assert app.tui_poll_control() == {"model": "oa/openai/gpt-x"}
		await send(pilot, app, "/model llama3")  # no provider named: the default provider's
		assert app.tui_poll_control() == {"model": "tok/llama3"}
		assert app.tui_poll_steers() == []  # client commands: never sent to the model
	run(body)


def test_tab_completes_provider_ids():
	async def body(app, pilot):
		inp = app.query_one("#prompt-input", PromptInput)
		inp.text = "/model t"
		inp.move_cursor(inp.document.end)
		inp.focus()
		await pilot.press("tab")
		assert inp.text == "/model tok"
	run(body)


def test_filter_input_has_focus():
	async def body(app, pilot):
		await send(pilot, app, "/model")
		assert isinstance(app.focused, Input)
	run(body)
