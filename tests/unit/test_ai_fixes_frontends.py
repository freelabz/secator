"""Front ends, model calls and history: behaviours pinned one class each, so each can be switched on its own."""
import json
from unittest.mock import patch

import pytest

pytest.importorskip("litellm")

from secator.ai.history import ChatHistory  # noqa: E402
from secator.ai.interactivity import Answer, Prompt, Steer, UserInputTimeout  # noqa: E402
from secator.ai.tools import Stop  # noqa: E402
from secator.ai.tools.base import Call  # noqa: E402
from tests.unit.test_ai_interactivity import SESSION, drive, remote, waits  # noqa: E402,F401
from tests.unit.test_ai_utils import HI, _body, _call, _response, _usage  # noqa: E402

CHOICES = ["Scan the ports", "Crawl the site"]


def stop_item(frontend, **arguments):
	"""The ``stopped`` item the `stop` tool yields for these arguments."""
	item, = Stop().run(Call("stop", {"reason": "Which one?", **arguments}), frontend.run)
	return item


def stop_prompt(item):
	return Prompt("stopped", item.content, list(item.choices), bool(item.multiple), doc=item,
	              uuid=item.extra_data["prompt_uuid"])


class TestOnePromptShape:
	"""The ``stopped`` item of a `stop` with choices is the prompt: the front end takes it over with its id."""

	def test_adopt_makes_the_item_pending_and_replaces_older_prompts(self):
		frontend, store = remote()
		store.add("stopped", "pending", extra_data={"prompt_uuid": "older"})
		store.add("permission", "pending", extra_data={"prompt_uuid": "an-approval"})
		item = stop_item(frontend, choices=CHOICES)
		carried = item.extra_data["prompt_uuid"]
		frontend.adopt(item)
		assert item.status == "pending"
		assert item.extra_data["prompt_uuid"] == carried  # no id of its own
		assert (store.status("stopped"), store.status("permission")) == (["timed_out"], ["pending"])

	def test_adopt_tracks_the_id_the_item_carries(self):
		frontend, store = remote()
		item = stop_item(frontend, choices=CHOICES)
		frontend.adopt(item)
		store.add("stopped", item.status, extra_data=dict(item.extra_data))
		frontend.park()
		assert store.docs[0]["extra_data"]["run_ended"] is True
		assert store.updates[-1][0]["extra_data.prompt_uuid"] == item.extra_data["prompt_uuid"]

	def test_ask_waits_on_that_id_and_yields_no_second_doc(self, waits):  # noqa: F811
		frontend, store = remote()
		item = stop_item(frontend, choices=CHOICES, multiple=True)
		frontend.adopt(item)
		store.add("stopped", item.status, extra_data=dict(item.extra_data))
		prompt_uuid = item.extra_data["prompt_uuid"]
		waits.steps = [lambda: store.answer(prompt_uuid, CHOICES[1])]
		del store.searches[:], store.updates[:]
		assert drive(frontend.ask(stop_prompt(item)), store) == ([], Answer(CHOICES[1]))
		assert store.searches[0] == {
			"_type": "ai", "_context.session_id": SESSION, "ai_type": "stopped", "status": "answered",
			"extra_data.prompt_uuid": prompt_uuid}
		assert store.updates == []  # the adopted prompt is not replaced by its own ask

	def test_unanswered_adopted_prompt_times_out_and_is_parked(self, waits):  # noqa: F811
		frontend, store = remote(timeout=5)
		item = stop_item(frontend, choices=CHOICES)
		frontend.adopt(item)
		store.add("stopped", item.status, extra_data=dict(item.extra_data))
		with pytest.raises(UserInputTimeout):
			drive(frontend.ask(stop_prompt(item)), store)
		frontend.park()
		assert (store.docs[0]["status"], store.docs[0]["extra_data"]["run_ended"]) == ("pending", True)

	def test_withdraw_ends_the_adopted_prompt_by_its_id(self):
		frontend, store = remote()
		item = stop_item(frontend, choices=CHOICES)
		frontend.adopt(item)
		store.add("stopped", item.status, extra_data=dict(item.extra_data))
		store.add("stopped", "pending", extra_data={"prompt_uuid": "another"})
		frontend.withdraw(item)
		assert store.status("stopped") == ["timed_out", "pending"]

	def test_item_without_choices_is_not_a_prompt(self):
		frontend, store = remote()
		item = stop_item(frontend)
		frontend.adopt(item)
		frontend.park()
		assert item.status != "pending" and store.updates == []


DECLINED = {
	"stop_reason": ("openai/m", _body(stop_reason="refusal", usage=_usage(9))),
	"stop_details": ("openai/claude-opus-5-5", _body(
		stop_details={"type": "refusal", "category": "cyber"}, usage=_usage(9))),
	"no_stop_reason": ("openai/claude-opus-5-5", _body(usage=_usage(9))),
}


class TestDeclinedCall:
	"""A declined model call is billed: its usage carries a cost like the usage of any call."""

	@pytest.mark.parametrize("name", DECLINED)
	def test_usage_of_a_declined_response_has_its_cost(self, name):
		import httpx
		import litellm
		model, body = DECLINED[name]
		client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(
			200, text=json.dumps(body), headers={"content-type": "application/json"})))
		with patch.object(litellm, "client_session", client), patch("litellm.completion_cost", return_value=0.002):
			reply, _ = _call(HI, model, api_base=f"https://declined-{name.replace('_', '-')}.example.com/v1", api_key="x")
		assert reply.stop == "refusal"
		assert reply.usage == {"tokens": 9, "prompt_tokens": 9, "completion_tokens": 0, "cached_tokens": 0,
		                       "cache_write_tokens": 0, "cost": 0.002, "provider_cost": None}

	@pytest.mark.parametrize("finish_reason", ["refusal", "content_filter"])
	def test_usage_of_a_declined_empty_answer_has_its_cost(self, finish_reason):
		response = _response(None, finish_reason=finish_reason, tokens=(1000, 50))
		with patch("litellm.completion", return_value=response), patch("litellm.completion_cost", return_value=0.001):
			reply, _ = _call()
		assert reply.stop == "refusal"
		assert reply.usage == {"tokens": 1050, "prompt_tokens": 1000, "completion_tokens": 50, "cached_tokens": 0,
		                       "cache_write_tokens": 0, "cost": 0.001, "provider_cost": None}


def _long_history(task):
	history = ChatHistory()
	history.set_system("You are an AI pentester.")
	history.add_user(task)
	for i in range(10):
		history.add_assistant(f"step {i} " + "x" * 200)
		history.add_user(f"result {i} " + "y" * 200)
	return history


class TestOverflowKeepsFirstUserTurn:
	"""Trimming drops the oldest messages but the first user turn: it states the task."""

	def test_trim_keeps_the_first_user_turn_after_the_system_prompt(self):
		history = _long_history("Scan scanme.example.com for exposed admin panels.")
		before = list(history.messages)
		trimmed = history.trim(max_tokens=300)
		assert len(trimmed) < len(before) and history.messages == trimmed
		assert trimmed[:2] == before[:2]
		# then the most recent messages, in order (the oldest of them may be cut short)
		assert trimmed[-1] == before[-1]
		assert [m["content"].split("x")[0].split("y")[0] for m in trimmed[2:]] == [
			m["content"].split("x")[0].split("y")[0] for m in before[-len(trimmed[2:]):]]

	def test_newest_message_is_never_trimmed_away(self):
		"""Whatever the room: the model is asked what the user said last, not an older turn."""
		history = _long_history("Scan scanme.example.com for exposed admin panels.")
		history.add_user("and now the admin page " + "z" * 400)
		trimmed = history.trim(max_tokens=60)
		assert trimmed[-1] == history.messages[-1] and trimmed[-1]["content"].endswith("z" * 400)

	def test_newest_results_stay_with_their_call(self):
		history = _long_history("Scan scanme.example.com for exposed admin panels.")
		call = {"id": "c1", "type": "function", "function": {"name": "run_shell", "arguments": "{}"}}
		history.messages.append({"role": "assistant", "tool_calls": [call]})
		history.add_tool_result("run_shell", "c1", "out " + "o" * 400)
		trimmed = history.trim(max_tokens=60)
		assert [m["role"] for m in trimmed[-2:]] == ["assistant", "tool"] and trimmed[-1]["content"].endswith("o" * 400)

	def test_to_messages_keeps_it_too(self):
		history = _long_history("Scan scanme.example.com for exposed admin panels.")
		task = history.messages[1]
		sent = history.to_messages(max_tokens_total=300)
		assert sent[1] == task and len(sent) < 22

	def test_first_user_turn_taking_over_half_of_the_room_is_not_kept(self):
		history = _long_history("Scan these hosts: " + "host.example.com " * 200)
		task = history.messages[1]
		trimmed = history.trim(max_tokens=300)
		assert task not in trimmed and trimmed[0]["role"] == "system"

	def test_history_that_fits_is_left_as_it_is(self):
		history = _long_history("Scan scanme.example.com.")
		before = list(history.messages)
		assert history.trim(max_tokens=100000) == before


class TestSteerStamp:
	"""A steer that was read says when, and which message of the conversation it became."""

	@pytest.mark.parametrize("message, stamped", [
		(None, {}),
		({"role": "user", "content": "[User interjected]: focus on the API"},
		 {"message": {"role": "user", "content": "[User interjected]: focus on the API"}}),
	])
	def test_consume_stamps_the_steer(self, message, stamped):
		frontend, store = remote()
		store.add("steer", "pending", content="focus on the API", _uuid="u1")
		store.add("steer", "pending", content="another one", _uuid="u2")
		with patch("secator.ai.interactivity.time.time", return_value=1234.5):
			frontend.consume(Steer("focus on the API", "u1"), message)
		assert store.updates == [(
			{"_type": "ai", "_context.session_id": SESSION, "ai_type": "steer", "_uuid": "u1"},
			{"$set": {"status": "consumed", "extra_data.consumed_at": 1234.5, **stamped}})]
		first, second = store.docs
		assert (first["status"], first["extra_data"], first.get("message")) == (
			"consumed", {"consumed_at": 1234.5}, message)
		assert (second["status"], second["extra_data"]) == ("pending", {})
