# tests/unit/test_ai_utils.py
"""Tests for AI utility functions - LLM init, calling, and parsing helpers."""

import json
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from secator.definitions import ADDONS_ENABLED


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestInitLLM(unittest.TestCase):
	"""Tests for the init_llm singleton function."""

	def setUp(self):
		import secator.ai.llm as utils_mod
		self._original = utils_mod._llm_initialized
		utils_mod._llm_initialized = False

	def tearDown(self):
		import secator.ai.llm as utils_mod
		utils_mod._llm_initialized = self._original

	def test_init_llm_sets_api_key(self):
		import litellm
		from secator.ai.llm import init_llm

		old_key = getattr(litellm, 'api_key', None)
		try:
			init_llm(api_key="test-key-123")
			self.assertEqual(litellm.api_key, "test-key-123")
		finally:
			litellm.api_key = old_key

	def test_init_llm_clears_a_previous_key(self):
		# litellm.api_key is process-wide: a key-less call must not reuse the previous call's key.
		import litellm
		from secator.ai.llm import init_llm

		old_key = getattr(litellm, 'api_key', None)
		try:
			init_llm(api_key="key-for-provider-a")
			init_llm(api_key=None)
			self.assertIsNone(litellm.api_key)
		finally:
			litellm.api_key = old_key

	def test_init_llm_singleton(self):
		"""Second call should not re-register callbacks."""
		import litellm
		import secator.ai.llm as utils_mod
		from secator.ai.llm import init_llm

		old_key = getattr(litellm, 'api_key', None)
		old_callbacks = litellm.callbacks[:]
		try:
			init_llm(api_key="key1")
			self.assertTrue(utils_mod._llm_initialized)
			cb_count = len(litellm.callbacks)

			# Second call should set api_key but not add more callbacks
			init_llm(api_key="key2")
			self.assertEqual(litellm.api_key, "key2")
			self.assertEqual(len(litellm.callbacks), cb_count)
		finally:
			litellm.api_key = old_key
			litellm.callbacks = old_callbacks


MODEL = "test-model"
HI = [{"role": "user", "content": "hi"}]
TOOLS = [{"type": "function", "function": {"name": "run_task", "parameters": {"type": "object", "properties": {}}}}]

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')


def _tool_call(call_id="call_abc123", name="run_task", arguments='{"name": "httpx"}'):
	return SimpleNamespace(id=call_id, type="function", function=SimpleNamespace(name=name, arguments=arguments))


def _response(content="ok", tool_calls=None, finish_reason="stop", tokens=(100, 50)):
	"""A provider response as litellm hands it over; ``tokens`` None for one that reports no usage."""
	usage = tokens and SimpleNamespace(
		total_tokens=sum(tokens), prompt_tokens=tokens[0], completion_tokens=tokens[1])
	message = SimpleNamespace(content=content, tool_calls=tool_calls)
	return SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason=finish_reason)], usage=usage)


def _error(cls, message, **kwargs):
	import litellm
	return getattr(litellm, cls)(message=message, model=MODEL, llm_provider="anthropic", **kwargs)


@pytest.fixture
def completion(monkeypatch):
	"""litellm.completion, scripted; a retry that slept for real would fail the test."""
	with patch("time.sleep", side_effect=AssertionError("call_llm slept instead of using `wait`")):
		with patch("litellm.completion", return_value=_response()) as mock:
			yield mock


def _call(messages=None, model=MODEL, **kwargs):
	"""``(reply, waits)`` of one call_llm."""
	from secator.ai.llm import call_llm
	waits = []
	reply = call_llm(HI if messages is None else messages, model, wait=waits.append, **kwargs)
	return reply, waits


# --- what an answer becomes ------------------------------------------------------------------------------

TEXT_CALL = 'Checking.\n<tool_call>{"name": "run_task", "arguments": {"name": "httpx"}}</tool_call>'


@pytest.mark.parametrize("response, tools, content, calls, stop", [
	(_response("Test response"), None, "Test response", [], "end"),
	(_response(None, [_tool_call()]), TOOLS, "", [("run_task", '{"name": "httpx"}')], "tools"),
	(_response("On it.", [_tool_call()]), TOOLS, "On it.", [("run_task", '{"name": "httpx"}')], "tools"),
	# arguments that are not JSON are the pipeline's to reject: the call comes back as written
	(_response("", [_tool_call(arguments="{not valid json")]), None, "", [("run_task", "{not valid json")], "tools"),
	(_response("cut off mid", finish_reason="length"), None, "cut off mid", [], "length"),
	# tool calls written as text are calls when tools were offered, and text when none were
	(_response(TEXT_CALL), TOOLS, "Checking.", [("run_task", '{"name": "httpx"}')], "tools"),
	(_response(TEXT_CALL), None, TEXT_CALL, [], "end"),
])
def test_reply_of_an_answer(completion, response, tools, content, calls, stop):
	completion.return_value = response
	reply, waits = _call(tools=tools)
	assert (reply.content, reply.stop, reply.error, reply.model) == (content, stop, "", MODEL)
	assert [(tc.function.name, tc.function.arguments) for tc in reply.tool_calls] == calls
	assert waits == [] and completion.call_count == 1


def test_native_tool_call_keeps_its_id(completion):
	completion.return_value = _response(None, [_tool_call("call_abc123")])
	assert _call(tools=TOOLS)[0].tool_calls[0].id == "call_abc123"


@pytest.mark.parametrize("finish_reason, stop, category, error, calls", [
	(None, "end", "", "empty response from the provider (finish_reason=unknown)", 1),
	("stop", "end", "", "empty response from the provider (finish_reason=stop)", 1),
	("length", "length", "", "the model hit its output-token cap", 2),   # retried once with more output room
	("refusal", "refusal", "refusal", "The model declined this turn (finish_reason=refusal).", 1),
	("content_filter", "refusal", "content_filter", "content filter blocked this response", 1),
])
def test_reply_of_an_empty_answer(completion, finish_reason, stop, category, error, calls):
	completion.return_value = _response(None, finish_reason=finish_reason)
	reply, waits = _call()
	assert (reply.content, reply.tool_calls, reply.stop, reply.category) == ("", [], stop, category)
	assert error in reply.error
	assert reply.usage["tokens"] == 150 * calls  # an empty answer was still generated: it is metered, retry included
	assert waits == [] and completion.call_count == calls


def test_a_raised_output_cap_is_kept_for_the_run(completion):
	"""Once its reasoning filled the cap, a model keeps the cap that gave it room in the run: no truncated call each
	turn. Another run, or another endpoint serving the same model name, starts from the default cap."""
	completion.side_effect = [_response(None, finish_reason="length"), _response("ok"), _response("again"),
	                          _response("other endpoint"), _response("other run")]
	caps = {}
	assert _call(output_caps=caps)[0].content == "ok"
	assert _call(output_caps=caps)[0].content == "again"
	assert _call(output_caps=caps, api_base="https://other.example.com")[0].content == "other endpoint"
	assert _call(output_caps={})[0].content == "other run"
	sent = [c.kwargs["max_tokens"] for c in completion.call_args_list]
	assert sent == [sent[0], sent[0] * 3, sent[0] * 3, sent[0], sent[0]]
	assert caps == {("", MODEL): sent[0] * 3}


def test_a_length_retry_of_a_streamed_turn_is_streamed(completion):
	"""The retry with more output room streams like the call it replaces, from the start."""
	completion.side_effect = [_response(None, finish_reason="length"), _response("ok")]
	seen = []
	assert _call(on_text=seen.append)[0].content == "ok"
	assert [c.kwargs.get("stream") for c in completion.call_args_list] == [True, True]
	assert seen.count("") == 2   # each call writes its reply from the start


# --- usage -----------------------------------------------------------------------------------------------

def test_usage_and_cost_of_a_reply(completion):
	with patch("litellm.completion_cost", return_value=0.003):
		reply, _ = _call()
	assert reply.usage == {"tokens": 150, "prompt_tokens": 100, "completion_tokens": 50, "cached_tokens": 0,
	                       "cache_write_tokens": 0, "cost": 0.003, "provider_cost": None}


def test_cost_the_provider_reports_wins_over_the_estimate(completion):
	from litellm.types.utils import Usage
	response = _response()
	response.usage = Usage(prompt_tokens=1000, completion_tokens=100, total_tokens=1100, cost=0.0123,
	                       prompt_tokens_details={"cached_tokens": 800, "cache_write_tokens": 50})
	completion.return_value = response
	with patch("litellm.completion_cost", return_value=0.5):
		reply, _ = _call()
	assert reply.usage == {"tokens": 1100, "prompt_tokens": 1000, "completion_tokens": 100, "cached_tokens": 800,
	                       "cache_write_tokens": 50, "cost": 0.0123, "provider_cost": 0.0123}


def test_reported_cost_of_zero_is_kept(completion):
	completion.return_value.usage.cost = 0
	with patch("litellm.completion_cost", return_value=0.5):
		reply, _ = _call()
	assert (reply.usage["cost"], reply.usage["provider_cost"]) == (0.0, 0.0)


def test_total_is_the_sum_when_the_provider_omits_it(completion):
	completion.return_value.usage.total_tokens = None
	reply, _ = _call()
	assert reply.usage["tokens"] == 150


def test_cost_is_none_when_it_cannot_be_computed(completion):
	with patch("litellm.completion_cost", side_effect=Exception("Unknown model")):
		reply, _ = _call()
	assert (reply.usage["tokens"], reply.usage["cost"]) == (150, None)


def test_usage_is_counted_when_the_provider_reports_none(completion):
	completion.return_value = _response("Response", tokens=None)
	with patch("litellm.token_counter", side_effect=[42, 8]):  # the request, then the reply
		reply, _ = _call()
	assert reply.content == "Response"
	assert reply.usage == {"tokens": 50, "prompt_tokens": 42, "completion_tokens": 8, "cached_tokens": 0,
	                       "cache_write_tokens": 0, "cost": None, "provider_cost": None}


# --- the request -----------------------------------------------------------------------------------------

def test_request_arguments(completion):
	_call(api_base="http://localhost:8000")
	completion.assert_called_once_with(
		model=MODEL, messages=HI, temperature=0.7, drop_params=True, api_base="http://localhost:8000",
		max_tokens=16384, timeout=300)


def test_tools_are_sent_without_a_tool_choice(completion):
	_call(tools=TOOLS)
	assert completion.call_args.kwargs["tools"] == TOOLS
	assert "tool_choice" not in completion.call_args.kwargs


def test_internal_message_fields_are_not_sent(completion):
	messages = [{"role": "user", "content": "hi", "_token_count": 3, "_token_model": "m"}]
	_call(messages)
	assert completion.call_args.kwargs["messages"] == HI
	assert messages[0]["_token_count"] == 3 and messages[0]["_token_model"] == "m"  # the history keeps its cache


def _assistant_with_tool_calls(*ids, name="stop"):
	return {"role": "assistant", "content": None, "tool_calls": [
		{"id": tc_id, "type": "function", "function": {"name": name, "arguments": "{}"}} for tc_id in ids]}


def test_call_without_a_result_gets_one_before_the_request(completion):
	reply, _ = _call([_assistant_with_tool_calls("toolu_orphan"), {"role": "user", "content": "Continue"}], "claude")
	assert reply.content == "ok" and completion.call_count == 1
	sent = [m for m in completion.call_args.kwargs["messages"] if m.get("role") == "tool"]
	assert [m["tool_call_id"] for m in sent] == ["toolu_orphan"]


@pytest.mark.parametrize("name", [None, "", 42])
def test_tool_call_without_a_name_is_kept_under_a_reserved_name(completion, name):
	completion.return_value = _response(None, [_tool_call("call_1"), _tool_call("call_2", name=name)])
	reply = _call(tools=TOOLS)[0]
	assert [(tc.id, tc.function.name) for tc in reply.tool_calls] == [("call_1", "run_task"), ("call_2", "unnamed_tool")]
	assert reply.stop == "tools"


def test_stored_call_without_a_name_is_sent_under_the_reserved_name(completion):
	history = [{"role": "user", "content": "go"}, _assistant_with_tool_calls("call_x", name=None),
	           {"role": "tool", "tool_call_id": "call_x", "content": "e"}, {"role": "user", "content": "recap"}]
	_call(history, "claude")
	sent = completion.call_args.kwargs["messages"]
	assert [tc["function"]["name"] for m in sent for tc in m.get("tool_calls") or []] == ["unnamed_tool"]
	assert [m["tool_call_id"] for m in sent if m["role"] == "tool"] == ["call_x"]
	assert history[1]["tool_calls"][0]["function"]["name"] is None  # the stored history is left as it is


@contextmanager
def _real_completion():
	"""litellm.completion for real, answered by its own mock: litellm validates the request; yields the calls."""
	import litellm
	real, calls = litellm.completion, []

	def fake(**kwargs):
		calls.append(dict(kwargs))
		return real(**kwargs, mock_response="ok")
	with patch("litellm.completion", side_effect=fake):
		yield calls


GATEWAY = "https://gw.example.com/v1"


@pytest.mark.parametrize("model, expected", [("openai/my-local-model", 16384), ("gpt-4o", 16384)])
def test_max_tokens_is_always_sent(model, expected):
	"""Also for a model litellm does not know, so an endpoint never derives it from its own window."""
	with _real_completion() as calls:
		_call(model=model, api_base=GATEWAY, api_key="x")
	assert calls[0]["max_tokens"] == expected


@pytest.mark.parametrize("model, temperature, api_base, sent", [
	# reasoning models take only temperature 1: litellm drops the parameter (drop_params)
	("gpt-6.1-terra", 0, None, 0),
	("claude-opus-5-5", 0.7, None, 0.7),
	("claude-sonnet-4-5", 0.7, None, 0.7),
	# `openai/<id>` through a custom base: checked against the id's own provider entry, set to 1 when rejected
	("openai/claude-opus-5-5", 0.7, GATEWAY, 1),
	("openai/anthropic/claude-opus-5-5", 0.7, GATEWAY, 1),
	("openai/my-local-model", 0.7, GATEWAY, 0.7),
])
def test_temperature_sent(model, temperature, api_base, sent):
	with _real_completion() as calls:
		reply, _ = _call(model=model, temperature=temperature, api_base=api_base, api_key="x")
	assert (reply.content, reply.stop) == ("ok", "end")
	assert len(calls) == 1 and calls[0]["drop_params"] is True
	assert calls[0]["temperature"] == sent


def test_tools_on_a_reasoning_model_known_by_family_only():
	"""litellm rejects temperature 0.3 and tool_choice for it; the call still goes through with its tools."""
	import litellm
	from litellm.utils import get_optional_params
	model = "openai/gpt-6.1-terra-2026-10-26"
	tools = [{"type": "function", "function": {
		"name": "f", "description": "d", "parameters": {"type": "object", "properties": {}}}}]
	assert "tools" in litellm.get_supported_openai_params(model=model)
	with pytest.raises(litellm.UnsupportedParamsError):
		get_optional_params(model=model.split("/", 1)[1], custom_llm_provider="openai", temperature=0.3)
	with _real_completion() as calls:
		reply, _ = _call(model=model, temperature=0.3, api_base=GATEWAY, api_key="x", tools=tools)
	assert reply.content == "ok"
	assert calls[0]["tools"] == tools and "tool_choice" not in calls[0]
	sent = get_optional_params(
		model=model.split("/", 1)[1], custom_llm_provider="openai", temperature=0.3, tools=tools, drop_params=True)
	assert sent["tools"] == tools and "temperature" not in sent


def test_tool_messages_are_sent_without_name():
	"""`name` is not in the Chat Completions schema of a tool message; the caller's history keeps it."""
	messages = [
		{"role": "user", "content": "hi"},
		# the second call has no result: the pair repair adds one (with a name) before sending
		_assistant_with_tool_calls("call_1", "call_2", name="f"),
		{"role": "tool", "tool_call_id": "call_1", "name": "f", "content": "done"},
	]
	with _real_completion() as calls:
		reply, _ = _call(messages, "openai/gpt-6.1", api_base=GATEWAY, api_key="x")
	assert reply.content == "ok"
	sent = [m for m in calls[0]["messages"] if m["role"] == "tool"]
	assert [m["tool_call_id"] for m in sent] == ["call_1", "call_2"]
	assert sent[0] == {"role": "tool", "tool_call_id": "call_1", "content": "done"} and "name" not in sent[1]
	assert messages[2]["name"] == "f"


def test_empty_content_of_a_tool_call_turn_is_sent_as_none():
	"""A saved history may hold `content: ""` there: converters would read it as text and drop the calls."""
	messages = [
		{"role": "user", "content": "hi"},
		{**_assistant_with_tool_calls("call_1"), "content": ""},
		{"role": "tool", "tool_call_id": "call_1", "content": "ok"},
		{"role": "user", "content": "next"},
	]
	with _real_completion() as calls:
		_call(messages, "openai/gpt-6.1", api_base=GATEWAY, api_key="x")
	assert calls[0]["messages"][1]["content"] is None
	assert messages[1]["content"] == ""


# --- the error ladder: an exception of the provider becomes a reply ------------------------------------------

OVERFLOW_5XX = "PROVIDER_BAD_REQUEST body.max_tokens: max tokens must be positive, input: -32017"
ECHOED_5XX = "upstream error on body.messages: 'runs in a fresh context window'"


@pytest.mark.parametrize("error, stop, text, attempts", [
	# a 400 is the same on every retry
	(("BadRequestError", "unknown parameter 'foo'"), "error", "BadRequestError: ", 1),
	(("BadRequestError", "prompt is too long: 300000 tokens > 200000 maximum"), "overflow", "prompt is too long", 1),
	(("ContextWindowExceededError", "context_length_exceeded"), "overflow", "ContextWindowExceededError: ", 1),
	# a prompt over the window reported as a server error is not retried either
	(("InternalServerError", OVERFLOW_5XX), "overflow", "ContextWindowExceededError: ", 1),
	# a server error that only echoes prompt text is the model being unavailable (retried, then failover/ask)
	(("InternalServerError", ECHOED_5XX), "unavailable", "InternalServerError: ", 3),
	(("InternalServerError", "boom"), "unavailable", "InternalServerError: ", 3),
	(("ServiceUnavailableError", "overloaded"), "unavailable", "ServiceUnavailableError: ", 3),
	(("RateLimitError", "rate limited"), "rate_limit", "rate limited", 3),
	(("APIConnectionError", "all connection attempts failed"), "connection", "all connection attempts failed", 3),
	(("InternalServerError", "Connection error."), "connection", "Connection error.", 3),
	# a request that hangs is cut by the request timeout and retried, then the model is unavailable
	(("Timeout", "Request timed out"), "unavailable", "Timeout: ", 3),
	(("AuthenticationError", "401 invalid key"), "auth", "401 invalid key", 1),
	# the call/result pairing of a request is repaired before it is sent: a 400 about it has nothing left to fix
	(("BadRequestError", "tool_use ids were found without tool_result blocks"), "error", "BadRequestError: ", 1),
])
def test_provider_error_becomes_a_reply(completion, error, stop, text, attempts):
	completion.side_effect = _error(*error)
	reply, waits = _call()
	assert (reply.stop, reply.content, reply.tool_calls, reply.usage, reply.model) == (stop, "", [], {}, MODEL)
	assert text in reply.error
	assert completion.call_count == attempts
	assert waits == [2, 4][:attempts - 1]  # the backoff between attempts goes through `wait`


def test_each_retry_is_announced(completion):
	completion.side_effect = _error("InternalServerError", "boom")
	notices = []
	_call(notify=notices.append)
	assert [n.message for n in notices] == [
		f"LLM call failed (attempt {n}/3): litellm.InternalServerError: boom. Retrying in {s}s..."
		for n, s in ((1, 2), (2, 4))]


def test_any_other_exception_is_an_error_reply(completion):
	completion.side_effect = KeyError("choices")
	reply, waits = _call()
	assert (reply.stop, reply.error, waits) == ("error", "KeyError: 'choices'", [])


# --- content block: a safety/cybersecurity refusal that re-sending would only hit again -------------------

BLOCK_MSG = "This content was flagged for possible cybersecurity risk."


@pytest.mark.parametrize("cls", ["BadRequestError", "InternalServerError", "ServiceUnavailableError"])
def test_a_content_block_is_its_own_class_and_is_not_retried(completion, cls):
	"""However the provider wraps it, a flagged/blocked message fails over at once: `blocked`, no retries."""
	completion.side_effect = _error(cls, BLOCK_MSG)
	reply, waits = _call()
	assert (reply.stop, reply.tool_calls, waits) == ("blocked", [], [])
	assert BLOCK_MSG in reply.error
	assert completion.call_count == 1  # re-sending the same content just gets blocked again


@pytest.mark.parametrize("message, blocked", [
	("This content was flagged for possible cybersecurity risk.", True),
	("Request blocked by the safety classifier", True),
	("Response blocked for policy reasons", True),
	("blocking this request (content policy)", True),
	("a safeguard stopped this request", True),
	# a bare "block"/"blocks" in unrelated text is NOT a content block (echoed prompt / tool-result errors)
	("tool_use ids were found without tool_result blocks", False),
	("upstream error on body.messages: 'inspect a code block'", False),
	("rate limited", False),
])
def test_content_block_matches_whole_words_only(message, blocked):
	from secator.ai.llm import _is_content_block
	assert _is_content_block(message) is blocked


def test_an_unknown_model_is_unavailable(completion):
	"""A NotFoundError (unknown/retired model or a route that does not serve it) is the model being unavailable."""
	completion.side_effect = _error("NotFoundError", "model not found")
	reply, waits = _call()
	assert (reply.stop, waits) == ("unavailable", []) and "NotFoundError: " in reply.error


def test_a_window_overflow_that_mentions_a_blocked_word_stays_overflow(completion):
	"""An explicit context-window error still drives trimming even if its message mentions a flagged/blocked word."""
	completion.side_effect = _error("ContextWindowExceededError", "prompt flagged as too long for the window")
	reply, _ = _call()
	assert reply.stop == "overflow"


@pytest.mark.parametrize("headers, expected", [
	({"retry-after": "30"}, 30), ({"retry-after": "1.5"}, 1.5), ({}, 0),
	({"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}, 0),  # a date: the agent's own backoff applies
	({"retry-after": "nan"}, 0),
])
def test_rate_limit_reply_carries_the_wait_the_provider_asks_for(completion, headers, expected):
	import httpx
	completion.side_effect = _error("RateLimitError", "rate limited", response=httpx.Response(429, headers=headers))
	reply, _ = _call()
	assert (reply.stop, reply.retry_after) == ("rate_limit", expected)


def test_rate_limit_wait_is_read_from_the_headers_litellm_keeps_on_the_error(completion):
	import httpx
	error = _error("RateLimitError", "rate limited", response=httpx.Response(429))
	error.litellm_response_headers = httpx.Headers({"retry-after": "90"})
	completion.side_effect = error
	reply, _ = _call()
	assert (reply.stop, reply.retry_after) == ("rate_limit", 90)


def test_transient_error_then_an_answer(completion):
	completion.side_effect = [_error("RateLimitError", "rate limited"), _response("ok")]
	reply, waits = _call()
	assert (reply.content, reply.stop, waits, completion.call_count) == ("ok", "end", [2], 2)


# --- the error ladder: a response that is no answer ---------------------------------------------------------

def _body(**fields):
	return {"id": "x", "object": "chat.completion", "created": 1, "model": "m", "choices": [],
	        "usage": {"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5}, **fields}


def _usage(prompt_tokens):
	return {"prompt_tokens": prompt_tokens, "completion_tokens": 0, "total_tokens": prompt_tokens}


EMPTY_CHOICE = {"index": 0, "message": {"role": "assistant", "content": None}, "finish_reason": "content_filter"}
ANTHROPIC_BODY = {
	"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
	"content": [{"type": "text", "text": "OK"}], "stop_reason": "end_turn",
	"usage": {"input_tokens": 10, "output_tokens": 2}}
SSE_BODY = ('data: {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "m", "choices": []}'
            '\n\ndata: [DONE]\n\n')
LEAKY_BODY = _body(
	output_text="SECRET MODEL TEXT", note="y" * 300, choices=[{
		"index": 0, "finish_reason": "content_filter", "message": {
			"role": "assistant", "content": None, "refusal": "SECRET REFUSAL",
			"provider_specific_fields": {"thinking_blocks": [{"thinking": "SECRET THINKING"}]}}}])

RESPONSES = {
	# id: (model, body, stop, category, texts in the error, texts never in it)
	"anthropic_shape": ("openai/claude-opus-5-5", ANTHROPIC_BODY, "error", "", ["Anthropic Messages format"], []),
	# an SSE body on a non-streaming request is retried as a stream (not an error); this empty stream yields "end"
	"stream": ("openai/m", SSE_BODY, "end", "", ["empty response from the provider"], []),
	"nothing_generated": ("openai/m", _body(usage=_usage(57420)), "error", "", [
		"ValueError: LLM returned no choices", "generated nothing"], []),
	"no_choices": ("openai/qwen3", _body(), "error", "", ["no choices for model openai/qwen3 (main call)"], []),
	"stop_reason_refusal": ("openai/m", _body(stop_reason="refusal"), "refusal", "", ["declined the main call"], []),
	"finish_reason_content_filter": ("openai/m", _body(finish_reason="content_filter"), "refusal", "", [
		"declined the main call", "content filter can be intermittent"], []),
	"content_filter_choice": ("openai/m", _body(choices=[EMPTY_CHOICE]), "refusal", "", ["content_filter"], []),
	"stop_details": ("openai/claude-opus-5-5", _body(
		stop_reason="refusal", stop_details={"type": "refusal", "category": "cyber", "explanation": "nope"},
		usage=_usage(9)), "refusal", "cyber", ["declined the main call (cyber, nope)"], []),
	# an endpoint that drops the stop reason: no choices and no output tokens from a model that refuses that way
	"claude_without_stop_reason": ("openai/claude-opus-5-5", _body(
		id="chatcmpl-1", content="secret text", gateway_trace="t-1", usage=_usage(57420)), "refusal", "", [
		"0 output tokens, 57420 prompt tokens", "most likely a safety refusal", "anthropic/<id>",
		"'gateway_trace': 't-1'", "chatcmpl-1"], ["secret text"]),
	"claude_sonnet_without_stop_reason": ("openai/claude-sonnet-5-5", _body(usage=_usage(57420)), "refusal", "", [
		"most likely a safety refusal"], []),
	# what the response says is reported by key name, never by value
	"model_output_in_the_response": ("openai/m", LEAKY_BODY, "refusal", "", ["output_text"], [
		"SECRET MODEL TEXT", "SECRET REFUSAL", "SECRET THINKING", "y" * 300]),
}


@pytest.mark.parametrize("name", RESPONSES)
def test_response_that_is_no_answer_becomes_a_reply(name):
	import httpx
	import litellm
	model, body, stop, category, expected, forbidden = RESPONSES[name]
	text = body if isinstance(body, str) else json.dumps(body)
	content_type = "application/json" if isinstance(body, dict) else "text/event-stream"
	client = httpx.Client(transport=httpx.MockTransport(
		lambda request: httpx.Response(200, text=text, headers={"content-type": content_type})))
	with patch.object(litellm, "client_session", client), patch("time.sleep", side_effect=AssertionError("slept")):
		reply, waits = _call(model=model, api_base=f"https://gw-{name.replace('_', '-')}.example.com/v1", api_key="x")
	assert (reply.stop, reply.category, reply.content, reply.tool_calls) == (stop, category, "", [])
	assert waits == []  # the same response would come back
	for text in expected:
		assert text in reply.error
	for text in forbidden:
		assert text not in reply.error
	if isinstance(body, dict) and body.get("usage") and stop == "refusal" or name == "nothing_generated":
		assert reply.usage["prompt_tokens"] == body["usage"]["prompt_tokens"]  # a call that was billed is metered


def test_no_choices_reports_the_response_fields(completion):
	import litellm
	completion.return_value = litellm.ModelResponse(
		id="resp-1", choices=[], stop_reason="end_turn", error={"message": "upstream rejected the request"},
		detail="gateway note", usage={"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5})
	reply, _ = _call(purpose="compaction")
	assert reply.stop == "error" and reply.usage["tokens"] == 5   # billed by the provider: accounted
	for expected in ("no choices for model test-model (compaction call)", "resp-1", "end_turn",
	                 "upstream rejected the request", "gateway note", "'prompt_tokens': 5"):
		assert expected in reply.error


# --- the end-of-turn menu of the terminal ------------------------------------------------------------------

class _Menu:
	"""Stands in for the terminal menu: picks the option whose label starts with ``pick`` (a list: several)."""
	shown = []

	def __init__(self, title, options, **kwargs):
		self.title, self.options = title, options
		_Menu.shown.append(self)

	def _index(self, label):
		return next(i for i, option in enumerate(self.options) if option["label"].startswith(label))

	def show(self):
		pick, value = self.script
		if isinstance(pick, BaseException):
			raise pick
		if pick is None:
			return None
		return ([self._index(label) for label in pick] if isinstance(pick, list) else self._index(pick)), value


def _prompt_user(pick, value="", choices=None, used=0, max_iterations=10):
	"""``(result, option labels)`` of prompt_user for a history filling ``used`` percent of the usable window."""
	from secator.ai.history import output_token_reservation, ChatHistory
	from secator.ai.interactivity import prompt_user
	history = ChatHistory(messages=[{"role": "user", "content": "x", "_token_count": used * 10, "_token_model": MODEL}])
	_Menu.shown, _Menu.script = [], (pick, value)
	window = patch("secator.ai.interactivity.get_context_window", return_value=output_token_reservation() + 1000)
	with patch("secator.rich.InteractiveMenu", _Menu), window:
		result = prompt_user(history, max_iterations=max_iterations, choices=choices, mode="scan", model=MODEL)
	return result, [option["label"] for option in _Menu.shown[0].options]


TWO = ["Scan for ports", "Enumerate subdomains"]
ALL_OF_TWO = "Do all of the following: 1) Scan for ports, 2) Enumerate subdomains"


@pytest.mark.parametrize("choices, used, labels", [
	(None, 0, ["Continue to scan", "Summarize", "Exit"]),
	(["Only one"], 0, ["Only one", "Continue to scan", "Summarize", "Exit"]),
	(["A", "B", "C"], 0, ["A", "B", "C", "All of the above", "Continue to scan", "Summarize", "Exit"]),
	(None, 24, ["Continue to scan", "Summarize", "Exit"]),
	(None, 25, ["Continue to scan", "Summarize", "Compact context (25% full)", "Exit"]),
])
def test_prompt_user_options(choices, used, labels):
	assert _prompt_user("Exit", choices=choices, used=used)[1] == labels


@pytest.mark.parametrize("pick, value, choices, expected", [
	("Scan for ports", "", TWO, {"answer": "Scan for ports", "extra_iters": 1}),
	("Scan for ports", "top 100 only", TWO, {"answer": "Scan for ports: top 100 only", "extra_iters": 1}),
	("All of the above", "", TWO, {"answer": ALL_OF_TWO, "extra_iters": 10}),
	("All of the above", "focus on main domain", TWO, {
		"answer": f"{ALL_OF_TWO}. Additional instructions: focus on main domain", "extra_iters": 10}),
	# several options ticked: the ticked choices only
	(["A", "C"], "", ["A", "B", "C"], {"answer": "Do all of the following: 1) A, 2) C", "extra_iters": 10}),
	("Continue", "now try the admin panel", None, {"answer": "now try the admin panel", "extra_iters": 10}),
	("Summarize", "", None, {
		"answer": "Summarize all findings so far and provide a final report.", "extra_iters": 1, "switch_mode": "chat"}),
	("Summarize", "in French", None, {"answer": "in French", "extra_iters": 1, "switch_mode": "chat"}),
	# the history is not compacted here: the caller is told to
	("Compact context", "", None, {"compact": True}),
	("Exit", "", TWO, None),
	(None, "", TWO, None),
	(KeyboardInterrupt(), "", None, None),
	(EOFError(), "", None, None),
])
def test_prompt_user_result(pick, value, choices, expected):
	assert _prompt_user(pick, value, choices, used=50)[0] == expected


def test_prompt_user_continue_without_text_is_the_continue_instruction():
	from secator.ai.prompts import format_continue
	assert _prompt_user("Continue", max_iterations=7)[0] == {"answer": format_continue(0, 7), "extra_iters": 7}


def test_prompt_user_in_a_worker_asks_nobody():
	from secator.ai.history import ChatHistory
	from secator.ai.interactivity import prompt_user
	with patch("secator.ai.interactivity.IN_WORKER", True), patch("secator.rich.InteractiveMenu", _Menu):
		_Menu.shown = []
		assert prompt_user(ChatHistory(), model=MODEL) is None
	assert _Menu.shown == []


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRepairOrphanToolUses(unittest.TestCase):
	"""Tests for _repair_orphan_tool_uses — safety net for Anthropic API."""

	def _assistant_with_tool_calls(self, *ids):
		return {
			"role": "assistant",
			"content": None,
			"tool_calls": [
				{"id": tc_id, "type": "function", "function": {"name": "stop", "arguments": "{}"}}
				for tc_id in ids
			],
		}

	def test_no_op_when_all_tool_results_present(self):
		from secator.ai.history import _repair_orphan_tool_uses
		messages = [
			self._assistant_with_tool_calls("toolu_1"),
			{"role": "tool", "tool_call_id": "toolu_1", "name": "stop", "content": "ok"},
			{"role": "user", "content": "next"},
		]
		before = [dict(m) for m in messages]
		inserted = _repair_orphan_tool_uses(messages)
		self.assertEqual(inserted, 0)
		self.assertEqual(messages, before)

	def test_inserts_synthetic_result_for_orphan(self):
		from secator.ai.history import _repair_orphan_tool_uses
		messages = [
			self._assistant_with_tool_calls("toolu_orphan"),
			{"role": "user", "content": "Continue to chat"},
		]
		inserted = _repair_orphan_tool_uses(messages)
		self.assertEqual(inserted, 1)
		self.assertEqual(messages[1]["role"], "tool")
		self.assertEqual(messages[1]["tool_call_id"], "toolu_orphan")
		self.assertEqual(messages[2]["content"], "Continue to chat")

	def test_inserts_only_missing_when_partial(self):
		from secator.ai.history import _repair_orphan_tool_uses
		messages = [
			self._assistant_with_tool_calls("toolu_a", "toolu_b"),
			{"role": "tool", "tool_call_id": "toolu_a", "name": "stop", "content": "ok"},
			{"role": "user", "content": "next"},
		]
		inserted = _repair_orphan_tool_uses(messages)
		self.assertEqual(inserted, 1)
		tool_ids = [m.get("tool_call_id") for m in messages if m.get("role") == "tool"]
		self.assertIn("toolu_a", tool_ids)
		self.assertIn("toolu_b", tool_ids)

	def test_idempotent(self):
		from secator.ai.history import _repair_orphan_tool_uses
		messages = [
			self._assistant_with_tool_calls("toolu_orphan"),
			{"role": "user", "content": "Continue"},
		]
		_repair_orphan_tool_uses(messages)
		count_after_first = len(messages)
		second = _repair_orphan_tool_uses(messages)
		self.assertEqual(second, 0)
		self.assertEqual(len(messages), count_after_first)

	def test_orphan_result_depends_on_tool(self):
		"""A `stop` call never gets a result by design, so it is acknowledged. Any other call
		without a result was interrupted before it returned: it must read "not run", never
		"acknowledged" (which the model takes as "ran, no output")."""
		import json
		from secator.ai.history import _repair_orphan_tool_uses, TOOL_ACK_RESULT, TOOL_NOT_RUN_RESULT

		def _call(tc_id, name):
			return {"id": tc_id, "type": "function", "function": {"name": name, "arguments": "{}"}}
		messages = [
			{"role": "assistant", "content": None, "tool_calls": [
				_call("tc_a", "run_shell"), _call("tc_b", "run_shell"), _call("tc_c", "run_shell")]},
			{"role": "user", "content": "any luck?"},
			{"role": "assistant", "content": None, "tool_calls": [_call("tc_stop", "stop")]},
			{"role": "user", "content": "go on"},
		]
		self.assertEqual(_repair_orphan_tool_uses(messages), 4)
		results = {m["tool_call_id"]: m["content"] for m in messages if m["role"] == "tool"}
		self.assertEqual(results, {
			"tc_a": TOOL_NOT_RUN_RESULT, "tc_b": TOOL_NOT_RUN_RESULT, "tc_c": TOOL_NOT_RUN_RESULT,
			"tc_stop": TOOL_ACK_RESULT,
		})
		self.assertEqual(json.loads(TOOL_NOT_RUN_RESULT)["status"], "not_run")


class TestDedupeToolResults(unittest.TestCase):
	"""Providers reject >1 tool_result per tool_use id ('multiple tool_result blocks
	with id X') — a non-retryable 400. Duplicates arise from batch results grouped
	out of order or history trim/compaction; drop the extras, keep the first."""

	def test_drops_consecutive_duplicate_same_id(self):
		from secator.ai.history import _repair_orphan_tool_uses
		call = lambda i: {"id": i, "type": "function", "function": {"name": "f", "arguments": "{}"}}  # noqa: E731
		messages = [
			{"role": "assistant", "content": None, "tool_calls": [call("x"), call("y")]},
			{"role": "tool", "tool_call_id": "x", "name": "f", "content": "first"},
			{"role": "tool", "tool_call_id": "y", "name": "f", "content": "other"},
			{"role": "tool", "tool_call_id": "x", "name": "f", "content": "DUP"},
			{"role": "user", "content": "next"},
		]
		removed = _repair_orphan_tool_uses(messages)
		self.assertEqual(removed, 1)
		tool_ids = [m["tool_call_id"] for m in messages if m.get("role") == "tool"]
		self.assertEqual(tool_ids, ["x", "y"])  # first x kept, dup dropped, y intact
		# the kept x is the FIRST result
		self.assertEqual(next(m for m in messages if m.get("tool_call_id") == "x")["content"], "first")

	def test_no_op_when_unique(self):
		from secator.ai.history import _repair_orphan_tool_uses
		call = lambda i: {"id": i, "type": "function", "function": {"name": "f", "arguments": "{}"}}  # noqa: E731
		messages = [
			{"role": "assistant", "content": None, "tool_calls": [call("a"), call("b")]},
			{"role": "tool", "tool_call_id": "a", "content": "1"},
			{"role": "tool", "tool_call_id": "b", "content": "2"},
		]
		before = [dict(m) for m in messages]
		self.assertEqual(_repair_orphan_tool_uses(messages), 0)
		self.assertEqual(messages, before)

	def test_dedupe_scoped_per_consecutive_run(self):
		"""The same id in two SEPARATE tool runs (own assistant each) is not a dup."""
		from secator.ai.history import _repair_orphan_tool_uses
		turn = {"role": "assistant", "content": None,
				"tool_calls": [{"id": "x", "type": "function", "function": {"name": "f", "arguments": "{}"}}]}
		messages = [
			dict(turn),
			{"role": "tool", "tool_call_id": "x", "content": "r1"},
			dict(turn),
			{"role": "tool", "tool_call_id": "x", "content": "r2"},
		]
		self.assertEqual(_repair_orphan_tool_uses(messages), 0)  # separated by a non-tool msg

	def test_repair_dedupes_duplicate_tool_results(self):
		"""_repair_orphan_tool_uses now removes duplicates as part of its pass."""
		from secator.ai.history import _repair_orphan_tool_uses
		messages = [
			{"role": "assistant", "content": None,
			 "tool_calls": [{"id": "x", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
			{"role": "tool", "tool_call_id": "x", "name": "f", "content": "first"},
			{"role": "tool", "tool_call_id": "x", "name": "f", "content": "DUP"},
			{"role": "user", "content": "next"},
		]
		changed = _repair_orphan_tool_uses(messages)
		self.assertGreaterEqual(changed, 1)
		tool_ids = [m["tool_call_id"] for m in messages if m.get("role") == "tool"]
		self.assertEqual(tool_ids, ["x"])  # exactly one result for x


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestSanitizedEnv(unittest.TestCase):
	"""_sanitized_env must strip secrets case-INSENSITIVELY so lowercase/mixed-case
	names (openai_api_key, database_password) can't leak to AI-run shell commands."""

	def test_strips_secrets_regardless_of_case(self):
		from secator.ai.tools.shell import _sanitized_env
		env = {
			"PATH": "/usr/bin",
			"openai_api_key": "sk-leak",
			"AWS_SECRET_ACCESS_KEY": "leak",
			"database_password": "leak",
			"My_Token": "leak",
			"HOME": "/home/u",
		}
		with patch("os.environ", env):
			out = _sanitized_env()
		self.assertEqual(set(out), {"PATH", "HOME"})


class TestLoadsLenient(unittest.TestCase):
	"""Tolerate a stray trailing brace / prose the LLM appends after valid JSON."""

	def test_parses_valid(self):
		from secator.ai.tools.findings import loads_lenient
		self.assertEqual(loads_lenient('{"_type": "vulnerability"}'), {"_type": "vulnerability"})

	def test_recovers_from_trailing_brace(self):
		from secator.ai.tools.findings import loads_lenient
		# The exact string that failed in production (one stray trailing '}').
		s = '{"_type": "vulnerability", "id": {"$regex": "CVE-2021-41773"}}}'
		self.assertEqual(loads_lenient(s), {"_type": "vulnerability", "id": {"$regex": "CVE-2021-41773"}})

	def test_recovers_from_trailing_prose(self):
		from secator.ai.tools.findings import loads_lenient
		self.assertEqual(loads_lenient('{"_type": "port"}  <- my query'), {"_type": "port"})

	def test_still_raises_on_truly_broken(self):
		import json
		from secator.ai.tools.findings import loads_lenient
		with self.assertRaises(json.JSONDecodeError):
			loads_lenient('{"_type": "vulnerability"')  # unclosed, no balanced prefix


class TestSecretGuards(unittest.TestCase):
	"""Unconditional secret protection for AI shell commands (holds even when
	dangerous=True disables the permission engine)."""

	def test_denies_config_env_and_proc_environ_reads(self):
		from secator.ai.guardrails.shell import secret_read
		for cmd in (
			"cat /home/secator/.secator/config.yml",
			"cat ~/.secator/config.yaml",
			"grep mongo ~/.secator/.env",
			"cat /proc/1/environ",
			"cat /proc/self/environ | tr '\\0' '\\n'",
		):
			self.assertIsNotNone(secret_read(cmd), cmd)

	def test_allows_legit_reads(self):
		from secator.ai.guardrails.shell import secret_read
		for cmd in (
			"cat ~/.secator/reports/Test_lab/tasks/0/.outputs/CVE-2021-41773/Dockerfile",
			"curl http://target/etc/passwd",
			"ls -la",
		):
			self.assertIsNone(secret_read(cmd), cmd)

	def test_shell_output_masks_connection_string_and_key_values(self):
		from secator.ai.encryption import mask_secrets
		from secator.ai.tools.shell import _OUTPUT_SECRET_TYPES
		env = {"SECATOR_ADDONS_MONGODB_URL": "mongodb://secator:s3cr3tpw@mongo-svc:27017?authSource=admin",
			   "OPENAI_API_KEY": "sk-abcdef123456"}
		with patch("os.environ", env):
			out = mask_secrets(
				"url=mongodb://secator:s3cr3tpw@mongo-svc:27017?authSource=admin key=sk-abcdef123456 "
				"broker=amqp://user:pass1234@rabbit:5672// password=found-on-target", _OUTPUT_SECRET_TYPES)
		self.assertNotIn("s3cr3tpw", out)
		self.assertNotIn("sk-abcdef123456", out)
		self.assertIn("amqp://user:[REDACTED]@rabbit", out)   # credentialed URL masked even if not in env
		self.assertIn("password=found-on-target", out)   # left to the run's encryptor: the model can still use it


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestParseTextToolCalls(unittest.TestCase):
	"""Tests for recovering text/Hermes-style <tool_call> blocks from content."""

	def test_parses_xml_style_block_and_dispatches(self):
		from secator.ai.llm import parse_text_tool_calls
		from secator.ai.tools import TOOLS_BY_NAME
		import json

		content = (
			"I'll scan the host now.\n"
			"<tool_call>\n"
			"<function=run_task>\n"
			"<parameter=description>\nRun a nuclei scan\n</parameter>\n"
			"<parameter=task>\nnuclei\n</parameter>\n"
			"<parameter=targets>\n[\"scanme.example.org\"]\n</parameter>\n"
			"</function>\n"
			"</tool_call>\n"
		)
		calls, cleaned = parse_text_tool_calls(content)
		self.assertEqual(len(calls), 1)
		tc = calls[0]
		self.assertEqual(tc.function.name, "run_task")
		args = json.loads(tc.function.arguments)
		self.assertEqual(args["task"], "nuclei")
		self.assertEqual(args["description"], "Run a nuclei scan")
		self.assertEqual(args["targets"], ["scanme.example.org"])  # JSON value coerced
		# The raw XML must be stripped from the displayed content.
		self.assertNotIn("<tool_call>", cleaned)
		self.assertIn("I'll scan the host now.", cleaned)
		# And the recovered call names a registered tool, like a native tool call.
		self.assertEqual(TOOLS_BY_NAME[tc.function.name].action, "task")

	def test_parses_multiple_blocks(self):
		from secator.ai.llm import parse_text_tool_calls
		content = (
			"<tool_call><function=run_shell><parameter=description>list</parameter>"
			"<parameter=command>ls -la</parameter></function></tool_call>"
			"<tool_call><function=query_workspace><parameter=description>find</parameter>"
			"<parameter=query>type:port</parameter></function></tool_call>"
		)
		calls, cleaned = parse_text_tool_calls(content)
		self.assertEqual([c.function.name for c in calls], ["run_shell", "query_workspace"])
		self.assertEqual(cleaned, "")

	def test_parses_json_style_block(self):
		from secator.ai.llm import parse_text_tool_calls
		import json
		content = '<tool_call>{"name": "run_task", "arguments": {"task": "nmap", "description": "d"}}</tool_call>'
		calls, _ = parse_text_tool_calls(content)
		self.assertEqual(len(calls), 1)
		self.assertEqual(calls[0].function.name, "run_task")
		self.assertEqual(json.loads(calls[0].function.arguments)["task"], "nmap")

	def test_malformed_block_is_ignored_not_raised(self):
		from secator.ai.llm import parse_text_tool_calls
		# No <function=...> and not valid JSON -> skipped, content returned unchanged.
		content = "<tool_call>garbage without function or json</tool_call>"
		calls, cleaned = parse_text_tool_calls(content)
		self.assertEqual(calls, [])
		self.assertEqual(cleaned, content)

	def test_plain_content_is_untouched(self):
		"""A normal assistant message (no <tool_call>) is returned verbatim."""
		from secator.ai.llm import parse_text_tool_calls
		content = "Here is a summary of the findings. No tools to call."
		calls, cleaned = parse_text_tool_calls(content)
		self.assertEqual(calls, [])
		self.assertEqual(cleaned, content)

	def test_empty_content(self):
		from secator.ai.llm import parse_text_tool_calls
		self.assertEqual(parse_text_tool_calls(""), ([], ""))
		self.assertEqual(parse_text_tool_calls(None), ([], None))


if __name__ == '__main__':
	unittest.main()


class TestCoerceMatchedAt(unittest.TestCase):
	"""`matched_at` is a scalar `str` field, but the model often packs multiple locations into it
	as a stringified JSON list ('["http://a","http://b"]') or a real list. `_coerce_finding_fields`
	skips it (a str value already matches the str type), so it was stored as an ugly literal and,
	for a real list, rejected by validate_fields. Coerce it to a clean scalar (first location)."""

	def _coerce(self, **fields):
		from secator.ai.tools.findings import _coerce_finding_fields
		from secator.output_types.vulnerability import Vulnerability
		return _coerce_finding_fields(Vulnerability, dict(name='x', **fields))

	def test_stringified_list_becomes_scalar_first(self):
		out = self._coerce(matched_at='["http://a","http://b"]')
		self.assertEqual(out['matched_at'], 'http://a')

	def test_real_list_becomes_scalar_first(self):
		out = self._coerce(matched_at=['http://a', 'http://b'])
		self.assertEqual(out['matched_at'], 'http://a')

	def test_single_element_stringified_list_unwraps(self):
		out = self._coerce(matched_at='["http://a"]')
		self.assertEqual(out['matched_at'], 'http://a')

	def test_plain_string_passes_through(self):
		out = self._coerce(matched_at='http://a')
		self.assertEqual(out['matched_at'], 'http://a')

	def test_ipv6_bracket_literal_not_mangled(self):
		# starts with '[' but is not a JSON list -> left untouched
		out = self._coerce(matched_at='[2001:db8::1]:80')
		self.assertEqual(out['matched_at'], '[2001:db8::1]:80')

	def test_coerced_value_validates_as_str(self):
		from secator.output_types.vulnerability import Vulnerability
		out = self._coerce(matched_at=['http://a', 'http://b'])
		self.assertEqual(Vulnerability.validate_fields(out), [])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestOrphanToolBlockRepair(unittest.TestCase):
	"""A tool-result stranded after a user (parent assistant(tool_calls) trimmed away) must be
	dropped so providers don't reject 'Unexpected role tool after role user' (#1465)."""

	def _roles(self, m):
		return [x["role"] for x in m]

	def test_tool_after_user_is_dropped(self):
		from secator.ai.history import _repair_orphan_tool_uses
		m = [
			{"role": "system", "content": "S"},
			{"role": "user", "content": "hi"},
			{"role": "tool", "tool_call_id": "x", "name": "q", "content": "{}"},  # orphan
			{"role": "user", "content": "next"},
		]
		_repair_orphan_tool_uses(m)
		self.assertFalse(any(m[i]["role"] == "tool" and m[i - 1]["role"] == "user"
							 for i in range(1, len(m))))
		self.assertEqual(self._roles(m), ["system", "user", "user"])

	def test_valid_tool_pairing_preserved(self):
		from secator.ai.history import _repair_orphan_tool_uses
		m = [
			{"role": "system", "content": "S"},
			{"role": "user", "content": "hi"},
			{"role": "assistant", "tool_calls": [
				{"id": "x", "type": "function", "function": {"name": "q", "arguments": "{}"}}]},
			{"role": "tool", "tool_call_id": "x", "name": "q", "content": "{}"},
		]
		_repair_orphan_tool_uses(m)
		self.assertEqual(self._roles(m), ["system", "user", "assistant", "tool"])

	def test_tool_result_for_another_call_is_dropped(self):
		"""A result whose id is not one of its parent's calls is dropped (the parent's own
		call then gets a synthetic result)."""
		from secator.ai.history import _repair_orphan_tool_uses
		m = [
			{"role": "user", "content": "hi"},
			{"role": "assistant", "tool_calls": [
				{"id": "b", "type": "function", "function": {"name": "q", "arguments": "{}"}}]},
			{"role": "tool", "tool_call_id": "a", "content": "{}"},
			{"role": "user", "content": "next"},
		]
		_repair_orphan_tool_uses(m)
		self.assertEqual([x.get("tool_call_id") for x in m if x["role"] == "tool"], ["b"])


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestFormatLLMStatus(unittest.TestCase):

	def test_model_shown_before_token_counts(self):
		from secator.ai.interactivity import format_llm_status
		by_role = {"system": 10, "user": 20, "assistant": 0, "tool": 0, "total": 30}
		msg = format_llm_status(30, 200000, by_role, model="openai/claude-opus-5-5")
		self.assertNotIn("openai/", msg)
		self.assertLess(msg.index("claude-opus-5-5"), msg.index("[dim red]"))
		self.assertNotIn("claude", format_llm_status(30, 200000, by_role))


def test_rate_limit_without_a_response_falls_back_to_the_agent_backoff():
	from types import SimpleNamespace
	from secator.ai.llm import _retry_after
	assert _retry_after(SimpleNamespace()) == 0 and _retry_after(SimpleNamespace(response=None)) == 0
