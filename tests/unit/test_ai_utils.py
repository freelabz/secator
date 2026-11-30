# tests/unit/test_ai_utils.py
"""Tests for AI utility functions - LLM init, calling, and parsing helpers."""

import unittest
from unittest.mock import patch, MagicMock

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


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestCallLLM(unittest.TestCase):
    """Tests for the call_llm function."""

    @patch('litellm.completion')
    @patch('litellm.completion_cost')
    def test_call_llm_basic(self, mock_cost, mock_completion):
        """Basic LLM call returns content and usage."""
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Test response"
        mock_response.choices[0].message.tool_calls = None
        mock_response.usage.total_tokens = 150
        mock_completion.return_value = mock_response
        mock_cost.return_value = 0.003

        from secator.ai.llm import call_llm
        result = call_llm(
            [{"role": "user", "content": "hello"}],
            "test-model",
            temperature=0.5
        )

        self.assertEqual(result["content"], "Test response")
        self.assertEqual(result["usage"]["tokens"], 150)
        self.assertEqual(result["usage"]["cost"], 0.003)
        self.assertEqual(result["tool_calls"], [])
        mock_completion.assert_called_once()

    @patch('litellm.completion')
    @patch('litellm.completion_cost')
    def test_call_llm_strips_internal_message_fields(self, mock_cost, mock_completion):
        """Internal `_`-prefixed message fields (e.g. the token cache) are not sent to
        the model, but the caller's messages keep them."""
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "ok"
        mock_response.choices[0].message.tool_calls = None
        mock_response.usage.total_tokens = 10
        mock_completion.return_value = mock_response
        mock_cost.return_value = 0.0

        from secator.ai.llm import call_llm
        messages = [
            {"role": "user", "content": "hi", "_token_count": 3, "_token_model": "m"},
        ]
        call_llm(messages, "test-model")

        sent = mock_completion.call_args.kwargs["messages"][0]
        self.assertNotIn("_token_count", sent)
        self.assertNotIn("_token_model", sent)
        self.assertEqual(sent["role"], "user")
        self.assertEqual(sent["content"], "hi")
        # Caller's originals are untouched (ChatHistory still has its token cache).
        self.assertEqual(messages[0]["_token_count"], 3)
        self.assertEqual(messages[0]["_token_model"], "m")

    @patch('litellm.token_counter')
    @patch('litellm.completion')
    def test_call_llm_no_usage_estimates_tokens(self, mock_completion, mock_token_counter):
        """M5: response without usage still yields a non-zero estimated token count."""
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_response.choices[0].message.tool_calls = None
        mock_response.usage = None
        mock_completion.return_value = mock_response
        # prompt (messages=...) then completion (text=...)
        mock_token_counter.side_effect = [42, 8]

        from secator.ai.llm import call_llm
        result = call_llm(
            [{"role": "user", "content": "hello"}],
            "test-model"
        )

        self.assertEqual(result["content"], "Response")
        self.assertIsNotNone(result["usage"])
        self.assertEqual(result["usage"]["tokens"], 50)
        self.assertEqual(result["usage"]["prompt_tokens"], 42)
        self.assertEqual(result["usage"]["completion_tokens"], 8)
        self.assertIsNone(result["usage"]["cost"])
        self.assertEqual(result["tool_calls"], [])

    @patch('litellm.completion')
    @patch('litellm.completion_cost')
    def test_call_llm_cost_error(self, mock_cost, mock_completion):
        """Cost calculation error results in None cost."""
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_response.choices[0].message.tool_calls = None
        mock_response.usage.total_tokens = 100
        mock_completion.return_value = mock_response
        mock_cost.side_effect = Exception("Unknown model")

        from secator.ai.llm import call_llm
        result = call_llm(
            [{"role": "user", "content": "hello"}],
            "test-model"
        )

        self.assertEqual(result["usage"]["tokens"], 100)
        self.assertIsNone(result["usage"]["cost"])

    @patch('litellm.completion')
    def test_call_llm_passes_api_base(self, mock_completion):
        """API base URL is passed to litellm."""
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "ok"
        mock_response.choices[0].message.tool_calls = None
        mock_response.usage = None
        mock_completion.return_value = mock_response

        from secator.ai.llm import call_llm
        call_llm(
            [{"role": "user", "content": "hi"}],
            "test-model",
            api_base="http://localhost:8000"
        )

        mock_completion.assert_called_once_with(
            model="test-model",
            messages=[{"role": "user", "content": "hi"}],
            temperature=0.7,
            drop_params=True,
            api_base="http://localhost:8000",
            max_tokens=8192,
        )

    @patch('litellm.completion')
    @patch('litellm.completion_cost')
    def test_call_llm_with_tools_returns_tool_calls(self, mock_cost, mock_completion):
        """Tools are passed to litellm.completion and tool_calls are parsed from response."""
        # Build mock tool_call
        mock_tc = MagicMock()
        mock_tc.id = "call_abc123"
        mock_tc.function.name = "run_scan"
        mock_tc.function.arguments = '{"target": "example.com", "ports": "80,443"}'

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = None
        mock_response.choices[0].message.tool_calls = [mock_tc]
        mock_response.usage.total_tokens = 50
        mock_completion.return_value = mock_response
        mock_cost.return_value = 0.001

        tools = [{"type": "function", "function": {"name": "run_scan", "parameters": {}}}]

        from secator.ai.llm import call_llm
        result = call_llm(
            [{"role": "user", "content": "scan example.com"}],
            "test-model",
            tools=tools,
        )

        # Verify tools were passed to litellm.completion
        call_kwargs = mock_completion.call_args[1]
        self.assertEqual(call_kwargs["tools"], tools)

        # Verify content is empty string when None
        self.assertEqual(result["content"], "")

        # Verify tool_calls returned from response
        self.assertEqual(len(result["tool_calls"]), 1)
        tc = result["tool_calls"][0]
        self.assertEqual(tc.id, "call_abc123")
        self.assertEqual(tc.function.name, "run_scan")
        self.assertEqual(tc.function.arguments, '{"target": "example.com", "ports": "80,443"}')

    @patch('litellm.completion')
    def test_call_llm_without_tools_returns_empty_tool_calls(self, mock_completion):
        """Response with no tool_calls returns empty list."""
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Just a text response"
        mock_response.choices[0].message.tool_calls = None
        mock_response.usage = None
        mock_completion.return_value = mock_response

        from secator.ai.llm import call_llm
        result = call_llm(
            [{"role": "user", "content": "hello"}],
            "test-model",
        )

        self.assertEqual(result["tool_calls"], [])
        self.assertEqual(result["content"], "Just a text response")

    @patch('litellm.completion')
    def test_call_llm_tool_call_with_malformed_json(self, mock_completion):
        """Tool call with invalid JSON arguments falls back to empty dict."""
        mock_tc = MagicMock()
        mock_tc.id = "call_bad"
        mock_tc.function.name = "broken_tool"
        mock_tc.function.arguments = "{not valid json"

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = ""
        mock_response.choices[0].message.tool_calls = [mock_tc]
        mock_response.usage = None
        mock_completion.return_value = mock_response

        from secator.ai.llm import call_llm
        result = call_llm(
            [{"role": "user", "content": "test"}],
            "test-model",
        )

        self.assertEqual(len(result["tool_calls"]), 1)
        tc = result["tool_calls"][0]
        self.assertEqual(tc.id, "call_bad")
        self.assertEqual(tc.function.name, "broken_tool")
        self.assertEqual(tc.function.arguments, "{not valid json")

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_non_orphan_400_fails_fast(self, mock_completion, mock_sleep):
        """M4: a plain (non-orphan) 400 is raised immediately, NOT retried 3x."""
        import litellm
        from secator.ai.llm import call_llm

        err = litellm.BadRequestError(
            message="litellm.BadRequestError: context_length_exceeded",
            model="test-model", llm_provider="anthropic",
        )
        mock_completion.side_effect = err

        with self.assertRaises(litellm.BadRequestError):
            call_llm([{"role": "user", "content": "hi"}], "test-model")

        self.assertEqual(mock_completion.call_count, 1)  # no 3x spin
        mock_sleep.assert_not_called()

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_orphan_400_repairs_and_retries(self, mock_completion, mock_sleep):
        """M4: the orphan tool_use 400 still triggers repair-and-retry (no fail-fast)."""
        import litellm
        from secator.ai.llm import call_llm

        ok_response = MagicMock()
        ok_response.choices = [MagicMock(message=MagicMock(content="ok", tool_calls=None))]
        ok_response.usage = None

        err = litellm.BadRequestError(
            message="AnthropicException - tool_use ids were found without tool_result blocks",
            model="claude", llm_provider="anthropic",
        )

        calls = []

        def side_effect(**kwargs):
            if not calls:  # first call: inject orphan, then raise the orphan 400
                kwargs["messages"].insert(0, {
                    "role": "assistant", "content": None,
                    "tool_calls": [{"id": "toolu_late", "type": "function",
                                    "function": {"name": "f", "arguments": "{}"}}],
                })
                calls.append(1)
                raise err
            return ok_response

        mock_completion.side_effect = side_effect
        result = call_llm([{"role": "user", "content": "hi"}], "claude")

        self.assertEqual(result["content"], "ok")
        self.assertEqual(mock_completion.call_count, 2)  # repaired then succeeded
        mock_sleep.assert_not_called()  # repair skips the backoff

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_orphan_400_on_every_attempt_raises_it(self, mock_completion, mock_sleep):
        """An orphan 400 repaired on the last attempt raises that 400, not UnboundLocalError."""
        import litellm
        from secator.ai.llm import call_llm

        err = litellm.BadRequestError(
            message="AnthropicException - tool_use ids were found without tool_result blocks",
            model="claude", llm_provider="anthropic",
        )

        def side_effect(**kwargs):  # every call: inject a fresh orphan, then raise the orphan 400
            kwargs["messages"].insert(0, {
                "role": "assistant", "content": None,
                "tool_calls": [{"id": f"toolu_{mock_completion.call_count}", "type": "function",
                                "function": {"name": "f", "arguments": "{}"}}],
            })
            raise err

        mock_completion.side_effect = side_effect
        with self.assertRaises(litellm.BadRequestError) as ctx:
            call_llm([{"role": "user", "content": "hi"}], "claude")

        self.assertIs(ctx.exception, err)
        self.assertEqual(mock_completion.call_count, 3)  # bounded by max_retries
        mock_sleep.assert_not_called()

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_duplicate_tool_result_400_repairs_and_retries(self, mock_completion, mock_sleep):
        """A 'multiple tool_result blocks with id' 400 is now deduped and retried,
        instead of failing fast as non-retryable."""
        import litellm
        from secator.ai.llm import call_llm

        ok_response = MagicMock()
        ok_response.choices = [MagicMock(message=MagicMock(content="ok", tool_calls=None))]
        ok_response.usage = None

        err = litellm.BadRequestError(
            message=("messages.24.content.3: each tool_use must have a single result. "
                     "Found multiple tool_result blocks with id: toolu_dup"),
            model="claude", llm_provider="anthropic",
        )
        calls = []

        def side_effect(**kwargs):
            if not calls:  # first call: inject an assistant + duplicate tool_results, then raise
                kwargs["messages"][:0] = [
                    {"role": "assistant", "content": None,
                     "tool_calls": [{"id": "toolu_dup", "type": "function",
                                     "function": {"name": "f", "arguments": "{}"}}]},
                    {"role": "tool", "tool_call_id": "toolu_dup", "name": "f", "content": "r1"},
                    {"role": "tool", "tool_call_id": "toolu_dup", "name": "f", "content": "r2"},
                ]
                calls.append(1)
                raise err
            return ok_response

        mock_completion.side_effect = side_effect
        result = call_llm([{"role": "user", "content": "hi"}], "claude")

        self.assertEqual(result["content"], "ok")
        self.assertEqual(mock_completion.call_count, 2)  # deduped then succeeded
        mock_sleep.assert_not_called()

    @patch('time.sleep')
    @patch('litellm.completion')
    @patch('litellm.completion_cost')
    def test_call_llm_transient_error_still_retries(self, mock_cost, mock_completion, mock_sleep):
        """M4: genuinely-transient errors (429/500) still retry then succeed."""
        import litellm
        from secator.ai.llm import call_llm

        ok_response = MagicMock()
        ok_response.choices = [MagicMock()]
        ok_response.choices[0].message.content = "ok"
        ok_response.choices[0].message.tool_calls = None
        ok_response.usage.total_tokens = 10
        mock_cost.return_value = 0.0

        err = litellm.RateLimitError(
            message="rate limited", model="test-model", llm_provider="anthropic",
        )
        mock_completion.side_effect = [err, ok_response]

        result = call_llm([{"role": "user", "content": "hi"}], "test-model")

        self.assertEqual(result["content"], "ok")
        self.assertEqual(mock_completion.call_count, 2)  # transient retry honored
        mock_sleep.assert_called_once()

    @patch('litellm.completion')
    def test_call_llm_empty_choices_raises_clear_error(self, mock_completion):
        """A response with no choices raises a readable error, not an IndexError."""
        import litellm
        from secator.ai.llm import call_llm
        mock_completion.return_value = litellm.ModelResponse(
            id="resp-1", choices=[], stop_reason="end_turn",
            error={"message": "upstream rejected the request"}, detail="gateway note",
            usage={"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5})

        with self.assertRaises(ValueError) as ctx:
            call_llm([{"role": "user", "content": "hi"}], "test-model")

        self.assertIn("no choices", str(ctx.exception))
        self.assertIn("test-model", str(ctx.exception))
        for expected in ("resp-1", "end_turn", "upstream rejected the request", "gateway note", "'prompt_tokens': 5"):
            self.assertIn(expected, str(ctx.exception))

    @patch('litellm.completion')
    def test_call_llm_empty_choices_names_the_call(self, mock_completion):
        import litellm
        from secator.ai.llm import call_llm
        mock_completion.return_value = litellm.ModelResponse(id="r", choices=[])
        with self.assertRaisesRegex(ValueError, r"\(compaction call\)"):
            call_llm([{"role": "user", "content": "hi"}], "test-model", purpose="compaction")

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_context_overflow_fails_fast(self, mock_completion, mock_sleep):
        """A gateway reporting a prompt over the window as a 5xx (negative computed
        max_tokens) is raised as ContextWindowExceededError at once, not retried."""
        import litellm
        from secator.ai.llm import call_llm
        mock_completion.side_effect = litellm.InternalServerError(
            message="PROVIDER_BAD_REQUEST body.max_tokens: max tokens must be positive, input: -32017",
            llm_provider="openai", model="gemma")
        with self.assertRaises(litellm.ContextWindowExceededError):
            call_llm([{"role": "user", "content": "hi"}], "openai/gemma", api_key="x")
        self.assertEqual(mock_completion.call_count, 1)
        mock_sleep.assert_not_called()

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_context_overflow_400_is_converted(self, mock_completion, mock_sleep):
        import litellm
        from secator.ai.llm import call_llm
        mock_completion.side_effect = litellm.BadRequestError(
            message="prompt is too long: 300000 tokens > 200000 maximum", llm_provider="openai", model="m")
        with self.assertRaises(litellm.ContextWindowExceededError):
            call_llm([{"role": "user", "content": "hi"}], "openai/m", api_key="x")
        self.assertEqual(mock_completion.call_count, 1)

    @patch('time.sleep')
    @patch('litellm.completion')
    def test_call_llm_unrelated_5xx_mentioning_context_window_is_retried(self, mock_completion, mock_sleep):
        """An error echoing prompt text (e.g. "fresh context window") is not an overflow."""
        import litellm
        from secator.ai.llm import call_llm
        mock_completion.side_effect = litellm.InternalServerError(
            message="upstream error on body.messages: 'runs in a fresh context window'",
            llm_provider="openai", model="m")
        with self.assertRaises(litellm.InternalServerError):
            call_llm([{"role": "user", "content": "hi"}], "openai/m", api_key="x")
        self.assertEqual(mock_completion.call_count, 3)

    def test_call_llm_always_sends_max_tokens(self):
        """max_tokens is set even for a model LiteLLM does not know, so an endpoint never
        derives it from its own window."""
        from secator.ai.history import OUTPUT_TOKEN_RESERVATION
        from secator.ai.llm import call_llm
        for model, expected in (("openai/my-local-model", OUTPUT_TOKEN_RESERVATION), ("gpt-4o", 16384)):
            with self.subTest(model=model):
                patcher, calls = self._real_litellm_completion()
                with patcher:
                    call_llm([{"role": "user", "content": "hi"}], model, api_base="https://gw.example.com/v1", api_key="x")
                self.assertEqual(calls[0]["max_tokens"], expected)

    def _completion_from_body(self, body, content_type="application/json"):
        """Patch the HTTP client so litellm parses ``body`` as the endpoint's answer."""
        import httpx
        import json
        import litellm
        text = body if isinstance(body, str) else json.dumps(body)
        client = httpx.Client(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, text=text, headers={"content-type": content_type})))
        return patch.object(litellm, "client_session", client)

    @patch('time.sleep')
    def test_call_llm_anthropic_shaped_body_is_named(self, mock_sleep):
        from secator.ai.llm import call_llm
        body = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                "content": [{"type": "text", "text": "OK"}], "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 2}}
        with self._completion_from_body(body), self.assertRaisesRegex(ValueError, "Anthropic Messages format"):
            call_llm([{"role": "user", "content": "hi"}], "openai/claude-opus-5-5",
                     api_base="https://gw1.example.com/v1", api_key="x")
        mock_sleep.assert_not_called()

    @patch('time.sleep')
    def test_call_llm_sse_body_on_non_stream_request_is_named(self, mock_sleep):
        from secator.ai.llm import call_llm
        chunk = '{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "m", "choices": []}'
        body = f"data: {chunk}\n\ndata: [DONE]\n\n"
        with self._completion_from_body(body, "text/event-stream"), self.assertRaisesRegex(ValueError, "stream"):
            call_llm([{"role": "user", "content": "hi"}], "openai/m", api_base="https://gw2.example.com/v1", api_key="x")
        mock_sleep.assert_not_called()

    def test_call_llm_empty_choices_nothing_generated(self):
        from secator.ai.llm import call_llm
        body = {"id": "x", "object": "chat.completion", "created": 1, "model": "m", "choices": [],
                "usage": {"prompt_tokens": 57420, "completion_tokens": 0, "total_tokens": 57420}}
        with self._completion_from_body(body), self.assertRaisesRegex(ValueError, "generated nothing"):
            call_llm([{"role": "user", "content": "hi"}], "openai/m", api_base="https://gw3.example.com/v1", api_key="x")

    def test_call_llm_empty_choices_refusal_raises_refusal_error(self):
        from secator.ai.llm import LLMRefusalError, call_llm
        for extra in ({"stop_reason": "refusal"}, {"finish_reason": "content_filter"}):
            with self.subTest(extra=extra):
                body = {"id": "x", "object": "chat.completion", "created": 1, "model": "m", "choices": [],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5}, **extra}
                with self._completion_from_body(body), self.assertRaisesRegex(LLMRefusalError, "declined the main call"):
                    call_llm([{"role": "user", "content": "hi"}], "openai/m",
                             api_base=f"https://gw-{next(iter(extra.values()))}.example.com/v1", api_key="x")

    def test_call_llm_refusal_with_stop_details(self):
        from secator.ai.llm import LLMRefusalError, call_llm
        body = {"id": "x", "object": "chat.completion", "created": 1, "model": "m", "choices": [],
                "stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber", "explanation": "nope"},
                "usage": {"prompt_tokens": 9, "completion_tokens": 0, "total_tokens": 9}}
        with self._completion_from_body(body), self.assertRaises(LLMRefusalError) as ctx:
            call_llm([{"role": "user", "content": "hi"}], "openai/claude-opus-5-5",
                     api_base="https://gw5.example.com/v1", api_key="x")
        self.assertEqual(ctx.exception.category, "cyber")
        self.assertIn("declined the main call (cyber, nope)", str(ctx.exception))
        self.assertEqual(ctx.exception.usage["prompt_tokens"], 9)

    def test_call_llm_empty_choices_on_claude_is_a_probable_refusal(self):
        """An endpoint that drops the stop reason: empty choices, 0 output tokens."""
        from secator.ai.llm import LLMRefusalError, call_llm
        for i, model in enumerate(("openai/claude-opus-5-5", "openai/claude-sonnet-5-5")):
            with self.subTest(model=model):
                body = {"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "m", "choices": [],
                        "content": "secret text", "gateway_trace": "t-1",
                        "usage": {"prompt_tokens": 57420, "completion_tokens": 0, "total_tokens": 57420}}
                with self._completion_from_body(body), self.assertRaises(LLMRefusalError) as ctx:
                    call_llm([{"role": "user", "content": "hi"}], model,
                             api_base=f"https://gw-claude{i}.example.com/v1", api_key="x")
                msg = str(ctx.exception)
                self.assertIn("0 output tokens, 57420 prompt tokens", msg)
                self.assertIn("most likely a safety refusal", msg)
                self.assertIn("anthropic/<id>", msg)
                self.assertIn("'gateway_trace': 't-1'", msg)  # non-standard scalar fields are shown
                self.assertIn("chatcmpl-1", msg)
                self.assertNotIn("secret text", msg)  # never content

    def test_call_llm_empty_choices_on_other_model_keeps_generic_error(self):
        from secator.ai.llm import LLMRefusalError, call_llm
        body = {"id": "x", "object": "chat.completion", "created": 1, "model": "m", "choices": [],
                "usage": {"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5}}
        with self._completion_from_body(body), self.assertRaises(ValueError) as ctx:
            call_llm([{"role": "user", "content": "hi"}], "openai/qwen3", api_base="https://gw6.example.com/v1", api_key="x")
        self.assertNotIsInstance(ctx.exception, LLMRefusalError)
        self.assertIn("no choices", str(ctx.exception))

    def test_refusal_diagnostics_never_carry_model_output(self):
        from secator.ai.llm import LLMRefusalError, call_llm
        body = {"id": "x", "object": "chat.completion", "created": 1, "model": "m",
                "output_text": "SECRET MODEL TEXT", "note": "y" * 300,
                "choices": [{"index": 0, "finish_reason": "content_filter", "message": {
                    "role": "assistant", "content": None, "refusal": "SECRET REFUSAL",
                    "provider_specific_fields": {"thinking_blocks": [{"thinking": "SECRET THINKING"}]}}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5}}
        with self._completion_from_body(body), self.assertRaises(LLMRefusalError) as ctx:
            call_llm([{"role": "user", "content": "hi"}], "openai/m", api_base="https://gw8.example.com/v1", api_key="x")
        msg = str(ctx.exception)
        for secret in ("SECRET MODEL TEXT", "SECRET REFUSAL", "SECRET THINKING", "y" * 300):
            self.assertNotIn(secret, msg)
        self.assertIn("output_text", msg)  # key names are kept

    def test_call_llm_content_filter_choice_is_a_refusal(self):
        """The anthropic route maps stop_reason=refusal to an empty choice with
        finish_reason=content_filter."""
        from secator.ai.llm import LLMRefusalError, call_llm
        body = {"id": "x", "object": "chat.completion", "created": 1, "model": "m",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": None}, "finish_reason": "content_filter"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5}}
        with self._completion_from_body(body), self.assertRaisesRegex(LLMRefusalError, "content_filter"):
            call_llm([{"role": "user", "content": "hi"}], "openai/m", api_base="https://gw7.example.com/v1", api_key="x")

    def _real_litellm_completion(self):
        """Patch litellm.completion with the real one (mock_response, no network), so
        litellm's own per-model param validation runs; record each call's kwargs."""
        import litellm
        real, calls = litellm.completion, []

        def fake(**kwargs):
            calls.append(dict(kwargs))
            return real(**kwargs, mock_response="ok")
        return patch('litellm.completion', side_effect=fake), calls

    def test_call_llm_drops_temperature_for_reasoning_models(self):
        """Models that only take temperature=1 while reasoning (setup call uses 0, the
        main loop 0.7) no longer fail: litellm drops the temperature."""
        from secator.ai.llm import call_llm
        for model, temperature in (("gpt-6.1-terra", 0), ("claude-opus-5-5", 0.7)):
            with self.subTest(model=model):
                patcher, calls = self._real_litellm_completion()
                with patcher:
                    result = call_llm([{"role": "user", "content": "hi"}], model, temperature, api_key="x")
                self.assertEqual(result["content"], "ok")
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0]["drop_params"])

    def test_call_llm_forces_temperature_1_for_known_model_behind_openai_base(self):
        """`openai/<id>` through a custom base: litellm has no entry for it on the openai
        route, so the temperature is checked against the id's own provider entry, and set
        to 1 (the only value such models accept) when that entry rejects it."""
        from secator.ai.llm import call_llm
        for model, sent in (("openai/claude-opus-5-5", 1), ("openai/anthropic/claude-opus-5-5", 1),
                            ("openai/my-local-model", 0.7)):
            with self.subTest(model=model):
                patcher, calls = self._real_litellm_completion()
                with patcher:
                    call_llm([{"role": "user", "content": "hi"}], model, 0.7,
                             api_base="https://gw.example.com/v1", api_key="x")
                self.assertEqual(calls[0]["temperature"], sent)

    def test_call_llm_with_tools_on_unknown_reasoning_model(self):
        """A model litellm only knows by family under the `openai/` prefix: litellm
        rejects temperature=0.3 and tool_choice for it; the call still goes through
        with tools."""
        import litellm
        from litellm.utils import get_optional_params
        from secator.ai.llm import call_llm
        model = "openai/gpt-6.1-terra-2026-10-26"
        tools = [{"type": "function", "function": {
            "name": "f", "description": "d", "parameters": {"type": "object", "properties": {}}}}]
        self.assertIn("tools", litellm.get_supported_openai_params(model=model))
        with self.assertRaises(litellm.UnsupportedParamsError):
            get_optional_params(model=model.split("/", 1)[1], custom_llm_provider="openai", temperature=0.3)
        patcher, calls = self._real_litellm_completion()
        with patcher:
            result = call_llm([{"role": "user", "content": "hi"}], model, 0.3,
                              api_base="https://gw.example.com/v1", api_key="x", tools=tools)
        self.assertEqual(result["content"], "ok")
        self.assertEqual(calls[0]["tools"], tools)
        self.assertNotIn("tool_choice", calls[0])
        sent = get_optional_params(
            model=model.split("/", 1)[1], custom_llm_provider="openai",
            temperature=0.3, tools=tools, drop_params=True)
        self.assertEqual(sent["tools"], tools)
        self.assertNotIn("temperature", sent)

    def test_call_llm_tool_messages_have_no_name(self):
        """Tool messages go out without `name` (not in the Chat Completions schema);
        the caller's history keeps it."""
        from secator.ai.llm import call_llm
        messages = [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "f", "arguments": "{}"}},
                # no result: the orphan repair inserts one (with a name) before sending
                {"id": "call_2", "type": "function", "function": {"name": "g", "arguments": "{}"}},
            ]},
            {"role": "tool", "tool_call_id": "call_1", "name": "f", "content": "done"},
        ]
        patcher, calls = self._real_litellm_completion()
        with patcher:
            result = call_llm(messages, "openai/gpt-6.1", api_base="https://gw.example.com/v1", api_key="x")
        self.assertEqual(result["content"], "ok")
        sent_tools = [m for m in calls[0]["messages"] if m["role"] == "tool"]
        self.assertEqual([m["tool_call_id"] for m in sent_tools], ["call_1", "call_2"])
        self.assertEqual(sent_tools[0], {"role": "tool", "tool_call_id": "call_1", "content": "done"})
        self.assertNotIn("name", sent_tools[1])
        self.assertEqual(messages[2]["name"], "f")

    def test_call_llm_tool_call_turn_empty_content_sent_as_none(self):
        """A saved history may hold `content: ""` on a tool-call turn: it goes out as
        None, so converters do not read it as a text message and drop the calls."""
        from secator.ai.llm import call_llm
        messages = [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "stop", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
            {"role": "user", "content": "next"},
        ]
        patcher, calls = self._real_litellm_completion()
        with patcher:
            call_llm(messages, "openai/gpt-6.1", api_base="https://gw.example.com/v1", api_key="x")
        self.assertIsNone(calls[0]["messages"][1]["content"])
        self.assertEqual(messages[1]["content"], "")

    def test_call_llm_keeps_supported_temperature(self):
        """A model that accepts the temperature gets it on the first and only call."""
        from secator.ai.llm import call_llm
        patcher, calls = self._real_litellm_completion()
        with patcher:
            call_llm([{"role": "user", "content": "hi"}], "claude-sonnet-4-5", 0.7, api_key="x")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["temperature"], 0.7)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestPromptUserAllChoices(unittest.TestCase):
    """Tests for the 'All of the above' option in prompt_user."""

    @patch('secator.rich.InteractiveMenu')
    @patch('secator.definitions.IN_WORKER', False)
    def test_all_choices_not_shown_with_single_choice(self, mock_menu_class):
        """All of the above should not appear with only 1 choice."""
        from secator.ai.interactivity import prompt_user
        from secator.ai.history import ChatHistory

        mock_menu = MagicMock()
        mock_menu.show.return_value = (0, "")  # Select first option
        mock_menu_class.return_value = mock_menu

        history = ChatHistory()
        history.set_system("system")

        prompt_user(history, choices=["Single choice"])

        # Check options passed to InteractiveMenu
        call_args = mock_menu_class.call_args
        options = call_args[0][1]  # Second positional arg is options list
        labels = [opt["label"] for opt in options]

        self.assertNotIn("All of the above", labels)

    @patch('secator.rich.InteractiveMenu')
    @patch('secator.definitions.IN_WORKER', False)
    def test_all_choices_shown_with_multiple_choices(self, mock_menu_class):
        """All of the above should appear with 2+ choices."""
        from secator.ai.interactivity import prompt_user
        from secator.ai.history import ChatHistory

        mock_menu = MagicMock()
        mock_menu.show.return_value = (0, "")
        mock_menu_class.return_value = mock_menu

        history = ChatHistory()
        history.set_system("system")

        prompt_user(history, choices=["Choice A", "Choice B"])

        call_args = mock_menu_class.call_args
        options = call_args[0][1]
        labels = [opt["label"] for opt in options]

        self.assertIn("All of the above", labels)

    @patch('secator.rich.InteractiveMenu')
    @patch('secator.definitions.IN_WORKER', False)
    def test_all_choices_position_after_llm_choices(self, mock_menu_class):
        """All of the above should appear after LLM choices, before defaults."""
        from secator.ai.interactivity import prompt_user
        from secator.ai.history import ChatHistory

        mock_menu = MagicMock()
        mock_menu.show.return_value = (0, "")
        mock_menu_class.return_value = mock_menu

        history = ChatHistory()
        history.set_system("system")

        prompt_user(history, choices=["Choice A", "Choice B", "Choice C"])

        call_args = mock_menu_class.call_args
        options = call_args[0][1]
        labels = [opt["label"] for opt in options]

        # Expected order: Choice A, Choice B, Choice C, All of the above, Continue, Summarize, Exit
        all_idx = labels.index("All of the above")
        self.assertEqual(all_idx, 3)  # After 3 LLM choices

    @patch('secator.rich.InteractiveMenu')
    @patch('secator.definitions.IN_WORKER', False)
    def test_all_choices_formats_message_correctly(self, mock_menu_class):
        """Selecting All of the above should format all choices into numbered list."""
        from secator.ai.interactivity import prompt_user
        from secator.ai.history import ChatHistory

        choices = ["Scan for ports", "Enumerate subdomains"]

        mock_menu = MagicMock()
        # Simulate selecting "All of the above" (index 2 with 2 choices)
        mock_menu.show.return_value = (2, "")
        mock_menu_class.return_value = mock_menu

        history = ChatHistory()
        history.set_system("system")

        result = prompt_user(history, choices=choices, max_iterations=10)

        expected = "Do all of the following: 1) Scan for ports, 2) Enumerate subdomains"
        self.assertEqual(result["answer"], expected)

    @patch('secator.rich.InteractiveMenu')
    @patch('secator.definitions.IN_WORKER', False)
    def test_all_choices_with_extra_instructions(self, mock_menu_class):
        """Extra user input should be appended to the message."""
        from secator.ai.interactivity import prompt_user
        from secator.ai.history import ChatHistory

        choices = ["Choice A", "Choice B"]

        mock_menu = MagicMock()
        mock_menu.show.return_value = (2, "focus on main domain")
        mock_menu_class.return_value = mock_menu

        history = ChatHistory()
        history.set_system("system")

        result = prompt_user(history, choices=choices)

        expected = "Do all of the following: 1) Choice A, 2) Choice B. Additional instructions: focus on main domain"
        self.assertEqual(result["answer"], expected)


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

    def test_call_llm_preemptively_repairs_orphan_tool_use(self):
        """call_llm should repair orphan tool_use blocks before the first API call."""
        from secator.ai.llm import call_llm

        ok_response = MagicMock()
        ok_response.choices = [MagicMock(message=MagicMock(content="ok", tool_calls=None))]
        ok_response.usage = None

        messages = [
            self._assistant_with_tool_calls("toolu_orphan"),
            {"role": "user", "content": "Continue"},
        ]

        with patch('litellm.completion', return_value=ok_response) as mock_completion:
            result = call_llm(messages, "claude")

        self.assertEqual(result["content"], "ok")
        self.assertEqual(mock_completion.call_count, 1)
        sent_messages = mock_completion.call_args.kwargs["messages"]
        tool_msgs = [m for m in sent_messages if m.get("role") == "tool"]
        self.assertEqual(len(tool_msgs), 1)
        self.assertEqual(tool_msgs[0]["tool_call_id"], "toolu_orphan")

    def test_call_llm_retries_with_repair_on_error(self):
        """If Anthropic rejects with orphan tool_use error, call_llm repairs and retries without sleep."""
        import litellm
        from secator.ai.llm import call_llm

        ok_response = MagicMock()
        ok_response.choices = [MagicMock(message=MagicMock(content="ok", tool_calls=None))]
        ok_response.usage = None

        err = litellm.BadRequestError(
            message="AnthropicException - tool_use ids were found without tool_result blocks",
            model="claude", llm_provider="anthropic",
        )

        # Messages start clean (so pre-emptive repair is a no-op), but we mutate
        # them between calls so the retry-branch repair has work to do.
        messages = [{"role": "user", "content": "hi"}]
        sleep_calls = []

        def completion_side_effect(**kwargs):
            if not sleep_calls:  # first call: inject orphan, then raise
                kwargs["messages"].insert(0, self._assistant_with_tool_calls("toolu_late"))
                sleep_calls.append(1)
                raise err
            return ok_response

        with patch('litellm.completion', side_effect=completion_side_effect), \
                patch('time.sleep') as mock_sleep:
            result = call_llm(messages, "claude")

        self.assertEqual(result["content"], "ok")
        mock_sleep.assert_not_called()  # repair branch should skip the backoff sleep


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
        from secator.ai.tools.runners import _sanitized_env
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
        from secator.ai.tools.runners import _denied_secret_read
        for cmd in (
            "cat /home/secator/.secator/config.yml",
            "cat ~/.secator/config.yaml",
            "grep mongo ~/.secator/.env",
            "cat /proc/1/environ",
            "cat /proc/self/environ | tr '\\0' '\\n'",
        ):
            self.assertIsNotNone(_denied_secret_read(cmd), cmd)

    def test_allows_legit_reads(self):
        from secator.ai.tools.runners import _denied_secret_read
        for cmd in (
            "cat ~/.secator/reports/Test_lab/tasks/0/.outputs/CVE-2021-41773/Dockerfile",
            "curl http://target/etc/passwd",
            "ls -la",
        ):
            self.assertIsNone(_denied_secret_read(cmd), cmd)

    def test_scrubs_connection_string_and_key_values(self):
        from secator.ai.tools.runners import _scrub_secrets
        env = {"SECATOR_ADDONS_MONGODB_URL": "mongodb://secator:s3cr3tpw@mongo-svc:27017?authSource=admin",
               "OPENAI_API_KEY": "sk-abcdef123456"}
        with patch("os.environ", env):
            out = _scrub_secrets(
                "url=mongodb://secator:s3cr3tpw@mongo-svc:27017?authSource=admin key=sk-abcdef123456 "
                "broker=amqp://user:pass@rabbit:5672//")
        self.assertNotIn("s3cr3tpw", out)
        self.assertNotIn("sk-abcdef123456", out)
        self.assertNotIn("user:pass", out)   # credentialed URL redacted even if not in env
        self.assertIn("[REDACTED]", out)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestParseTextToolCalls(unittest.TestCase):
    """Tests for recovering text/Hermes-style <tool_call> blocks from content."""

    def test_parses_xml_style_block_and_dispatches(self):
        from secator.ai.llm import parse_text_tool_calls
        from secator.ai.tools import tool_call_to_action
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
        # And the recovered call dispatches through the normal action path.
        action = tool_call_to_action(tc.function.name, args)
        self.assertIsNotNone(action)
        self.assertEqual(action["action"], "task")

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
        from secator.ai.llm import format_llm_status
        by_role = {"system": 10, "user": 20, "assistant": 0, "tool": 0, "total": 30}
        msg = format_llm_status(30, 200000, by_role, model="openai/claude-opus-5-5")
        self.assertNotIn("openai/", msg)
        self.assertLess(msg.index("claude-opus-5-5"), msg.index("[dim red]"))
        self.assertNotIn("claude", format_llm_status(30, 200000, by_role))
