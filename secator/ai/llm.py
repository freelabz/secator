"""Model calls: litellm setup, call_llm, text tool-call parsing."""
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple


from secator.ai import endpoint
from secator.ai.history import _repair_orphan_tool_uses, output_token_reservation
from secator.config import CONFIG
from secator.output_types import Error, Warning
from secator.rich import console

MAX_ATTEMPTS = 3
_OUTPUT_TOKENS_CEILING = 65_536   # most a length-truncated empty reply is retried up to (reasoning models)
_llm_initialized = False


def init_llm(api_key: Optional[str] = None):
	"""Set the API key of this call, and configure litellm logging on the first one."""
	global _llm_initialized
	import litellm

	# litellm.api_key is process-wide: an earlier key must not reach the provider of a key-less call.
	litellm.api_key = api_key or None
	if _llm_initialized:
		return
	if "litellm.debug" not in CONFIG.debug:
		litellm.suppress_debug_info = True
		litellm.set_verbose = False
		litellm.json_logs = True
	if "litellm" in CONFIG.debug:
		from secator.ai.debug import _debug_callbacks
		litellm.callbacks = _debug_callbacks()
	_llm_initialized = True


@dataclass
class Reply:
	"""What a model call came to: an answer, or why there is none."""
	content: str = ''
	tool_calls: list = field(default_factory=list)
	usage: dict = field(default_factory=dict)
	model: str = ''
	# end | tools | length | refusal | overflow | rate_limit | auth | connection | blocked | unavailable | error
	stop: str = 'end'
	error: str = ''      # why there is no answer
	category: str = ''   # refusal: what the provider says it declined for
	retry_after: float = 0   # rate_limit: seconds the provider asks to wait, 0 when it says none


_REFUSAL_ADVICE = ('Retrying sends the same request. Use another model, or set a fallback model '
                   '(`--fallback-model` / addons.ai.fallback_model) to retry declined turns on it.')

# Response fields that can carry model output: only their key names are ever reported.
_OUTPUT_KEY_RE = re.compile(r'content|text|message|refusal|thinking|reasoning|output|choices', re.I)


def _response_diagnostics(raw):
	"""A response's non-content fields: key names, stop reasons, usage, ids and short scalar extras."""
	kept = ('usage', 'stop_details', 'error')
	diag = {'keys': sorted(k for k in raw if k != 'original_response')}
	diag.update({
		k: v for k, v in raw.items()
		if v not in (None, '', [], {}) and not _OUTPUT_KEY_RE.search(k) and (
			k in kept or isinstance(v, (int, float, bool)) or (isinstance(v, str) and len(v) <= 100))})
	for choice in raw.get('choices') or []:
		message = choice.get('message') or {}
		diag.update({
			'choice_keys': sorted(choice), 'message_keys': sorted(message),
			'finish_reason': choice.get('finish_reason'),
			'provider_specific_field_keys': sorted(message.get('provider_specific_fields') or {})})
	return diag


def _response_shape_hint(text):
	"""Why a response (its raw keys or body, as text) is not an OpenAI chat completion, or ''."""
	if "'stop_reason'" in text and "'content'" in text:
		return 'it looks like the Anthropic Messages format: route the model as anthropic/<id> with the same api_base'
	if 'data: {' in text:
		return 'the endpoint answered this non-streaming request with a stream (SSE)'
	return ''


_EMPTY = {
	'length': ('length', 'response truncated (finish_reason=length) — the model hit its output-token cap'),
	'refusal': ('refusal', 'The model declined this turn (finish_reason=refusal).'),
	'content_filter': ('refusal', (
		"The model provider's content filter blocked this response (finish_reason=content_filter) — intermittent, "
		"route-dependent moderation, not a secator or tool-calling issue. Refine your request (or switch model) "
		"and I'll continue.")),
}


def _no_answer(response, model, purpose, usage, finish_reason):
	"""The reply for a response with no text and no tool call, with the response fields that say why."""
	raw = response.model_dump() if hasattr(response, 'model_dump') else {}
	billed = raw.get('usage') or {}
	stop_details = raw.get('stop_details') if isinstance(raw.get('stop_details'), dict) else {}
	reason = (raw.get('choices') or [{}])[-1].get('finish_reason') or raw.get('stop_reason') or raw.get('finish_reason')
	diag = str(_response_diagnostics(raw))[:1500]

	def reply(stop, error, category=''):  # `usage`: a call that produced nothing is billed like any other
		return Reply(usage=usage, model=model, stop=stop, error=error, category=category)

	# A declined request (Anthropic: HTTP 200, stop_reason=refusal, no answer; LiteLLM's anthropic
	# route maps it to finish_reason=content_filter) is answered the same way on every retry.
	if reason in ('refusal', 'content_filter') or stop_details.get('type') == 'refusal':
		category = stop_details.get('category')
		why = ', '.join(str(x) for x in (category or reason, stop_details.get('explanation')) if x)
		note = ' A router\'s content filter can be intermittent and route-dependent.' if reason == 'content_filter' else ''
		return reply('refusal', (
			f"Model {model} declined the {purpose} call ({why}): no answer was generated.{note} {_REFUSAL_ADVICE} "
			f"Response: {diag}"), category or '')
	if response.choices:
		stop, error = _EMPTY.get(finish_reason, (
			'end', f"empty response from the provider (finish_reason={finish_reason or 'unknown'})"))
		return reply(stop, error, finish_reason if stop == 'refusal' else '')
	# Claude models answer a safety refusal with no output; an OpenAI-compatible endpoint
	# that drops the stop reason turns it into an empty `choices` list.
	if billed.get('completion_tokens') == 0 and 'claude' in model:
		return reply('refusal', (
			f"Model {model} returned nothing for the {purpose} call (0 output tokens, "
			f"{billed.get('prompt_tokens')} prompt tokens): most likely a safety refusal (e.g. Anthropic's "
			f"cyber classifier) whose stop reason the endpoint did not pass on. {_REFUSAL_ADVICE} If the endpoint "
			"also serves the Anthropic Messages API, routing the model as anthropic/<id> with the same api_base "
			f"keeps the refusal category. Response: {diag}"))
	hint = _response_shape_hint(str(sorted(raw)))
	if not hint and billed.get('completion_tokens') == 0:
		hint = ('the model generated nothing (0 output tokens): a refusal or an upstream error the endpoint '
		        'did not pass on. Set LITELLM_LOG=DEBUG to see the raw response')
	# Named a ValueError, like every other response that is not a chat completion.
	return reply('error', (
		f"ValueError: LLM returned no choices for model {model} ({purpose} call)" + (f": {hint}" if hint else '')
		+ f". Response: {diag}"))


# Overflow messages LiteLLM's own check misses, e.g. an endpoint answering 5xx for a negative
# `max_tokens` it computed as window - prompt, or Anthropic's "prompt is too long".
_CONTEXT_OVERFLOW_RE = re.compile(r'max[_ ]?tokens must be (positive|at least 1)|prompt is too long', re.I)


def _is_context_overflow(error):
	from litellm.litellm_core_utils.exception_mapping_utils import ExceptionCheckers
	text = str(error)
	return bool(ExceptionCheckers.is_error_str_context_window_exceeded(text) or _CONTEXT_OVERFLOW_RE.search(text))


def _overflow_error(error, model):
	import litellm
	return litellm.ContextWindowExceededError(
		message=str(error), model=model, llm_provider=getattr(error, 'llm_provider', ''))


# The name a tool call without one is stored and answered under: providers reject a call with no name in every
# later request, and the model is told to call again (see the pipeline).
UNNAMED_TOOL = 'unnamed_tool'


def _named(name):
	"""Whether a tool call has a name a provider accepts."""
	return isinstance(name, str) and bool(name)


def _merge_choices(choices):
	"""(content, tool_calls, finish_reason) of all ``choices`` (we never ask for ``n`` > 1)."""
	content = '\n\n'.join(c.message.content for c in choices if c.message.content)
	tool_calls, seen, ids = [], set(), set()
	for tc in (tc for c in choices for tc in (getattr(c.message, 'tool_calls', None) or [])):
		if not _named(tc.function.name):  # an endpoint fault, seen on parallel calls
			tc.function.name = UNNAMED_TOOL
		call = (tc.id, tc.function.name, tc.function.arguments)
		if tc.id is not None and call in seen:  # an endpoint ignoring `n` could repeat a call
			continue
		seen.add(call)
		if tc.id in ids:  # two different calls under one id: each needs a result of its own
			tc.id = f"{tc.id}_{len(tool_calls)}"
		ids.add(tc.id)
		tool_calls.append(tc)
	return content, tool_calls, getattr(choices[-1], 'finish_reason', None)


# Error of an endpoint that lost the tool calls of an assistant message with text.
_LOST_TOOL_CALLS_RE = re.compile(r'No tool call found for function call output', re.I)

# API bases (`openai/` route) that answered it: their requests are split from then on.
_SPLIT_TOOL_CALL_BASES = set()


def _split_text_and_tool_calls(messages):
	"""Replay an assistant turn with both text and tool calls as two assistant messages."""
	out = []
	for msg in messages:
		if msg.get("role") == "assistant" and msg.get("tool_calls") and msg.get("content"):
			out.append({"role": "assistant", "content": msg["content"]})
			msg = {**msg, "content": None}
		out.append(msg)
	return out


def _split_after(error, kwargs):
	"""Split text + tool-call turns once the endpoint said it lost their calls; whether to retry."""
	if not kwargs["model"].startswith('openai/') or not _LOST_TOOL_CALLS_RE.search(str(error)):
		return False
	split = _split_text_and_tool_calls(kwargs["messages"])
	if len(split) == len(kwargs["messages"]):
		return False
	kwargs["messages"] = split
	_SPLIT_TOOL_CALL_BASES.add(kwargs["api_base"] or '')
	console.print(Warning(message=(
		"The endpoint lost the tool calls of a reply with text: sending such replies as a text "
		"message then a tool-call message from now on.")))
	return True


def _provider_messages(messages, model, api_base):
	"""Copies of the messages in the shape providers accept."""
	# Without the `_` keys ChatHistory keeps: some providers reject unknown keys, or answer with an empty reply.
	out = [{k: v for k, v in m.items() if not str(k).startswith('_')} for m in messages]
	# litellm needs a `content` key on every assistant message. On a tool-call turn "" becomes
	# None too: some Chat-to-Responses converters read "" as text and drop the calls.
	for msg in out:
		if msg.get("role") == "assistant" and ("content" not in msg or (msg.get("tool_calls") and msg["content"] == "")):
			msg["content"] = None
	for msg in out:  # a nameless call stored by an earlier version
		if msg.get("role") == "assistant" and any(not _named((tc.get("function") or {}).get("name"))
		                                          for tc in msg.get("tool_calls") or []):
			msg["tool_calls"] = [tc if _named((tc.get("function") or {}).get("name")) else
			                     {**tc, "function": {**(tc.get("function") or {}), "name": UNNAMED_TOOL}}
			                     for tc in msg["tool_calls"]]
	_repair_orphan_tool_uses(out)
	# Strict OpenAI-compatible endpoints reject `name` on tool messages.
	for msg in out:
		if msg.get("role") == "tool":
			msg.pop("name", None)
	if model.startswith('openai/') and (api_base or '') in _SPLIT_TOOL_CALL_BASES:
		return _split_text_and_tool_calls(out)
	return out


def _accepted_temperature(model, temperature):
	"""The temperature to send: 1 for a model behind an OpenAI-compatible base that rejects any other."""
	import litellm
	# drop_params knows only the route's own models: through an OpenAI-compatible base
	# (`openai/<id>`), ask LiteLLM about the id under its own provider instead.
	provider = _model_info(model).get('litellm_provider')
	if not model.startswith('openai/') or provider in (None, 'openai'):
		return temperature
	try:
		sent = litellm.utils.get_optional_params(
			model=model.split('/')[-1], custom_llm_provider=provider, temperature=temperature)
	except litellm.UnsupportedParamsError:
		return 1
	except Exception:  # noqa: BLE001 - unknown to LiteLLM: send the temperature as asked
		return temperature
	# Dropped quietly when LITELLM_DROP_PARAMS is set: such models (reasoning models) accept only 1.
	return temperature if 'temperature' in sent else 1


def _completion(kwargs, on_text):
	"""One litellm.completion. With ``on_text``, streamed: ``on_text(text so far)`` as the reply is written, then
	the chunks are built into the same response a plain call returns (content, tool calls, usage)."""
	import litellm
	if on_text is None:
		return litellm.completion(**kwargs)
	chunks, text = [], ""
	on_text("")   # a retried call writes its reply again from the start
	deadline = time.monotonic() + CONFIG.addons.ai.request_timeout   # the whole call, not each read
	stream = litellm.completion(**kwargs, stream=True, stream_options={"include_usage": True})
	if not hasattr(stream, "__next__"):   # an endpoint (or stand-in) that answered in one piece
		return stream
	for chunk in stream:
		if time.monotonic() > deadline:   # a stream that keeps sending: the same failure as a call that hangs
			raise litellm.Timeout(
				f"no complete reply within {CONFIG.addons.ai.request_timeout}s", model=kwargs.get("model", ""),
				llm_provider="")
		chunks.append(chunk)
		delta = chunk.choices[0].delta.content if chunk.choices else None
		if delta:
			text += delta
			on_text(text)
	return litellm.stream_chunk_builder(chunks, messages=kwargs["messages"])


def _complete(kwargs, purpose, use_oauth2, wait, notify, on_text=None):
	"""litellm.completion with retries: transient errors back off, a transcript the endpoint mangles is split."""
	import litellm
	model = kwargs["model"]
	retryable = (
		litellm.InternalServerError, litellm.RateLimitError, litellm.ServiceUnavailableError,
		litellm.APIConnectionError, litellm.APIError, litellm.Timeout)
	oauth2_retried = sse_retried = False
	for attempt in range(1, MAX_ATTEMPTS + 1):
		last = attempt == MAX_ATTEMPTS
		try:
			return _completion(kwargs, on_text)
		except litellm.BadRequestError as e:
			# A 400 is not retried, unless splitting the transcript can fix it.
			if not last and _split_after(e, kwargs):
				continue
			if not _is_content_block(e):  # a content block is reported separately; the 400 wording would mislead
				console.print(Error(message=f"LLM call failed with non-retryable 400: {e}"))
			if not isinstance(e, litellm.ContextWindowExceededError) and _is_context_overflow(e):
				raise _overflow_error(e, model) from e
			raise
		except retryable as e:
			if not last and _split_after(e, kwargs):
				continue
			hint = _response_shape_hint(str(e))
			if hint:
				# A non-streaming request the endpoint answered with an SSE stream (some OpenRouter routes do
				# this): do the stream it wants ONCE — the chunks build the same response — instead of failing.
				if on_text is None and not sse_retried and 'SSE' in hint:
					sse_retried = True
					notify(Warning(message=f"{model}: endpoint streamed a non-streaming reply; retrying as a stream."))
					try:
						return _completion(kwargs, lambda *_: None)
					except Exception:  # noqa: BLE001 - the stream failed too: fall through to the clear error below
						pass
				# retrying the non-streaming call gets the same body
				raise ValueError(f"LLM response for model {model} ({purpose} call) is not an OpenAI chat completion: {hint}") from e
			# A prompt over the window fails the same way on every retry: let the caller trim it.
			if _is_context_overflow(e):
				raise _overflow_error(e, model) from e
			# A content block fails the same way on every retry too: let the caller fail over at once.
			if _is_content_block(e):
				raise
			if last:
				raise
			delay = 2 ** attempt
			notify(Warning(
				message=f"LLM call failed (attempt {attempt}/{MAX_ATTEMPTS}): {e}. Retrying in {delay}s..."))
			wait(delay)
		except litellm.AuthenticationError:
			if use_oauth2 and not oauth2_retried and not last:
				# Token revoked or expired early: refetch once and retry.
				oauth2_retried = True
				kwargs["api_key"] = endpoint._oauth2_tokens.get(force=True)
				continue
			if use_oauth2:
				console.print(Error(message='Check addons.ai.oauth2_client_id / oauth2_client_secret / oauth2_scope'))
			raise


def _sum_usage(a, b):
	"""Two usage values summed; None (not reported) when neither is."""
	return None if a is None and b is None else (a or 0) + (b or 0)


def _usage(response, model, messages, content, tool_calls):
	"""Usage of a reply, cache split and reported cost included; counted here when it reports none."""
	import litellm
	usage = getattr(response, 'usage', None)
	if usage:
		reported = getattr(usage, 'cost', None)
		cost = provider_cost = float(reported) if isinstance(reported, (int, float)) else None
		if cost is None:
			try:
				cost = litellm.completion_cost(completion_response=response)
			except Exception:
				cost = None
		prompt, completion = getattr(usage, "prompt_tokens", None), getattr(usage, "completion_tokens", None)
		details = getattr(usage, 'prompt_tokens_details', None)
		# Prompt tokens include the ones read from the cache and written to it.
		return {
			"tokens": usage.total_tokens or (prompt or 0) + (completion or 0),
			"prompt_tokens": prompt, "completion_tokens": completion,
			"cached_tokens": getattr(details, 'cached_tokens', None) or 0,
			"cache_write_tokens": getattr(details, 'cache_write_tokens', None) or 0,
			"cost": cost, "provider_cost": provider_cost}

	def count(**kw):
		try:
			return litellm.token_counter(model=model, **kw) or 0
		except Exception:
			return 0

	# Counted with litellm's tokenizer: no call goes unmetered.
	prompt = count(messages=messages)
	completion = count(text=(content or "") + "".join(f" {tc.function.name} {tc.function.arguments}" for tc in tool_calls))
	console.print(Warning(message=f"LLM response missing usage; estimated ~{prompt + completion} tokens for metering."))
	return {"tokens": prompt + completion, "prompt_tokens": prompt, "completion_tokens": completion, "cached_tokens": 0,
	        "cache_write_tokens": 0, "cost": None, "provider_cost": None}


def call_llm(messages: List[Dict], model: str, temperature: float = 0.7, api_base: Optional[str] = None,
             api_key: Optional[str] = None, tools: Optional[List[Dict]] = None, purpose: str = 'main',
             wait=time.sleep, notify=console.print, on_text=None, output_caps: Optional[Dict] = None) -> Reply:
	"""One model call. Never raises: a failure is a ``Reply`` whose ``stop`` says which.

	``purpose`` names the call in errors; ``wait(seconds)`` is the pause between the retries of a transient error,
	each announced with ``notify(warning)``. With ``on_text``, the reply is streamed: ``on_text(text so far)``.
	``output_caps`` (the run's): ``(api_base, model)`` -> the output cap a length retry raised, used by later calls.
	"""
	try:
		return _call(messages, model, temperature, api_base, api_key, tools, purpose, wait, notify, on_text,
		             {} if output_caps is None else output_caps)
	except Exception as e:  # noqa: BLE001
		return _failure(e, model)


# A provider message that re-sending the same content will only hit again (a safety/cybersecurity
# content block): fail over to the fallback model at once, with no retries. Matched as whole words, and
# "blocked"/"blocking" rather than a bare "block", so unrelated text ("a code block", "tool_result blocks")
# does not trip it.
_CONTENT_BLOCK_RE = re.compile(r'\b(?:blocked|blocking|flagged|cybersecurity|safeguards?)\b', re.I)


def _is_content_block(error):
	"""Whether an error's message is a provider content block (the same content will be blocked again)."""
	return bool(_CONTENT_BLOCK_RE.search(str(error)))


def _failure(error, model):
	"""The reply that stands for a failed call."""
	import litellm
	text = str(error)
	# Timeout subclasses APIConnectionError but means the model did not answer, not that it is unreachable:
	# classify it (and the other "model cannot serve this now" errors) as unavailable, before connection.
	unavailable = (litellm.NotFoundError, litellm.ServiceUnavailableError, litellm.InternalServerError, litellm.Timeout)
	kinds = (
		(litellm.ContextWindowExceededError, 'overflow'), (litellm.RateLimitError, 'rate_limit'),
		(litellm.AuthenticationError, 'auth'), (unavailable, 'unavailable'), (litellm.APIConnectionError, 'connection'))
	stop = next((kind for cls, kind in kinds if isinstance(error, cls)), 'error')
	# Some litellm versions report a connection failure as a server error.
	if stop == 'unavailable' and isinstance(error, litellm.InternalServerError) and 'connection error' in text.lower():
		stop = 'connection'
	# A bare APIError (e.g. an "overloaded" 529) that is none of the above is also the model being unavailable.
	if stop == 'error' and isinstance(error, litellm.APIError) and not isinstance(error, litellm.BadRequestError):
		stop = 'unavailable'
	# A content block: re-sending is pointless, so fail over at once. Checked after the class, so an explicit
	# window overflow still drives trimming even if its message happens to mention a blocked/flagged word.
	if stop != 'overflow' and _is_content_block(error):
		return Reply(model=model, stop='blocked', error=text)
	if stop in ('overflow', 'error', 'unavailable'):
		name = type(error).__name__
		text = f'{name}: {text}' if text else name
	return Reply(model=model, stop=stop, error=text, retry_after=_retry_after(error) if stop == 'rate_limit' else 0)


def _retry_after(error):
	"""The seconds of a ``retry-after`` header on a rate-limited response, 0 when there is none."""
	try:
		# litellm keeps the provider's headers on the error when the response it maps to has none.
		headers = getattr(error, 'litellm_response_headers', None) or error.response.headers
		seconds = float(headers['retry-after'])
	except (AttributeError, KeyError, TypeError, ValueError):  # absent, or an HTTP date: the caller's own backoff applies
		return 0
	return seconds if seconds > 0 else 0  # NaN too


def _call(messages, model, temperature, api_base, api_key, tools, purpose, wait, notify, on_text, output_caps):
	init_llm(api_key=api_key)
	cap_key = (api_base or '', model)
	kwargs = dict(
		model=model,
		messages=_provider_messages(messages, model, api_base),
		temperature=_accepted_temperature(model, temperature),
		# Let litellm drop params the model rejects instead of raising, e.g. a
		# temperature other than 1 while reasoning / thinking is active.
		drop_params=True,
		api_base=api_base,
		# Always set: without it, some OpenAI-compatible endpoints compute it as window - prompt.
		max_tokens=(output_caps.get(cap_key) or _model_info(model).get('max_output_tokens')
		            or output_token_reservation()),
		# A stalled connection fails (and is retried) instead of holding the run for litellm's default of 6000s.
		timeout=CONFIG.addons.ai.request_timeout,
	)
	# OAuth2: (re)checked on every call so a long run never sends an expired token.
	use_oauth2 = endpoint._uses_oauth2(api_base, api_key)
	if use_oauth2:
		if endpoint._normalize_api_base(api_base)[1]:
			raise ValueError('addons.ai.api_base must be https:// (http:// only for a bare localhost host) with OAuth2.')
		kwargs["api_key"] = endpoint._oauth2_tokens.get()
	if tools is not None:
		kwargs["tools"] = tools  # tool_choice left unset: "auto" is the default with tools

	response = _complete(kwargs, purpose, use_oauth2, wait, notify, on_text)
	content, tool_calls, finish_reason = _merge_choices(response.choices) if response.choices else ('', [], None)
	# A reasoning model can spend its whole output budget thinking and return nothing with finish_reason=length.
	# Re-sending the same cap only truncates again, so give it more room once before counting an empty reply.
	truncated = None
	if finish_reason == 'length' and not content and not tool_calls and kwargs['max_tokens'] < _OUTPUT_TOKENS_CEILING:
		truncated = _usage(response, model, kwargs["messages"], content, tool_calls)   # generated: it is billed too
		kwargs['max_tokens'] = min(kwargs['max_tokens'] * 3, _OUTPUT_TOKENS_CEILING)
		notify(Warning(message=(
			f"{model}: reply truncated with no content (reasoning filled the output budget) — "
			f"retrying with max_tokens={kwargs['max_tokens']}.")))
		response = _complete(kwargs, purpose, use_oauth2, wait, notify, on_text)
		content, tool_calls, finish_reason = _merge_choices(response.choices) if response.choices else ('', [], None)
		if content or tool_calls:
			output_caps[cap_key] = kwargs['max_tokens']   # later calls of the run do not truncate (and pay) again
	usage = _usage(response, model, kwargs["messages"], content, tool_calls)
	if truncated:
		usage = {key: _sum_usage(value, truncated.get(key)) for key, value in usage.items()}
	if tools and not tool_calls:
		tool_calls, content = parse_text_tool_calls(content)
	if content or tool_calls:
		stop = 'tools' if tool_calls else 'length' if finish_reason == 'length' else 'end'
		return Reply(content or '', tool_calls, usage, model, stop)
	return _no_answer(response, model, purpose, usage, finish_reason)


# Some models write their tool calls as text (`<tool_call>` blocks) in the reply content.
_TOOL_CALL_BLOCK_RE = re.compile(r'<tool_call>\s*(.*?)\s*</tool_call>', re.DOTALL | re.IGNORECASE)
_FUNCTION_RE = re.compile(r'<function=([^>\s]+)\s*>', re.IGNORECASE)
_PARAM_RE = re.compile(
	r'<parameter=([^>\s]+)\s*>(.*?)(?=<parameter=|</parameter>|</function>|</tool_call>|\Z)',
	re.DOTALL | re.IGNORECASE,
)


def _json_or_text(raw):
	"""``raw`` parsed as JSON when it is JSON, else as is."""
	try:
		return json.loads(raw)
	except (ValueError, TypeError):
		return raw


def _parse_tool_call_block(block: str, index: int):
	"""A tool call from one ``<tool_call>`` body (XML-style or JSON), shaped like a native one; None if unparseable."""
	fn = _FUNCTION_RE.search(block)
	if fn:
		name = fn.group(1).strip()
		args = {key.strip(): _json_or_text(raw.strip()) for key, raw in _PARAM_RE.findall(block)}
	else:
		data = _json_or_text(block.strip())
		if not isinstance(data, dict):
			return None
		name = data.get("name") or data.get("function")
		args = data.get("arguments") or data.get("parameters") or {}
		if isinstance(args, str):
			args = _json_or_text(args)
	if not name:
		return None
	function = SimpleNamespace(name=name, arguments=json.dumps(args))
	# Unique over the conversation: providers reject a transcript where two calls share an id.
	return SimpleNamespace(id=f"textcall_{uuid.uuid4().hex[:8]}_{index}_{name}", type="function", function=function)


def parse_text_tool_calls(content: Optional[str]) -> Tuple[List, Optional[str]]:
	"""``(tool_calls, content without their blocks)`` for a reply whose tool calls came as text."""
	if not content or '<tool_call>' not in content.lower():
		return [], content
	tool_calls = [
		call for i, block in enumerate(_TOOL_CALL_BLOCK_RE.findall(content))
		if (call := _parse_tool_call_block(block, i)) is not None
	]
	if not tool_calls:
		return [], content
	return tool_calls, _TOOL_CALL_BLOCK_RE.sub('', content).strip()


def _model_info(model):
	"""LiteLLM's metadata for ``model`` (price, context, flags), or ``{}`` when it has none."""
	import litellm
	parts = model.split('/')
	# `openai/anthropic/claude-x` (a gateway route) is priced as `anthropic/claude-x`, then `claude-x`.
	for i in range(len(parts)):
		info = litellm.model_cost.get('/'.join(parts[i:]))
		if info:
			return info
	return {}
