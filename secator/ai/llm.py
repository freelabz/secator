"""Model calls: litellm setup, call_llm, OAuth2 tokens, text tool-call parsing."""
import json
import logging
import math
import os
import random
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote_plus, urlparse

import requests
from rich.console import Group
from rich.markup import escape
from rich.panel import Panel
from rich.pretty import Pretty
from rich.text import Text

from secator.ai.history import OUTPUT_TOKEN_RESERVATION, _repair_orphan_tool_uses
from secator.config import CONFIG
from secator.definitions import LLM_SPINNER_MESSAGES
from secator.output_types import Error, Warning
from secator.rich import CustomMarkdown as Markdown, console
from secator.utils import format_token_count

MAX_ATTEMPTS = 3
_DEBUG_MAX_CHARS = 2000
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
		for name in ("LiteLLM", "litellm", "httpx"):
			logging.getLogger(name).setLevel(logging.WARNING)
	if "litellm" in CONFIG.debug:
		litellm.callbacks = _debug_callbacks()
	_llm_initialized = True


def _debug_clip(text):
	if "litellm.raw" in CONFIG.debug or len(text) <= _DEBUG_MAX_CHARS:
		return text
	return text[:_DEBUG_MAX_CHARS] + f"\n\n... ({len(text) - _DEBUG_MAX_CHARS} chars truncated)"


def _debug_message_panel(msg, count, total):
	"""One request message as a panel (`litellm` debug)."""
	role = msg.get("role", "")
	style = {"system": "blue", "user": "green", "assistant": "red", "tool": "yellow"}.get(role, "white")
	content = msg.get("content") or ""
	content = _debug_clip(content.strip() if isinstance(content, str) else str(content))
	renderable, title_extra = Text(content), ""
	if role == "assistant":
		calls = [
			f"**tool_call**: `{tc.get('function', {}).get('name', '')}({tc.get('function', {}).get('arguments', '')})`"
			for tc in msg.get("tool_calls") or []]
		renderable = Markdown("\n\n".join(([content] if content else []) + calls))
	elif role == "tool":
		title_extra = f" [dim]{msg.get('name', msg.get('tool_call_id', ''))}[/]"
		try:
			renderable = Pretty(json.loads(content))
		except (ValueError, TypeError):
			pass
	title = f"[bold {style}]{msg.get('role', 'unknown').upper()}[/]{title_extra} [dim]({count}/{total})[/]"
	return Panel(renderable, title=title, border_style=style)


def _debug_callbacks():
	"""LiteLLM callbacks printing each request (its new messages only) and each response (`litellm` debug)."""
	from litellm.integrations.custom_logger import CustomLogger

	class LLMCallbackHandler(CustomLogger):
		_last_message_count = 0

		def log_pre_api_call(self, model, messages, kwargs):
			total = len(messages)
			# A list that did not grow is another conversation (intent detection, compaction): show it all.
			hidden = self._last_message_count if total > self._last_message_count else 0
			if total > self._last_message_count:
				self._last_message_count = total
			panels = [Text(f"... {hidden} previous message(s) hidden ...", style="dim")] if hidden else []
			panels += [_debug_message_panel(msg, i, total) for i, msg in enumerate(messages, 1) if i > hidden]
			console.print(Panel(
				Group(*panels), title=f"[bold white]LLM REQUEST[/] [dim]({total} messages)[/]", border_style="white"))

		def log_success_event(self, kwargs, response_obj, start_time, end_time):
			if not response_obj.choices:
				return
			content, tool_calls, _ = _merge_choices(response_obj.choices)
			parts = ([content] if content else []) + [
				f"**tool_call**: `{tc.function.name}({tc.function.arguments})`" for tc in tool_calls]
			text = _debug_clip("\n\n".join(parts) or "(empty response)")
			console.print(Panel(Markdown(text), title="[bold red]LLM RESPONSE[/]", border_style="red"))

	return [LLMCallbackHandler()]


class OAuth2TokenCache:
	"""The OAuth2 client-credentials token of the configured endpoint: kept in memory, refetched before it expires."""

	REFRESH_MARGIN = 30  # seconds before expiry to refetch

	def __init__(self):
		self._lock = threading.Lock()
		self._key = None
		self._token = None
		self._expires_at = 0.0

	def get(self, force=False):
		cfg = CONFIG.addons.ai
		key = (cfg.oauth2_endpoint, cfg.oauth2_client_id, cfg.oauth2_client_secret, cfg.oauth2_scope)
		with self._lock:
			if force or key != self._key or time.monotonic() >= self._expires_at:
				self._token, ttl = self._fetch(*key)
				self._key = key
				self._expires_at = time.monotonic() + max(ttl - self.REFRESH_MARGIN, ttl / 2)
			return self._token

	@staticmethod
	def _fetch(endpoint, client_id, client_secret, scope):
		"""POST a client_credentials grant (RFC 6749 4.4, HTTP Basic client auth)."""
		if _normalize_api_base(endpoint)[1]:
			raise ValueError('addons.ai.oauth2_endpoint must be https:// (http:// only for a bare localhost host).')
		data = {'grant_type': 'client_credentials'}
		if scope:
			data['scope'] = scope
		resp = requests.post(
			# RFC 6749 2.3.1: form-encode both parts before HTTP Basic.
			endpoint, data=data, auth=(quote_plus(client_id, safe=''), quote_plus(client_secret, safe='')),
			timeout=15, allow_redirects=False, verify=_ssl_verify())
		if resp.status_code != 200:
			raise RuntimeError(f'OAuth2 token request failed (HTTP {resp.status_code}).')
		try:
			body = resp.json()
			token = body['access_token']
			ttl = 300.0 if body.get('expires_in') is None else float(body['expires_in'])
		except (ValueError, KeyError, TypeError):
			token, ttl = None, 0
		# An empty token would make litellm fall back to another configured key for this base.
		if not token or not isinstance(token, str) or not math.isfinite(ttl) or ttl <= 0:
			raise RuntimeError('OAuth2 token response has no valid access_token.')
		return token, ttl


# Process-wide so every call (agent loop, subagents, compaction) shares one token; keeping it on the
# runner would put the token into runner state and subagent opts.
_oauth2_tokens = OAuth2TokenCache()


def _uses_oauth2(api_base, api_key):
	"""Whether this call gets the OAuth2 token: only with no explicit key, on the configured base."""
	cfg = CONFIG.addons.ai
	base = (cfg.api_base or '').rstrip('/')
	return bool(cfg.oauth2_endpoint and base and not api_key and (api_base or '').rstrip('/') == base)


@dataclass
class Reply:
	"""What a model call came to: an answer, or why there is none."""
	content: str = ''
	tool_calls: list = field(default_factory=list)
	usage: dict = field(default_factory=dict)
	model: str = ''
	stop: str = 'end'    # end | tools | length | refusal | overflow | rate_limit | auth | connection | error
	error: str = ''      # why there is no answer
	category: str = ''   # refusal: what the provider says it declined for


class LLMNoAnswerError(ValueError):
	"""The provider answered with nothing; ``usage`` is what it billed for that."""

	def __init__(self, message, usage=None):
		super().__init__(message)
		self.usage = usage or {}


class LLMRefusalError(LLMNoAnswerError):
	"""The model (or the endpoint's moderation) declined the request and generated nothing."""

	def __init__(self, message, category=None, usage=None):
		super().__init__(message, usage)
		self.category = category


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


def _raise_if_declined(response, model, purpose, refusal_usage):
	"""Raise for an empty reply that is a refusal or has no choices, with the response fields that say why."""
	raw = response.model_dump() if hasattr(response, 'model_dump') else {}
	usage = raw.get('usage') or {}
	stop_details = raw.get('stop_details') if isinstance(raw.get('stop_details'), dict) else {}
	reason = (raw.get('choices') or [{}])[-1].get('finish_reason') or raw.get('stop_reason') or raw.get('finish_reason')
	diag = str(_response_diagnostics(raw))[:1500]
	# A declined request (Anthropic: HTTP 200, stop_reason=refusal, no answer; LiteLLM's anthropic
	# route maps it to finish_reason=content_filter) is answered the same way on every retry.
	if reason in ('refusal', 'content_filter') or stop_details.get('type') == 'refusal':
		category = stop_details.get('category')
		why = ', '.join(str(x) for x in (category or reason, stop_details.get('explanation')) if x)
		note = ' A router\'s content filter can be intermittent and route-dependent.' if reason == 'content_filter' else ''
		raise LLMRefusalError(
			f"Model {model} declined the {purpose} call ({why}): no answer was generated.{note} {_REFUSAL_ADVICE} "
			f"Response: {diag}", category=category, usage=refusal_usage)
	if response.choices:
		return
	# Claude models answer a safety refusal with no output; an OpenAI-compatible endpoint
	# that drops the stop reason turns it into an empty `choices` list.
	if usage.get('completion_tokens') == 0 and 'claude' in model:
		raise LLMRefusalError(
			f"Model {model} returned nothing for the {purpose} call (0 output tokens, "
			f"{usage.get('prompt_tokens')} prompt tokens): most likely a safety refusal (e.g. Anthropic's "
			f"cyber classifier) whose stop reason the endpoint did not pass on. {_REFUSAL_ADVICE} If the endpoint "
			"also serves the Anthropic Messages API, routing the model as anthropic/<id> with the same api_base "
			f"keeps the refusal category. Response: {diag}", usage=refusal_usage)
	hint = _response_shape_hint(str(sorted(raw)))
	if not hint and usage.get('completion_tokens') == 0:
		hint = ('the model generated nothing (0 output tokens): a refusal or an upstream error the endpoint '
		        'did not pass on. Set LITELLM_LOG=DEBUG to see the raw response')
	raise LLMNoAnswerError(
		f"LLM returned no choices for model {model} ({purpose} call)" + (f": {hint}" if hint else '')
		+ f". Response: {diag}", usage=refusal_usage)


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


def _merge_choices(choices):
	"""(content, tool_calls, finish_reason) of all ``choices`` (we never ask for ``n`` > 1)."""
	content = '\n\n'.join(c.message.content for c in choices if c.message.content)
	tool_calls, seen, ids = [], set(), set()
	for tc in (tc for c in choices for tc in (getattr(c.message, 'tool_calls', None) or [])):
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


def _repaired_after(error, messages):
	"""Repair the tool-call pairing a provider rejected; whether to retry."""
	if 'tool_use' not in str(error) or 'tool_result' not in str(error):
		return False
	repaired = _repair_orphan_tool_uses(messages)
	if repaired:
		console.print(Warning(message=f"Repaired {repaired} orphan tool_use block(s); retrying LLM call."))
	return bool(repaired)


def _provider_messages(messages, model, api_base):
	"""Copies of the messages in the shape providers accept."""
	# Without the `_` keys ChatHistory keeps: some providers reject unknown keys, or answer with an empty reply.
	out = [{k: v for k, v in m.items() if not str(k).startswith('_')} for m in messages]
	# litellm needs a `content` key on every assistant message. On a tool-call turn "" becomes
	# None too: some Chat-to-Responses converters read "" as text and drop the calls.
	for msg in out:
		if msg.get("role") == "assistant" and ("content" not in msg or (msg.get("tool_calls") and msg["content"] == "")):
			msg["content"] = None
	_repair_orphan_tool_uses(out)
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


def _complete(kwargs, purpose, use_oauth2, wait):
	"""litellm.completion with retries: transient errors back off, a fixable transcript is fixed and resent."""
	import litellm
	model = kwargs["model"]
	retryable = (
		litellm.InternalServerError, litellm.RateLimitError, litellm.ServiceUnavailableError,
		litellm.APIConnectionError, litellm.APIError)
	oauth2_retried = False
	for attempt in range(1, MAX_ATTEMPTS + 1):
		last = attempt == MAX_ATTEMPTS
		# Strict OpenAI-compatible endpoints reject `name` on tool messages. Per attempt: the
		# pair repair below inserts tool messages.
		for msg in kwargs["messages"]:
			if msg.get("role") == "tool":
				msg.pop("name", None)
		try:
			return litellm.completion(**kwargs)
		except litellm.BadRequestError as e:
			# A 400 is not retried, unless splitting or repairing the transcript can fix it.
			if not last and (_split_after(e, kwargs) or _repaired_after(e, kwargs["messages"])):
				continue
			console.print(Error(message=f"LLM call failed with non-retryable 400: {e}"))
			if not isinstance(e, litellm.ContextWindowExceededError) and _is_context_overflow(e):
				raise _overflow_error(e, model) from e
			raise
		except retryable as e:
			if not last and _split_after(e, kwargs):
				continue
			hint = _response_shape_hint(str(e))
			if hint:  # retrying gets the same body
				raise ValueError(f"LLM response for model {model} ({purpose} call) is not an OpenAI chat completion: {hint}") from e
			# A prompt over the window fails the same way on every retry: let the caller trim it.
			if _is_context_overflow(e):
				raise _overflow_error(e, model) from e
			if last:
				raise
			delay = 2 ** attempt
			console.print(Warning(
				message=f"LLM call failed (attempt {attempt}/{MAX_ATTEMPTS}): {e}. Retrying in {delay}s..."))
			wait(delay)
		except litellm.AuthenticationError:
			if use_oauth2 and not oauth2_retried and not last:
				# Token revoked or expired early: refetch once and retry.
				oauth2_retried = True
				kwargs["api_key"] = _oauth2_tokens.get(force=True)
				continue
			if use_oauth2:
				console.print(Error(message='Check addons.ai.oauth2_client_id / oauth2_client_secret / oauth2_scope'))
			raise


def _usage(response, model, messages, content, tool_calls):
	"""Usage of a reply as ``{tokens, prompt_tokens, completion_tokens, cost}``; counted here when it reports none."""
	import litellm
	usage = getattr(response, 'usage', None)
	if usage:
		try:
			cost = litellm.completion_cost(completion_response=response)
		except Exception:
			cost = None
		prompt, completion = getattr(usage, "prompt_tokens", None), getattr(usage, "completion_tokens", None)
		return {"tokens": usage.total_tokens, "prompt_tokens": prompt, "completion_tokens": completion, "cost": cost}

	def count(**kw):
		try:
			return litellm.token_counter(model=model, **kw) or 0
		except Exception:
			return 0

	# Counted with litellm's tokenizer: no call goes unmetered.
	prompt = count(messages=messages)
	completion = count(text=(content or "") + "".join(f" {tc.function.name} {tc.function.arguments}" for tc in tool_calls))
	console.print(Warning(message=f"LLM response missing usage; estimated ~{prompt + completion} tokens for metering."))
	return {"tokens": prompt + completion, "prompt_tokens": prompt, "completion_tokens": completion, "cost": None}


_EMPTY = {
	'length': ('length', 'response truncated (finish_reason=length) — the model hit its output-token cap'),
	'refusal': ('refusal', 'The model declined this turn (finish_reason=refusal).'),
	'content_filter': ('refusal', (
		"The model provider's content filter blocked this response (finish_reason=content_filter) — intermittent, "
		"route-dependent moderation, not a secator or tool-calling issue. Refine your request (or switch model) "
		"and I'll continue.")),
}


def call_llm(messages: List[Dict], model: str, temperature: float = 0.7, api_base: Optional[str] = None,
             api_key: Optional[str] = None, tools: Optional[List[Dict]] = None, purpose: str = 'main',
             wait=time.sleep) -> Reply:
	"""One model call. Never raises: a failure is a ``Reply`` whose ``stop`` says which.

	``purpose`` names the call in errors; ``wait(seconds)`` is the pause between the retries of a transient error.
	"""
	try:
		return _call(messages, model, temperature, api_base, api_key, tools, purpose, wait)
	except Exception as e:  # noqa: BLE001
		return _failure(e, model)


def _failure(error, model):
	"""The reply that stands for a failed call."""
	import litellm
	text = str(error)
	usage = error.usage if isinstance(error, LLMNoAnswerError) else {}  # a call that was billed is accounted
	if isinstance(error, LLMRefusalError):
		return Reply(model=model, stop='refusal', error=text, category=error.category or '', usage=usage)
	kinds = (
		(litellm.ContextWindowExceededError, 'overflow'), (litellm.RateLimitError, 'rate_limit'),
		(litellm.AuthenticationError, 'auth'), (litellm.APIConnectionError, 'connection'))
	stop = next((kind for cls, kind in kinds if isinstance(error, cls)), 'error')
	# Some litellm versions report a connection failure as a server error.
	if isinstance(error, litellm.InternalServerError) and 'connection error' in text.lower():
		stop = 'connection'
	if stop in ('overflow', 'error'):
		name = ValueError.__name__ if isinstance(error, LLMNoAnswerError) else type(error).__name__
		text = f'{name}: {text}' if text else name
	return Reply(model=model, stop=stop, error=text, usage=usage)


def _call(messages, model, temperature, api_base, api_key, tools, purpose, wait):
	init_llm(api_key=api_key)
	kwargs = dict(
		model=model,
		messages=_provider_messages(messages, model, api_base),
		temperature=_accepted_temperature(model, temperature),
		# Let litellm drop params the model rejects instead of raising, e.g. a
		# temperature other than 1 while reasoning / thinking is active.
		drop_params=True,
		api_base=api_base,
		# Always set: without it, some OpenAI-compatible endpoints compute it as window - prompt.
		max_tokens=_model_info(model).get('max_output_tokens') or OUTPUT_TOKEN_RESERVATION,
	)
	# OAuth2: (re)checked on every call so a long run never sends an expired token.
	use_oauth2 = _uses_oauth2(api_base, api_key)
	if use_oauth2:
		if _normalize_api_base(api_base)[1]:
			raise ValueError('addons.ai.api_base must be https:// (http:// only for a bare localhost host) with OAuth2.')
		kwargs["api_key"] = _oauth2_tokens.get()
	if tools is not None:
		kwargs["tools"] = tools  # tool_choice left unset: "auto" is the default with tools

	response = _complete(kwargs, purpose, use_oauth2, wait)
	content, tool_calls, finish_reason = _merge_choices(response.choices) if response.choices else ('', [], None)
	usage = _usage(response, model, kwargs["messages"], content, tool_calls)
	if tools and not tool_calls:
		tool_calls, content = parse_text_tool_calls(content)
	if content or tool_calls:
		stop = 'tools' if tool_calls else 'length' if finish_reason == 'length' else 'end'
		return Reply(content or '', tool_calls, usage, model, stop)
	_raise_if_declined(response, model, purpose, usage)  # a declined call is billed like any other
	stop, error = _EMPTY.get(finish_reason, (
		'end', f"empty response from the provider (finish_reason={finish_reason or 'unknown'})"))
	return Reply(usage=usage, model=model, stop=stop, error=error, category=finish_reason if stop == 'refusal' else '')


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


def _format_token_breakdown(token_count, ctx_window, by_role):
	"""``(tokens, context window, per-role tokens)`` as rich markup."""
	roles = ' | '.join(
		f'[orange4]{role}[/]:{format_token_count(by_role[role], compact=True)}'
		for role in ('system', 'user', 'assistant', 'tool') if role in by_role)
	token_str = format_token_count(token_count, icon='arrow_up', compact=True)
	return token_str, format_token_count(ctx_window, compact=True), roles


def format_llm_status(token_count, ctx_window, by_role, model=None):
	"""The spinner line shown during a model call: a message, the model and the token counts."""
	token_str, ctx_str, role_str = _format_token_breakdown(token_count, ctx_window, by_role)
	model_str = f"{escape(model.rsplit('/', 1)[-1] or model)} • " if model else ""
	return (
		f"[bold orange3]{random.choice(LLM_SPINNER_MESSAGES)}[/]"
		f" [gray42] • {model_str}{token_str}/[dim red]{ctx_str}[/] ({role_str})[/]"
	)


def _normalize_api_base(raw):
	"""``(base, error)`` of a user-entered API base: https, or http to a bare localhost only."""
	base = (raw or '').strip().rstrip('/')
	if not base:
		return '', 'API base cannot be empty.'
	try:
		parsed = urlparse(base)
		host = parsed.hostname
	except ValueError:
		return '', 'Invalid API base URL.'
	if base.startswith('https://'):
		return (base, None) if host else ('', 'Invalid API base URL.')
	# The parsed destination, never a string split: `http://localhost@evil` goes to `evil`, and
	# userinfo is refused, or the key would be sent in clear to a remote host.
	if parsed.scheme == 'http' and host in ('localhost', '127.0.0.1') and not parsed.username and not parsed.password:
		return base, None
	return '', 'API base must be https:// (http:// allowed only for a bare localhost host).'


def _ssl_verify():
	"""Whether to verify TLS certificates: the ``SSL_VERIFY`` variable litellm reads too (default: verify)."""
	val = os.environ.get('SSL_VERIFY')
	return val is None or val.strip().lower() not in ('false', '0', 'no', 'off', '')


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
