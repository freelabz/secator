"""Model calls: litellm setup, call_llm, OAuth2 tokens, text tool-call parsing."""
import json
import logging
import os
import random
import re
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from rich.markup import escape

from secator.ai.history import _repair_orphan_tool_uses, _tool_call_fields
from secator.config import CONFIG
from secator.definitions import LLM_SPINNER_MESSAGES
from secator.output_types import Error, Warning
from secator.rich import console
from secator.utils import format_token_count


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
		logging.getLogger("LiteLLM").setLevel(logging.WARNING)
		logging.getLogger("litellm").setLevel(logging.WARNING)
		logging.getLogger("httpx").setLevel(logging.WARNING)

	if "litellm" in CONFIG.debug:
		litellm.callbacks = _debug_callbacks()
	_llm_initialized = True


def _debug_callbacks():
	"""LiteLLM callbacks printing each request and response (`litellm` debug)."""
	from litellm.integrations.custom_logger import CustomLogger

	class LLMCallbackHandler(CustomLogger):
		"""Prints the messages of each request (the new ones only) and each response."""
		_last_message_count = 0

		def log_pre_api_call(self, model, messages, kwargs):
			from secator.rich import CustomMarkdown as Markdown
			from rich.panel import Panel
			from rich.text import Text
			from rich.console import Group
			MAX_LEN = 2000
			role_styles = {"system": "blue", "user": "green", "assistant": "red", "tool": "yellow"}
			message_count = len(messages)
			# A list that did not grow is another conversation (intent detection, compaction): show it all.
			is_side_call = message_count <= self._last_message_count
			prev_count = 0 if is_side_call else self._last_message_count
			if not is_side_call:
				self._last_message_count = message_count
			panels = []
			if prev_count > 0:
				panels.append(Text(f"... {prev_count} previous message(s) hidden ...", style="dim"))
			for count, msg in enumerate(messages, 1):
				if count <= prev_count:
					continue
				role = msg.get("role", "unknown").upper()
				content = msg.get("content") or ""
				content = content.strip() if isinstance(content, str) else str(content)
				style = role_styles.get(msg.get("role", ""), "white")
				if "litellm.raw" not in CONFIG.debug:
					if len(content) > MAX_LEN:
						content = content[:MAX_LEN] + f"\n\n... ({len(content) - MAX_LEN} chars truncated)"
				if msg.get("role") == "assistant" and msg.get("tool_calls"):
					parts = [content] if content else []
					for tc in msg["tool_calls"]:
						fn = tc.get("function", {})
						parts.append(f"**tool_call**: `{fn.get('name', '')}({fn.get('arguments', '')})`")
					renderable = Markdown("\n\n".join(parts))
				elif msg.get("role") == "assistant":
					renderable = Markdown(content)
				else:
					renderable = Text(content)

				title_extra = ""
				if msg.get("role") == "tool":
					tool_name = msg.get("name", msg.get("tool_call_id", ""))
					title_extra = f" [dim]{tool_name}[/]"
					try:
						from rich.pretty import Pretty
						data = json.loads(content)
						renderable = Pretty(data)
					except (ValueError, TypeError):
						pass

				panels.append(Panel(
					renderable,
					title=f"[bold {style}]{role}[/]{title_extra} [dim]({count}/{message_count})[/]",
					border_style=style
				))
			console.print(Panel(
				Group(*panels),
				title=f"[bold white]LLM REQUEST[/] [dim]({message_count} messages)[/]",
				border_style="white"
			))

		def log_success_event(self, kwargs, response_obj, start_time, end_time):
			if not response_obj.choices:
				return
			from secator.rich import CustomMarkdown as Markdown
			from rich.panel import Panel
			content, tool_calls, _ = _merge_choices(response_obj.choices)
			parts = []
			if content:
				parts.append(content)
			for tc in tool_calls:
				parts.append(f"**tool_call**: `{tc.function.name}({tc.function.arguments})`")
			text = "\n\n".join(parts) if parts else "(empty response)"
			if "litellm.raw" not in CONFIG.debug:
				MAX_LEN = 2000
				if len(text) > MAX_LEN:
					text = text[:MAX_LEN] + f"\n\n... ({len(text) - MAX_LEN} chars truncated)"
			console.print(Panel(
				Markdown(text),
				title="[bold red]LLM RESPONSE[/]",
				border_style="red"
			))

	return [LLMCallbackHandler()]


def _estimate_usage(model: str, messages: List[Dict], content: str, tool_calls) -> Dict:
	"""Usage counted with litellm's tokenizer, for a reply without ``usage``: no call goes unmetered."""
	import litellm

	def _count(**kw):
		try:
			return litellm.token_counter(model=model, **kw) or 0
		except Exception:
			return 0

	prompt_tokens = _count(messages=messages)
	completion_text = content or ""
	for tc in tool_calls or []:
		name, args = _tool_call_fields(tc)
		completion_text += f" {name} {args}"
	completion_tokens = _count(text=completion_text)
	return {
		"tokens": prompt_tokens + completion_tokens,
		"prompt_tokens": prompt_tokens,
		"completion_tokens": completion_tokens,
		"cost": None,
	}


class OAuth2TokenCache:
	"""The OAuth2 client-credentials token of the configured endpoint: kept in memory, refetched before it expires."""

	REFRESH_MARGIN = 30  # seconds before expiry to refetch

	def __init__(self):
		import threading
		self._lock = threading.Lock()
		self._key = None
		self._token = None
		self._expires_at = 0.0

	def get(self, force=False):
		import time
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
		import math
		import requests
		from urllib.parse import quote_plus
		_, err = _normalize_api_base(endpoint)
		if err:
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


# Overflow messages LiteLLM's own check misses, e.g. an endpoint answering 5xx for a negative
# `max_tokens` it computed as window - prompt, or Anthropic's "prompt is too long".
_CONTEXT_OVERFLOW_RE = re.compile(r'max[_ ]?tokens must be (positive|at least 1)|prompt is too long', re.I)


class LLMRefusalError(ValueError):
	"""The model (or the endpoint's moderation) declined the request and generated nothing."""

	def __init__(self, message, category=None, usage=None):
		super().__init__(message)
		self.category = category
		self.usage = usage or {}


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


def _is_context_overflow(error):
	from litellm.litellm_core_utils.exception_mapping_utils import ExceptionCheckers
	text = str(error)
	return bool(ExceptionCheckers.is_error_str_context_window_exceeded(text) or _CONTEXT_OVERFLOW_RE.search(text))


def _merge_choices(choices):
	"""(content, tool_calls, finish_reason) of all ``choices`` (we never ask for ``n`` > 1)."""
	content = '\n\n'.join(c.message.content for c in choices if c.message.content)
	tool_calls, seen = [], set()
	for tc in (tc for c in choices for tc in (getattr(c.message, 'tool_calls', None) or [])):
		tc_id = getattr(tc, 'id', None)
		if tc_id is None or tc_id not in seen:  # an endpoint ignoring `n` could repeat a call
			seen.add(tc_id)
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


def call_llm(
	messages: List[Dict],
	model: str,
	temperature: float = 0.7,
	api_base: Optional[str] = None,
	api_key: Optional[str] = None,
	tools: Optional[List[Dict]] = None,
	purpose: str = 'main',
) -> Dict:
	"""One model call. Returns ``{content, usage, tool_calls, finish_reason}``; ``purpose`` names the call in errors."""
	import time
	import litellm
	from secator.ai.history import OUTPUT_TOKEN_RESERVATION

	max_retries = 3

	init_llm(api_key=api_key)

	# Send copies without the `_` keys ChatHistory keeps on messages: some providers reject
	# unknown message keys, or answer with an empty reply.
	llm_messages = [
		{k: v for k, v in m.items() if not str(k).startswith('_')}
		for m in messages
	]

	kwargs = dict(
		model=model,
		messages=llm_messages,
		temperature=temperature,
		# Let litellm drop params the model rejects instead of raising, e.g. a
		# temperature other than 1 while reasoning / thinking is active.
		drop_params=True,
		api_base=api_base,
		# Always set: without it, some OpenAI-compatible endpoints compute it as window - prompt.
		max_tokens=_model_info(model).get('max_output_tokens') or OUTPUT_TOKEN_RESERVATION,
	)
	# drop_params knows only the route's own models: through an OpenAI-compatible base
	# (`openai/<id>`), ask LiteLLM about the id under its own provider instead.
	info = _model_info(model)
	if model.startswith('openai/') and info.get('litellm_provider') not in (None, 'openai'):
		try:
			sent = litellm.utils.get_optional_params(
				model=model.split('/')[-1], custom_llm_provider=info['litellm_provider'], temperature=temperature)
		except litellm.UnsupportedParamsError:
			sent = {}
		except Exception:  # noqa: BLE001 - unknown to LiteLLM: send the temperature as asked
			sent = {'temperature': temperature}
		# Rejected (raised, or dropped quietly when LITELLM_DROP_PARAMS is set): such models
		# (reasoning models) accept only temperature=1.
		if 'temperature' not in sent:
			kwargs['temperature'] = 1
	# OAuth2: (re)checked on every call so a long run never sends an expired token.
	use_oauth2 = _uses_oauth2(api_base, api_key)
	oauth2_retried = False
	if use_oauth2:
		if _normalize_api_base(api_base)[1]:
			raise ValueError('addons.ai.api_base must be https:// (http:// only for a bare localhost host) with OAuth2.')
		kwargs["api_key"] = _oauth2_tokens.get()
	if tools is not None:
		kwargs["tools"] = tools  # tool_choice left unset: "auto" is the default with tools

	# litellm needs a `content` key on every assistant message. On a tool-call turn "" becomes
	# None too: some Chat-to-Responses converters read "" as text and drop the calls.
	for msg in kwargs["messages"]:
		if msg.get("role") == "assistant" and ("content" not in msg or (msg.get("tool_calls") and msg["content"] == "")):
			msg["content"] = None

	_repair_orphan_tool_uses(kwargs["messages"])
	if model.startswith('openai/') and (api_base or '') in _SPLIT_TOOL_CALL_BASES:
		kwargs["messages"] = _split_text_and_tool_calls(kwargs["messages"])

	def split_after(error):
		"""Split text + tool-call turns and retry once the endpoint said it lost their calls."""
		if not model.startswith('openai/') or not _LOST_TOOL_CALLS_RE.search(str(error)):
			return False
		split = _split_text_and_tool_calls(kwargs["messages"])
		if len(split) == len(kwargs["messages"]):
			return False
		kwargs["messages"] = split
		_SPLIT_TOOL_CALL_BASES.add(api_base or '')
		console.print(Warning(message=(
			"The endpoint lost the tool calls of a reply with text: sending such replies as a text "
			"message then a tool-call message from now on.")))
		return True

	retryable = (
		litellm.InternalServerError, litellm.RateLimitError,
		litellm.ServiceUnavailableError, litellm.APIConnectionError,
		litellm.APIError
	)
	for attempt in range(1, max_retries + 1):
		# Strict OpenAI-compatible endpoints reject `name` on tool messages. Per attempt: the
		# pair repair below inserts tool messages.
		for msg in kwargs["messages"]:
			if msg.get("role") == "tool":
				msg.pop("name", None)
		try:
			response = litellm.completion(**kwargs)
			break
		except litellm.BadRequestError as e:
			# A 400 is not retried, unless splitting or repairing the transcript can fix it.
			if attempt < max_retries and split_after(e):
				continue
			err_str = str(e)
			if 'tool_use' in err_str and 'tool_result' in err_str:
				repaired = _repair_orphan_tool_uses(kwargs["messages"])
				if repaired and attempt < max_retries:
					console.print(Warning(
						message=f"Repaired {repaired} orphan tool_use block(s); retrying LLM call."))
					continue
			console.print(Error(message=f"LLM call failed with non-retryable 400: {e}"))
			if not isinstance(e, litellm.ContextWindowExceededError) and _is_context_overflow(e):
				raise litellm.ContextWindowExceededError(
					message=err_str, model=model, llm_provider=getattr(e, 'llm_provider', '')) from e
			raise
		except retryable as e:
			if attempt < max_retries and split_after(e):
				continue
			hint = _response_shape_hint(str(e))
			if hint:  # retrying gets the same body
				raise ValueError(f"LLM response for model {model} ({purpose} call) is not an OpenAI chat completion: {hint}") from e
			# A prompt over the window fails the same way on every retry: let the caller trim it.
			if _is_context_overflow(e):
				raise litellm.ContextWindowExceededError(
					message=str(e), model=model, llm_provider=getattr(e, 'llm_provider', '')) from e
			if attempt < max_retries:
				wait = 2 ** attempt
				console.print(Warning(
					message=f"LLM call failed (attempt {attempt}/{max_retries}): {e}. Retrying in {wait}s..."))
				time.sleep(wait)
			else:
				raise
		except litellm.AuthenticationError as e:
			if use_oauth2 and not oauth2_retried and attempt < max_retries:
				# Token revoked or expired early: refetch once and retry.
				oauth2_retried = True
				kwargs["api_key"] = _oauth2_tokens.get(force=True)
				continue
			console.print(Error(message=e))
			hint = ('Check addons.ai.oauth2_client_id / oauth2_client_secret / oauth2_scope' if use_oauth2
				else 'Please set a valid API key with `secator config set addons.ai.api_key <KEY>`')
			console.print(Error(message=hint))
			raise

	# An empty reply raises an error carrying the response fields that say why.
	content, tool_calls, finish_reason = _merge_choices(response.choices) if response.choices else ('', [], None)
	empty = not (content or tool_calls)
	raw = response.model_dump() if empty and hasattr(response, 'model_dump') else {}
	usage_raw = raw.get('usage') or {}
	refusal_usage = {
		'tokens': usage_raw.get('total_tokens') or 0, 'prompt_tokens': usage_raw.get('prompt_tokens'),
		'completion_tokens': usage_raw.get('completion_tokens'), 'cost': None}
	stop_details = raw.get('stop_details') if isinstance(raw.get('stop_details'), dict) else {}
	reason = (raw.get('choices') or [{}])[-1].get('finish_reason') or raw.get('stop_reason') or raw.get('finish_reason')
	diag = str(_response_diagnostics(raw))[:1500]
	# A declined request (Anthropic: HTTP 200, stop_reason=refusal, no answer; LiteLLM's anthropic
	# route maps it to finish_reason=content_filter) is answered the same way on every retry.
	if empty and (reason in ('refusal', 'content_filter') or stop_details.get('type') == 'refusal'):
		category = stop_details.get('category')
		why = ', '.join(str(x) for x in (category or reason, stop_details.get('explanation')) if x)
		note = ' A router\'s content filter can be intermittent and route-dependent.' if reason == 'content_filter' else ''
		raise LLMRefusalError(
			f"Model {model} declined the {purpose} call ({why}): no answer was generated.{note} {_REFUSAL_ADVICE} "
			f"Response: {diag}", category=category, usage=refusal_usage)
	if not response.choices:
		# Claude models answer a safety refusal with no output; an OpenAI-compatible endpoint
		# that drops the stop reason turns it into an empty `choices` list.
		if usage_raw.get('completion_tokens') == 0 and 'claude' in model:
			raise LLMRefusalError(
				f"Model {model} returned nothing for the {purpose} call (0 output tokens, "
				f"{usage_raw.get('prompt_tokens')} prompt tokens): most likely a safety refusal (e.g. Anthropic's "
				f"cyber classifier) whose stop reason the endpoint did not pass on. {_REFUSAL_ADVICE} If the endpoint "
				"also serves the Anthropic Messages API, routing the model as anthropic/<id> with the same api_base "
				f"keeps the refusal category. Response: {diag}", usage=refusal_usage)
		hint = _response_shape_hint(str(sorted(raw)))
		if not hint and usage_raw.get('completion_tokens') == 0:
			hint = ('the model generated nothing (0 output tokens): a refusal or an upstream error the endpoint '
			        'did not pass on. Set LITELLM_LOG=DEBUG to see the raw response')
		raise ValueError(
			f"LLM returned no choices for model {model} ({purpose} call)" + (f": {hint}" if hint else '')
			+ f". Response: {diag}")
	usage = None

	if hasattr(response, 'usage') and response.usage:
		try:
			cost = litellm.completion_cost(completion_response=response)
		except Exception:
			cost = None

		usage = {
			"tokens": response.usage.total_tokens,
			"prompt_tokens": getattr(response.usage, "prompt_tokens", None),
			"completion_tokens": getattr(response.usage, "completion_tokens", None),
			"cost": cost,
		}
	else:
		usage = _estimate_usage(model, kwargs["messages"], content, tool_calls)
		console.print(Warning(
			message=f"LLM response missing usage; estimated ~{usage['tokens']} tokens for metering."))

	return {"content": content, "usage": usage, "tool_calls": tool_calls, "finish_reason": finish_reason}


# Some models write their tool calls as text (`<tool_call>` blocks) in the reply content.
_TOOL_CALL_BLOCK_RE = re.compile(r'<tool_call>\s*(.*?)\s*</tool_call>', re.DOTALL | re.IGNORECASE)


_FUNCTION_RE = re.compile(r'<function=([^>\s]+)\s*>', re.IGNORECASE)


_PARAM_RE = re.compile(
	r'<parameter=([^>\s]+)\s*>(.*?)(?=<parameter=|</parameter>|</function>|</tool_call>|\Z)',
	re.DOTALL | re.IGNORECASE,
)


def _coerce_param_value(raw: str) -> Any:
	"""A ``<parameter>`` value: parsed as JSON when it is, else the text."""
	if raw == "":
		return raw
	try:
		return json.loads(raw)
	except (json.JSONDecodeError, ValueError):
		return raw


def _parse_tool_call_block(block: str, index: int):
	"""A tool call from one ``<tool_call>`` body (XML-style or JSON), shaped like a native one; None if unparseable."""
	name = None
	args: Dict = {}
	fn = _FUNCTION_RE.search(block)
	if fn:
		name = fn.group(1).strip()
		for key, raw in _PARAM_RE.findall(block):
			args[key.strip()] = _coerce_param_value(raw.strip())
	else:
		try:
			data = json.loads(block.strip())
		except (json.JSONDecodeError, TypeError, ValueError):
			return None
		if not isinstance(data, dict):
			return None
		name = data.get("name") or data.get("function")
		args = data.get("arguments") or data.get("parameters") or {}
		if isinstance(args, str):
			try:
				args = json.loads(args)
			except (json.JSONDecodeError, ValueError):
				pass
	if not name:
		return None
	return SimpleNamespace(
		id=f"textcall_{index}_{name}",
		type="function",
		function=SimpleNamespace(name=name, arguments=json.dumps(args)),
	)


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
	cleaned = _TOOL_CALL_BLOCK_RE.sub('', content).strip()
	return tool_calls, cleaned


def _format_token_breakdown(token_count, ctx_window, by_role):
	"""``(tokens, context window, per-role tokens)`` as rich markup."""
	token_str = format_token_count(token_count, icon='arrow_up', compact=True)
	ctx_str = format_token_count(ctx_window, compact=True)
	role_parts = []
	for role in ('system', 'user', 'assistant', 'tool'):
		if role in by_role:
			role_parts.append(f'[orange4]{role}[/]:{format_token_count(by_role[role], compact=True)}')
	role_str = ' | '.join(role_parts)
	return token_str, ctx_str, role_str


def format_llm_status(token_count, ctx_window, by_role, model=None):
	"""The spinner line shown during a model call: a message, the model and the token counts."""
	token_str, ctx_str, role_str = _format_token_breakdown(token_count, ctx_window, by_role)
	model_str = f"{escape(model.rsplit('/', 1)[-1] or model)} • " if model else ""
	return (
		f"[bold orange3]{random.choice(LLM_SPINNER_MESSAGES)}[/]"
		f" [gray42] • {model_str}{token_str}/[dim red]{ctx_str}[/] ({role_str})[/]"
	)


def _normalize_api_base(raw):
	"""Validate/normalize a user-entered API base. Returns ``(base, error|None)``."""
	base = (raw or '').strip().rstrip('/')
	if not base:
		return '', 'API base cannot be empty.'
	from urllib.parse import urlparse
	if base.startswith('https://'):
		try:
			host = urlparse(base).hostname
		except ValueError:
			host = None
		return (base, None) if host else ('', 'Invalid API base URL.')
	# http:// is allowed ONLY for a bare localhost dev gateway. Resolve the REAL
	# destination via urlparse (not string-splitting): `http://localhost@evil` parses
	# to host `evil`, and embedded userinfo (`user:pass@`) must be rejected — otherwise
	# the Bearer key would be sent in cleartext to a remote host.
	try:
		parsed = urlparse(base)
	except ValueError:
		return '', 'Invalid API base URL.'
	if (parsed.scheme == 'http'
			and parsed.hostname in ('localhost', '127.0.0.1')
			and not parsed.username and not parsed.password):
		return base, None
	return '', 'API base must be https:// (http:// allowed only for a bare localhost host).'


def _ssl_verify():
	"""Whether to verify TLS certificates: the ``SSL_VERIFY`` variable litellm reads too (default: verify)."""
	val = os.environ.get('SSL_VERIFY')
	if val is None:
		return True
	return val.strip().lower() not in ('false', '0', 'no', 'off', '')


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
