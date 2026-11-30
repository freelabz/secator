"""Chat history of the `ai` task: messages, trimming, compaction, tool-call pairing."""
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from secator.utils import debug


OUTPUT_TOKEN_RESERVATION = 8192  # kept free for the model's reply
COMPACTION_THRESHOLD_PCT = 85    # of the usable window
MAX_ACTION_TOKENS = 10_000       # per tool result

# Cap on a persisted message, to keep a stored doc far below the size limit of document stores.
MAX_PERSISTED_MESSAGE_CHARS = 12000


def _cap(text, max_chars):
	if isinstance(text, str) and len(text) > max_chars:
		return text[:max_chars] + '…[capped]'
	return text


def cap_message(msg: dict, max_chars: int = MAX_PERSISTED_MESSAGE_CHARS) -> dict:
	"""A copy of a message with its content and tool-call arguments capped to ``max_chars``."""
	out = dict(msg)
	if 'content' in out:
		out['content'] = _cap(out['content'], max_chars)
	if out.get('tool_calls'):
		out['tool_calls'] = [
			{**tc, 'function': {**tc.get('function', {}),
								'arguments': _cap(tc.get('function', {}).get('arguments'), max_chars)}}
			if tc.get('function') else tc
			for tc in out['tool_calls']
		]
	return out


# Prefixes the loop puts on user-role messages that are not typed by the user as-is.
STEER_PREFIX = "[User interjected]: "
SUMMARY_PREFIX = "Summary of previous iterations:"


def classify_user_message(content) -> Tuple[str, str]:
	"""``(kind, text)`` of a user-role message: ``internal`` (loop control), ``summary`` or ``user``."""
	text = content if isinstance(content, str) else ""
	stripped = text.strip()
	if stripped.startswith("{") and '"instruction"' in stripped:
		try:
			data = json.loads(stripped)
		except ValueError:
			data = None
		# Only the exact shape of format_continue is internal: other JSON a user pastes stays visible.
		if (isinstance(data, dict) and set(data) == {"iteration", "max", "instruction"}
				and isinstance(data["iteration"], int) and isinstance(data["instruction"], str)):
			return "internal", ""
	if stripped.startswith(SUMMARY_PREFIX):
		return "summary", stripped[len(SUMMARY_PREFIX):].strip()
	if text.startswith(STEER_PREFIX):
		return "user", text[len(STEER_PREFIX):]
	return "user", text


def get_context_window(model: str) -> int:
	"""The model's context window in tokens, from litellm, else ``addons.ai.context_window``."""
	from secator.config import CONFIG
	import litellm
	try:
		info = litellm.get_model_info(model)
		if not info:
			debug('context_window=config fallback (empty model info)', sub='runner.ai.context', obj={'model': model})
			return CONFIG.addons.ai.context_window
		context_window = info.get("max_input_tokens") or info.get("max_tokens") or CONFIG.addons.ai.context_window
		debug(f'context_window={context_window}', sub='runner.ai.context', obj={'model': model})
		return context_window
	except Exception as e:  # noqa: BLE001 - get_model_info() raises generic Exception for unmapped models
		debug(
			'context_window=config fallback (exception)',
			sub='runner.ai.context',
			obj={'model': model, 'error_type': e.__class__.__name__, 'error': str(e)}
		)
		return CONFIG.addons.ai.context_window


def truncate_to_tokens(
	content: str,
	max_tokens: int,
	model: str,
	hint: str = "",
) -> str:
	"""Cut ``content`` to ``max_tokens``, ending with a ``[TRUNCATED]`` marker followed by ``hint``."""
	import litellm
	current = litellm.token_counter(model=model, text=content)
	if current <= max_tokens:
		debug(f'no truncation needed: {current} <= {max_tokens} tokens', sub='runner.ai.context')
		return content

	debug(f'truncating: {current} > {max_tokens} tokens', sub='runner.ai.context')

	# characters per token vary: cut by ratio, with a 10% margin
	ratio = max_tokens / current
	truncate_at = int(len(content) * ratio * 0.9)
	return content[:truncate_at] + f"\n\n[TRUNCATED]{hint}"


def _usable_tokens(model: str) -> int:
	"""Model's context window minus the reserved output allowance."""
	return get_context_window(model) - OUTPUT_TOKEN_RESERVATION


SUMMARIZATION_PROMPT = """Summarize the following attack session history into a compact context.
Keep ONLY the essential information:
- Key findings (vulnerabilities, open ports, services, credentials)
- Action history (tasks, workflows, shell commands, queries)
- Important tool outputs (IPs, URLs, domains, versions discovered)
- Current attack progress and next steps
- Errors that affected the attack path

Discard verbose tool outputs, redundant information, and raw data dumps.
Keep the summary under {max_words} words. Use markdown formatting.

## History to summarize:

{history}

## Summary:"""


@dataclass
class ChatHistory:
	"""The messages of a conversation, in the format sent to the model."""

	messages: List[Dict[str, str]] = field(default_factory=list)
	model: Optional[str] = None
	# Usage of the model calls made here (compaction), drained by the task into its totals.
	billed_tokens: int = 0
	billed_prompt_tokens: int = 0
	billed_completion_tokens: int = 0
	billed_cost: float = 0.0

	def set_system(self, content: str) -> None:
		"""Replace the system message, or insert one first."""
		for msg in self.messages:
			if msg["role"] == "system":
				msg["content"] = content
				msg.pop("_token_count", None)
				msg.pop("_token_model", None)
				return
		self.messages.insert(0, {"role": "system", "content": content})

	def add_user(self, content: str) -> None:
		self.messages.append({"role": "user", "content": content})

	def add_assistant(self, content: str) -> None:
		self.messages.append({"role": "assistant", "content": content})

	def add_assistant_with_tool_calls(self, content: Optional[str], tool_calls: list) -> None:
		"""Add an assistant message with tool calls; ``content`` is None when it has no text."""
		msg = {"role": "assistant", "tool_calls": tool_calls}
		if content is not None:
			msg["content"] = content
		self.messages.append(msg)

	def add_tool_result(self, name: str, tool_call_id: str, content: str,
						runner_id: str = "", runner_type: str = "") -> None:
		"""Add a tool result; ``runner_id`` / ``runner_type`` let compaction stub it (see ``compact``)."""
		msg = {"role": "tool", "tool_call_id": tool_call_id, "name": name, "content": content}
		if name:
			msg["name"] = name
		if runner_id and runner_type:
			msg["_runner_id"] = runner_id
			msg["_runner_type"] = runner_type
		self.messages.append(msg)

	def to_messages(self, max_tokens_total: int = 0) -> List[Dict[str, str]]:
		"""The messages to send: trimmed to the budget, every tool call paired with a result."""
		budget = self._trim_budget(max_tokens_total)
		msgs = self.trim(budget) if budget > 0 else self.messages.copy()
		# On the copy only: synthetic results are rebuilt at each call, never stored.
		_repair_orphan_tool_uses(msgs)
		return msgs

	def _trim_budget(self, max_tokens_total: int = 0) -> int:
		"""The trim budget: ``max_tokens_total`` capped to the model's usable window (the window alone when 0)."""
		if not self.model:
			return max_tokens_total
		window_budget = max(_usable_tokens(self.model), 1)
		if max_tokens_total > 0:
			return min(max_tokens_total, window_budget)
		return window_budget

	def trim(self, max_tokens: int) -> List[Dict[str, str]]:
		"""Drop the oldest messages until the history fits ``max_tokens``; the history keeps the result."""
		from litellm.utils import trim_messages
		from secator.rich import console
		from secator.output_types import Warning

		original_count = len(self.messages)
		# trim_messages raises on a message without content (a tool-call-only assistant turn).
		sanitized = [dict(m, content="") if m.get("content") is None else m for m in self.messages]
		try:
			trimmed = trim_messages(sanitized, max_tokens=max_tokens)
		except Exception as e:  # noqa: BLE001 - a token-trimming crash must never kill the AI loop
			console.print(Warning(
				message=f'Chat history trim failed ({type(e).__name__}: {e}); using untrimmed history.'
			))
			trimmed = sanitized

		# The cut ignores tool pairing: the window can start with results whose call was dropped.
		_strip_orphan_tool_blocks(trimmed)
		# Some Chat-to-Responses converters read a tool-call turn with content "" as text and drop
		# its tool calls.
		for m in trimmed:
			if m.get("role") == "assistant" and m.get("tool_calls") and m.get("content") == "":
				m.pop("content")
		dropped = original_count - len(trimmed)

		if dropped:
			console.print(Warning(
				message=f'Chat history trimmed: dropped {dropped} messages to fit under {max_tokens} tokens.'
			))

		self.messages = trimmed
		return trimmed

	def count_tokens(self, model: str = None) -> int:
		"""Tokens of the history for ``model``; each message caches its count."""
		import litellm
		model = model or self.model
		if not model:
			raise ValueError("Model required for token counting")
		total = 0
		cache_hits = 0
		for msg in self.messages:
			cached = msg.get("_token_count")
			cached_model = msg.get("_token_model")
			if cached is not None and cached_model == model:
				total += cached
				cache_hits += 1
			else:
				tokens = litellm.token_counter(model=model, messages=[msg])
				msg["_token_count"] = tokens
				msg["_token_model"] = model
				total += tokens
		debug(
			f'total={total} tokens, messages={len(self.messages)}, cache_hits={cache_hits}',
			sub='runner.ai.context'
		)
		return total

	def count_tokens_by_role(self, model: str = None) -> Dict[str, int]:
		"""Tokens per role, plus their ``total``."""
		self.count_tokens(model)
		by_role: Dict[str, int] = {}
		for msg in self.messages:
			role = msg.get("role", "unknown")
			by_role[role] = by_role.get(role, 0) + msg.get("_token_count", 0)
		by_role["total"] = sum(by_role.values())
		return by_role

	def should_compact(self, model: str) -> bool:
		"""Whether the history is above the compaction threshold of the usable window."""
		usable = _usable_tokens(model)
		used = self.count_tokens(model)
		threshold = usable * COMPACTION_THRESHOLD_PCT / 100
		should = used > threshold
		pct_used = (used / usable * 100) if usable > 0 else 0
		debug(
			f'should_compact={should} (used={used}, threshold={int(threshold)}, {pct_used:.1f}% of usable)',
			sub='runner.ai.context'
		)
		return should

	def maybe_summarize(self, model: str, api_base: Optional[str] = None,
						api_key: Optional[str] = None) -> Tuple[bool, int, int]:
		"""Compact when above the threshold. Returns ``(compacted, old_tokens, new_tokens)``."""
		old_tokens = self.count_tokens(model)
		if not self.should_compact(model):
			debug('skipping compaction: not needed', sub='runner.ai.context')
			return False, old_tokens, old_tokens

		debug(f'compacting: {old_tokens} tokens', sub='runner.ai.context')
		self.compact(model, api_base, api_key)
		new_tokens = self.count_tokens(model)
		debug(f'compacted: {old_tokens} -> {new_tokens} tokens', sub='runner.ai.context')
		return True, old_tokens, new_tokens

	def _stub_recoverable_tool_results(self, msgs: List[Dict[str, str]]) -> int:
		"""Replace the results of child runners (stored in the workspace) by a pointer to re-read them."""
		stubbed = 0
		for m in msgs:
			if m.get("role") != "tool" or not m.get("_runner_id"):
				continue
			if '"aged_out"' in (m.get("content") or ""):
				continue  # already a pointer
			rid, rtype = m["_runner_id"], m.get("_runner_type") or "task"
			m["content"] = json.dumps({
				"aged_out": True,
				"runner_id": rid,
				"runner_type": rtype,
				"note": (
					f'Findings from {rtype} "{rid}" were cleared to save context but are '
					f'stored in the workspace. Re-read them with query_workspace(query='
					f'{{"_context.{rtype}_id": "{rid}"}}) (that key alone is enough; '
					f'add "_type"/filters only to narrow).'),
			}, separators=(',', ':'))
			m.pop("_token_count", None)
			m.pop("_token_model", None)
			stubbed += 1
		return stubbed

	def compact(self, model: str, api_base: Optional[str] = None,
				api_key: Optional[str] = None) -> None:
		"""Shrink the history: stub re-readable results, then summarize all but the first and last turns."""
		keep_last = 4
		if len(self.messages) <= 2:
			return

		system_msgs = [m for m in self.messages if m["role"] == "system"]
		non_system_msgs = [m for m in self.messages if m["role"] != "system"]
		initial_system = system_msgs[0] if system_msgs else None
		first_user = non_system_msgs[0] if non_system_msgs else None
		rest = non_system_msgs[1:] if len(non_system_msgs) > 1 else []

		if not rest:
			return

		if len(rest) > keep_last:
			to_summarize = rest[:-keep_last]
			to_keep = rest[-keep_last:]
		else:
			to_summarize = rest
			to_keep = []

		from secator.ai.llm import call_llm
		from secator.rich import console
		from secator.utils import format_token_count

		# The tail cut can separate tool results from their call.
		_strip_orphan_tool_blocks(to_keep)

		# Stubbing is free and lossless, and keeps the prefix stable for prompt caching: when it
		# is enough, no summary is made.
		self._stub_recoverable_tool_results(to_summarize)
		if not self.should_compact(model):
			return

		usable = _usable_tokens(model)
		target_tokens = int(usable * 0.3)
		max_words = target_tokens // 2  # rough tokens-to-words ratio

		history_text = json.dumps(to_summarize, indent=None)
		prompt = SUMMARIZATION_PROMPT.format(history=history_text, max_words=max_words)
		token_str = format_token_count(self.count_tokens(model), icon='arrow_up')
		with console.status(f"[bold orange3]Compacting chat history...[/] [gray42] • {token_str}[/]", spinner="dots"):
			result = call_llm(
				[{"role": "user", "content": prompt}], model, 0.3, api_base, api_key, purpose='compaction')

		usage = result.get("usage") or {}
		for attr, key, cast in (
			("billed_tokens", "tokens", int),
			("billed_prompt_tokens", "prompt_tokens", int),
			("billed_completion_tokens", "completion_tokens", int),
			("billed_cost", "cost", float),
		):
			try:
				setattr(self, attr, getattr(self, attr) + cast(usage.get(key) or 0))
			except (TypeError, ValueError):
				pass

		self.messages = []
		if initial_system:
			self.messages.append(initial_system)
		if first_user:
			self.messages.append(first_user)
		self.messages.append({"role": "user", "content": f"Summary of previous iterations:\n\n{result['content']}"})
		self.messages.extend(to_keep)

	def get_action_budget(self, model: str) -> int:
		"""Token budget of one tool result: half of what is left in the window, at most MAX_ACTION_TOKENS."""
		available = _usable_tokens(model) - self.count_tokens(model)
		budget = min(MAX_ACTION_TOKENS, available // 2)
		debug(
			f'action_budget={budget} (max={MAX_ACTION_TOKENS}, 50% of available={available // 2})',
			sub='runner.ai.context'
		)
		return budget


def _tool_call_fields(tc) -> Tuple[str, str]:
	"""``(name, arguments)`` of a tool call, given as a dict or as an SDK object."""
	fn = tc.get("function", {}) if isinstance(tc, dict) else getattr(tc, "function", None)
	if isinstance(fn, dict):
		return fn.get("name", ""), fn.get("arguments", "")
	if fn is not None:
		return getattr(fn, "name", ""), getattr(fn, "arguments", "")
	return "", ""


def _strip_orphan_tool_blocks(messages: List[Dict]) -> int:
	"""Drop tool results that do not follow the assistant message holding their call; returns the count."""
	removed = 0
	i = 0
	while i < len(messages):
		if messages[i].get("role") != "tool":
			i += 1
			continue
		prev = messages[i - 1] if i > 0 else None
		rooted = bool(prev and prev.get("role") == "assistant" and prev.get("tool_calls"))
		if rooted:
			# A result whose id is not one of the parent's calls is rejected by providers too.
			ids = {tc.get("id") if isinstance(tc, dict) else getattr(tc, "id", None) for tc in prev["tool_calls"]}
			while i < len(messages) and messages[i].get("role") == "tool":
				if messages[i].get("tool_call_id") in ids:
					i += 1
				else:
					messages.pop(i)
					removed += 1
			continue
		while i < len(messages) and messages[i].get("role") == "tool":
			messages.pop(i)
			removed += 1
	return removed


def _dedupe_tool_results(messages: List[Dict]) -> int:
	"""Keep one result per tool call id in each run of tool messages (providers reject more); returns the count."""
	removed = 0
	i = 0
	while i < len(messages):
		if messages[i].get("role") != "tool":
			i += 1
			continue
		seen = set()
		j = i
		while j < len(messages) and messages[j].get("role") == "tool":
			tc_id = messages[j].get("tool_call_id")
			if tc_id is not None and tc_id in seen:
				del messages[j]
				removed += 1
				continue
			if tc_id is not None:
				seen.add(tc_id)
			j += 1
		i = j
	return removed


# Result of a call that ran and has nothing to report.
TOOL_ACK_RESULT = '{"status":"acknowledged"}'


# Result of a call with none recorded. Every dispatched call records one, so this call was
# interrupted; the acknowledgement would tell the model it ran.
TOOL_NOT_RUN_RESULT = json.dumps({
	"status": "not_run",
	"error": (
		"No result was recorded for this call: the run was interrupted before it returned "
		"(e.g. it ended while waiting for a permission answer, or stopped mid-turn). It may "
		"not have run, or may have run without its result reaching you. This is not an error "
		"from the command itself, nor from running calls in parallel. Check for its effects "
		"before re-issuing it (for a task, workflow or scan, query the workspace for its "
		"findings)."),
}, separators=(',', ':'))


# Tools that end the turn, so their call has no result (`follow_up`: `stop` in older transcripts).
_RESULTLESS_TOOLS = frozenset({"stop", "follow_up"})


def _repair_orphan_tool_uses(messages: List[Dict]) -> int:
	"""Make every tool call have exactly one result right after it, in place; returns the changes made.

	Providers reject a transcript otherwise. Results without a call and duplicates are dropped; a
	call without a result gets one: acknowledged for a turn-ending tool, "not run" for any other.
	"""
	repaired = _strip_orphan_tool_blocks(messages)
	repaired += _dedupe_tool_results(messages)
	inserted = 0
	i = 0
	while i < len(messages):
		msg = messages[i]
		tool_calls = msg.get("tool_calls") if msg.get("role") == "assistant" else None
		if not tool_calls:
			i += 1
			continue

		j = i + 1
		satisfied = set()
		while j < len(messages) and messages[j].get("role") == "tool":
			tc_id = messages[j].get("tool_call_id")
			if tc_id:
				satisfied.add(tc_id)
			j += 1

		to_insert = []
		for tc in tool_calls:
			tc_id = tc.get("id") if isinstance(tc, dict) else getattr(tc, "id", None)
			if not tc_id or tc_id in satisfied:
				continue
			name, _ = _tool_call_fields(tc)
			to_insert.append({
				"role": "tool",
				"tool_call_id": tc_id,
				"name": name,
				"content": TOOL_ACK_RESULT if name in _RESULTLESS_TOOLS else TOOL_NOT_RUN_RESULT,
			})

		if to_insert:
			messages[j:j] = to_insert
			inserted += len(to_insert)
			j += len(to_insert)

		i = j
	return repaired + inserted
