"""Chat history of the `ai` task: messages, trimming, compaction, tool-call pairing."""
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from secator.config import CONFIG
from secator.output_types import Warning
from secator.rich import console
from secator.utils import debug

OUTPUT_TOKEN_RESERVATION = CONFIG.addons.ai.max_output_tokens  # kept free for the model's reply
COMPACTION_THRESHOLD_PCT = 85    # of the usable window
MAX_ACTION_TOKENS = 10_000       # per tool result
COMPACTION_KEEP_LAST = 4         # messages left as they are after the summary

# Cap on a persisted message, to keep a stored doc far below the size limit of document stores.
MAX_PERSISTED_MESSAGE_CHARS = 12000

# Prefixes the loop puts on user-role messages that are not typed by the user as-is.
STEER_PREFIX = "[User interjected]: "
SUMMARY_PREFIX = "Summary of previous iterations:"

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

# What a model gets in place of a message the provider blocked: sending it again is blocked again.
BLOCKED_STUB = "[message withheld: the provider blocked it]"

# Tools that end the turn, so their call has no result (`follow_up`: `stop` in older transcripts).
_RESULTLESS_TOOLS = frozenset({"stop", "follow_up"})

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


def _cap(text, max_chars):
	if isinstance(text, str) and len(text) > max_chars:
		return text[:max_chars] + '…[capped]'
	return text


def _cap_values(value, max_chars):
	if isinstance(value, dict):
		return {key: _cap_values(item, max_chars) for key, item in value.items()}
	if isinstance(value, list):
		return [_cap_values(item, max_chars) for item in value]
	return _cap(value, max_chars)


def _cap_arguments(arguments, max_chars):
	"""Tool-call arguments capped value by value: what is stored is still the JSON a provider can read back."""
	if not isinstance(arguments, str) or len(arguments) <= max_chars:
		return arguments
	try:
		parsed = json.loads(arguments)
	except ValueError:
		parsed = {"malformed_arguments": arguments}
	each = max_chars  # per value; halved until the whole fits (several long values, or escapes)
	while len(arguments) > max_chars + 100 and each > 16:
		arguments = json.dumps(_cap_values(parsed, each))
		each //= 2
	return arguments


def cap_message(msg: dict, max_chars: int = MAX_PERSISTED_MESSAGE_CHARS) -> dict:
	"""A copy of a message with its content and tool-call arguments capped to ``max_chars``."""
	out = dict(msg)
	if 'content' in out:
		out['content'] = _cap(out['content'], max_chars)
	if out.get('tool_calls'):
		out['tool_calls'] = [
			{**tc, 'function': {**tc['function'], 'arguments': _cap_arguments(tc['function'].get('arguments'), max_chars)}}
			if tc.get('function') else tc
			for tc in out['tool_calls']
		]
	return out


def classify_user_message(content) -> Tuple[str, str]:
	"""``(kind, text)`` of a user-role message: ``internal`` (loop control), ``summary`` or ``user``."""
	text = content if isinstance(content, str) else ""
	stripped = text.strip()
	if stripped.startswith("{"):
		try:
			data = json.loads(stripped)
		except ValueError:
			data = None
		# Only the exact shapes of format_continue are internal: other JSON a user pastes stays visible.
		if (isinstance(data, dict) and set(data) in ({"iteration", "max"}, {"iteration", "max", "instruction"})
				and isinstance(data["iteration"], int) and isinstance(data.get("instruction", ""), str)):
			return "internal", ""
	if stripped.startswith("<background_wake>"):  # a ``wake``: background jobs ended while the run waited
		return "internal", ""
	if stripped.startswith(SUMMARY_PREFIX):
		return "summary", stripped[len(SUMMARY_PREFIX):].strip()
	return "user", text.removeprefix(STEER_PREFIX)


def tokens_by_category(messages, model: str) -> Dict[str, int]:
	"""Tokens of ``messages`` per kind of content: the per-message counts of ``count_tokens`` (counted again
	with the same tokenizer when missing), the assistant turns split into their text and their tool calls."""
	import litellm
	out = {}
	for msg in messages:
		count = msg.get("_token_count")
		if count is None or msg.get("_token_model") != model:
			count = litellm.token_counter(model=model, messages=[msg])
		role = msg.get("role")
		if role == "user":
			kind = {"internal": "loop instructions", "summary": "summary"}.get(
				classify_user_message(msg.get("content"))[0], "user messages")
		elif role == "assistant" and msg.get("tool_calls"):
			calls = min(count, litellm.token_counter(model=model, text=json.dumps(msg["tool_calls"])))
			out["tool calls"] = out.get("tool calls", 0) + calls
			count, kind = count - calls, "assistant messages"
		else:
			kind = {"system": "system prompt", "assistant": "assistant messages", "tool": "tool results"}.get(
				role, role or "other")
		out[kind] = out.get(kind, 0) + count
	return out


def get_context_window(model: str) -> int:
	"""The model's context window in tokens, from litellm, else ``addons.ai.context_window``."""
	import litellm
	try:
		info = litellm.get_model_info(model) or {}
	except Exception:  # noqa: BLE001 - raised for a model litellm does not know
		info = {}
	return info.get("max_input_tokens") or info.get("max_tokens") or CONFIG.addons.ai.context_window


def _usable_tokens(model: str) -> int:
	"""The model's context window minus the room kept for its reply."""
	return get_context_window(model) - OUTPUT_TOKEN_RESERVATION


def truncate_to_tokens(content: str, max_tokens: int, model: str, hint: str = "") -> str:
	"""Cut ``content`` to ``max_tokens``, ending with a ``[TRUNCATED]`` marker followed by ``hint``."""
	import litellm
	current = litellm.token_counter(model=model, text=content)
	if current <= max_tokens:
		return content
	debug(f'truncating: {current} > {max_tokens} tokens', sub='runner.ai.context')
	# Characters per token vary: cut by ratio, with a 10% margin.
	return content[:int(len(content) * max_tokens / current * 0.9)] + f"\n\n[TRUNCATED]{hint}"


def blocked_tail(messages):
	"""The messages after the last reply a blocked call was the first to send: neither the system prompt, nor a
	summary, nor a message an earlier block flagged."""
	start = next((i + 1 for i in range(len(messages) - 1, -1, -1) if messages[i].get("role") == "assistant"), 0)
	return [m for m in messages[start:] if m.get("role") != "system" and not m.get("_blocked")
	        and not str(m.get("content") or "").startswith(SUMMARY_PREFIX)]


def _withheld(messages, answering=False):
	"""The messages with a stub in place of the content of the blocked ones, but the last blocked while
	``answering``. A stub, not a drop: a result stays paired with its call, and the turns keep their order."""
	return [dict(m, content=BLOCKED_STUB) if m.get("_blocked") and not (answering and m["_blocked"] == "last") else m
	        for m in messages]


def _forget_token_count(msg):
	msg.pop("_token_count", None)
	msg.pop("_token_model", None)


@dataclass
class ChatHistory:
	"""The messages of a conversation, in the format sent to the model."""

	messages: List[Dict[str, str]] = field(default_factory=list)
	model: Optional[str] = None
	answering: bool = False  # the last blocked messages are still sent: the fallback model answers them

	def set_system(self, content: str) -> None:
		"""Replace the system message, or insert one first."""
		for msg in self.messages:
			if msg["role"] == "system":
				msg["content"] = content
				_forget_token_count(msg)
				return
		self.messages.insert(0, {"role": "system", "content": content})

	def add_user(self, content: str) -> None:
		self.messages.append({"role": "user", "content": content})

	def last_instruction(self) -> str:
		"""The instruction of the latest loop message that carries one, as stored ('' when none is left)."""
		for msg in reversed(self.messages):
			content = msg.get("content")
			# a background wake is internal too, but it is text, not a loop message
			if (msg["role"] == "user" and classify_user_message(content)[0] == "internal"
					and content.lstrip().startswith("{")):
				instruction = json.loads(content).get("instruction")
				if instruction:
					return instruction
		return ""

	def add_assistant(self, content: str) -> None:
		self.messages.append({"role": "assistant", "content": content})

	def add_tool_result(self, name: str, tool_call_id: str, content: str,
						runner_id: str = "", runner_type: str = "") -> None:
		"""Add a tool result; ``runner_id`` / ``runner_type`` let compaction stub it (see ``compact``)."""
		msg = {"role": "tool", "tool_call_id": tool_call_id, "name": name, "content": content}
		if runner_id and runner_type:
			msg["_runner_id"] = runner_id
			msg["_runner_type"] = runner_type
		self.messages.append(msg)

	def block(self) -> int:
		"""Flag the messages after the last reply as blocked by the provider; how many. They are withheld from
		every later call, but sent while ``answering``: the fallback model answers them in the turn of the block."""
		tail = blocked_tail(self.messages)
		for msg in self.messages:
			if msg.get("_blocked"):
				msg["_blocked"] = True
		for msg in tail:
			msg["_blocked"] = "last"
		return len(tail)

	def to_messages(self, max_tokens_total: int = 0) -> List[Dict[str, str]]:
		"""The messages to send: trimmed to the budget, blocked ones withheld, every tool call paired with a result."""
		budget = self._trim_budget(max_tokens_total)
		# A copy: a result made up here is not history.
		msgs = _withheld(self.trim(budget) if budget > 0 else self.messages, self.answering)
		_repair_orphan_tool_uses(msgs)
		return msgs

	def _trim_budget(self, max_tokens_total: int = 0) -> int:
		"""The trim budget: ``max_tokens_total`` capped to the model's usable window (the window alone when 0)."""
		if not self.model:
			return max_tokens_total
		window = max(_usable_tokens(self.model), 1)
		return min(max_tokens_total, window) if max_tokens_total > 0 else window

	def trim(self, max_tokens: int) -> List[Dict[str, str]]:
		"""Drop the oldest messages until the history fits ``max_tokens``; the history keeps the result."""
		from litellm.utils import trim_messages
		import litellm
		original_count = len(self.messages)
		# trim_messages raises on a message without content (a tool-call-only assistant turn).
		trimmed = [dict(m, content="") if m.get("content") is None else m for m in self.messages]
		# The first user turn states the task: it stays, unless it alone takes half of the room.
		first = next((m for m in trimmed if m.get("role") == "user"), None)
		room = litellm.token_counter(model=self.model or "", messages=[first]) if first else max_tokens
		pinned = [first] if room <= max_tokens // 2 else []
		# The newest message is what the model is asked: it stays whatever the room (results with their call).
		# A request it makes too large is refused by the provider, which is said, instead of answering an older turn.
		cut = len(trimmed) - 1
		while cut > 0 and trimmed[cut].get("role") == "tool":
			cut -= 1
		tail = [m for m in trimmed[cut:] if m is not first and m.get("role") != "system"]
		trimmed = [m for m in trimmed if not (pinned and m is first) and not any(m is t for t in tail)]
		room = (room if pinned else 0) + (litellm.token_counter(model=self.model or "", messages=tail) if tail else 0)
		try:
			trimmed = trim_messages(trimmed, max_tokens=max_tokens - room) if max_tokens > room else [
				m for m in trimmed if m.get("role") == "system"]
		except Exception as e:  # noqa: BLE001 - a trimming error must not end the run
			console.print(Warning(
				message=f'Chat history trim failed ({type(e).__name__}: {e}); using untrimmed history.'))
		lead = next((i for i, m in enumerate(trimmed) if m.get("role") != "system"), len(trimmed))
		trimmed[lead:lead] = pinned
		trimmed += tail
		# The cut ignores tool pairing: the window can start with results whose call was dropped.
		_repair_orphan_tool_uses(trimmed, complete=False)
		# Some Chat-to-Responses converters read a tool-call turn with content "" as text and drop
		# its tool calls.
		for m in trimmed:
			if m.get("role") == "assistant" and m.get("tool_calls") and m.get("content") == "":
				m.pop("content")
		dropped = original_count - len(trimmed)
		if dropped:
			console.print(Warning(
				message=f'Chat history trimmed: dropped {dropped} messages to fit under {max_tokens} tokens.'))
		self.messages = trimmed
		return trimmed

	def count_tokens(self, model: str = None) -> int:
		"""Tokens of the history for ``model``; each message caches its count."""
		import litellm
		model = model or self.model
		if not model:
			raise ValueError("Model required for token counting")
		for msg in self.messages:
			if msg.get("_token_count") is None or msg.get("_token_model") != model:
				msg["_token_count"] = litellm.token_counter(model=model, messages=[msg])
				msg["_token_model"] = model
		return sum(msg["_token_count"] for msg in self.messages)

	def count_tokens_by_role(self, model: str = None) -> Dict[str, int]:
		"""Tokens per role, plus their ``total``."""
		total = self.count_tokens(model)
		by_role = {}
		for msg in self.messages:
			role = msg.get("role", "unknown")
			by_role[role] = by_role.get(role, 0) + msg["_token_count"]
		return {**by_role, "total": total}

	def should_compact(self, model: str) -> bool:
		"""Whether the history is above the compaction threshold of the usable window."""
		return self.count_tokens(model) > _usable_tokens(model) * COMPACTION_THRESHOLD_PCT / 100

	def _stub_recoverable_tool_results(self, msgs: List[Dict[str, str]]) -> int:
		"""Replace the results of child runners (stored in the workspace) by a pointer to re-read them."""
		stubbed = 0
		for m in msgs:
			if m.get("role") != "tool" or not m.get("_runner_id"):
				continue
			# Popped: this is what keeps a stub from being stubbed again.
			rid, rtype = m.pop("_runner_id"), m.pop("_runner_type", None) or "task"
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
			_forget_token_count(m)
			stubbed += 1
		return stubbed

	def compact(self, model: str, summarize, force: bool = False, window: int = 0) -> Tuple[Optional[Dict], int, str]:
		"""Shrink the history: stub the results that can be read again, then put a summary in place of all but
		the first user turn and the last messages. ``summarize(prompt)`` is the model call; it is sized to
		``window`` tokens when that is smaller than the model's usable window.

		Returns ``(summary message, kept, error)``: no message when stubbing was enough or the call failed;
		``kept`` counts the assistant and tool messages left after the summary.
		"""
		first_user, *rest = [m for m in self.messages if m["role"] != "system"] or [None]
		cut = len(rest) - COMPACTION_KEEP_LAST if len(rest) > COMPACTION_KEEP_LAST else len(rest)
		if cut == len(rest) and rest and rest[-1]["role"] == "user":  # a short history keeps the request it ends on
			cut -= 1
		while 0 < cut < len(rest) and rest[cut]["role"] == "tool":  # a call stays with its results
			cut -= 1
		to_summarize, to_keep = rest[:cut], rest[cut:]
		# Stubbing is free and lossless, and keeps the prefix stable for prompt caching: when it
		# is enough, no summary is made.
		self._stub_recoverable_tool_results(to_summarize)
		if not to_summarize or not (force or self.should_compact(model)):
			return None, 0, ""
		room = min(window, _usable_tokens(model)) if window > 0 else _usable_tokens(model)
		max_words = int(room * 0.3) // 2  # 30% of the window, at about two tokens per word
		# The summary call has a window too.
		history = truncate_to_tokens(json.dumps(_withheld(to_summarize), indent=None), int(room * 0.8), model)
		reply = summarize(SUMMARIZATION_PROMPT.format(history=history, max_words=max_words))
		if not reply.content:
			return None, 0, reply.error or "empty summary"
		summary = {"role": "user", "content": f"{SUMMARY_PREFIX}\n\n{reply.content}"}
		system = [m for m in self.messages if m["role"] == "system"][:1]
		self.messages = [*system, first_user, summary, *to_keep]
		return summary, sum(m["role"] in ("assistant", "tool") for m in to_keep), ""

	def get_action_budget(self, model: str) -> int:
		"""Token budget of one tool result: half of what is left in the window, at most MAX_ACTION_TOKENS."""
		return min(MAX_ACTION_TOKENS, (_usable_tokens(model) - self.count_tokens(model)) // 2)


def _repair_orphan_tool_uses(messages: List[Dict], complete: bool = True) -> int:
	"""Keep after each message only the results of its tool calls, in place; returns the changes made."""
	# With `complete`, duplicates go too and a call without a result gets one: providers reject a
	# transcript where a call does not have exactly one result right after it.
	out, changes, i = [], 0, 0
	while i < len(messages):
		calls = []
		if messages[i].get("role") != "tool":  # else: results that follow no message
			out.append(messages[i])
			calls = (messages[i].get("role") == "assistant" and messages[i].get("tool_calls")) or []
			i += 1
		ids, seen = [tc.get("id") for tc in calls], set()
		while i < len(messages) and messages[i].get("role") == "tool":
			tc_id = messages[i].get("tool_call_id")
			if tc_id in ids and not (complete and tc_id is not None and tc_id in seen):
				seen.add(tc_id)
				out.append(messages[i])
			else:
				changes += 1
			i += 1
		for tc in calls if complete else []:
			if tc.get("id") and tc["id"] not in seen:
				name = (tc.get("function") or {}).get("name", "")
				# A turn-ending tool ran; any other call was interrupted.
				content = TOOL_ACK_RESULT if name in _RESULTLESS_TOOLS else TOOL_NOT_RUN_RESULT
				out.append({"role": "tool", "tool_call_id": tc["id"], "name": name, "content": content})
				seen.add(tc["id"])
				changes += 1
	messages[:] = out
	return changes
