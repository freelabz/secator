# secator/ai/history.py
"""Chat history management for AI task - litellm format."""
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from secator.utils import debug


OUTPUT_TOKEN_RESERVATION = 8192  # Reserve for LLM response
COMPACTION_THRESHOLD_PCT = 85    # Trigger compaction at 85% of usable context
MAX_ACTION_TOKENS = 10_000       # Hard cap per action result

# Hard cap on a persisted transcript message (BSON-safety backstop, well under
# Mongo's 16MB doc limit) -- not primary truncation, which happens upstream via truncate_to_tokens.
MAX_PERSISTED_MESSAGE_CHARS = 12000


def _cap(text, max_chars):
	if isinstance(text, str) and len(text) > max_chars:
		return text[:max_chars] + '…[capped]'
	return text


def cap_message(msg: dict, max_chars: int = MAX_PERSISTED_MESSAGE_CHARS) -> dict:
	"""Return a copy of a litellm message with content + tool-call arguments
	capped to max_chars (BSON-safety backstop). Non-string/short fields untouched."""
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
	"""Classify a ``user``-role history message for display: ``(kind, text)``.

	The model-facing history mixes the user's own turns with messages the loop injects
	under the ``user`` role, which a display must not show as if the user typed them.
	Recognised from their (code-generated) shape, so it also works on sessions saved before
	any marker existed, and the model-facing messages stay byte-identical:

	- ``internal``: a per-iteration control message from ``format_continue`` — exactly
	  ``{"iteration": N, "max": M, "instruction": "..."}`` — never displayed;
	- ``summary``: a compaction summary (``Summary of previous iterations: ...``);
	- ``user``: a real user turn (a mid-run steer is shown without its prefix).
	"""
	text = content if isinstance(content, str) else ""
	stripped = text.strip()
	if stripped.startswith("{") and '"instruction"' in stripped:
		try:
			data = json.loads(stripped)
		except ValueError:
			data = None
		# the exact shape format_continue produces: {"iteration": int, "max": int|"unlimited",
		# "instruction": str} — a user pasting JSON with only some of these stays visible
		if (isinstance(data, dict) and set(data) == {"iteration", "max", "instruction"}
				and isinstance(data["iteration"], int) and isinstance(data["instruction"], str)):
			return "internal", ""
	if stripped.startswith(SUMMARY_PREFIX):
		return "summary", stripped[len(SUMMARY_PREFIX):].strip()
	if text.startswith(STEER_PREFIX):
		return "user", text[len(STEER_PREFIX):]
	return "user", text


def get_context_window(model: str) -> int:
	"""Get model's context window size from litellm.

	Args:
		model: LLM model name

	Returns:
		Context window size in tokens (falls back to CONFIG.addons.ai.context_window on error or empty info)
	"""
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
	"""Truncate content to fit within token budget.

	Args:
		content: Content to truncate
		max_tokens: Maximum tokens allowed
		model: LLM model name for token counting
		hint: Optional guidance appended right after the [TRUNCATED] marker, telling
			the model how to get the rest (the caller knows the result type — e.g. for
			a task/workflow the findings are queryable by `_context.task_id`).

	Returns:
		Original content if under budget, or truncated with [TRUNCATED] marker
	"""
	import litellm
	current = litellm.token_counter(model=model, text=content)
	if current <= max_tokens:
		debug(f'no truncation needed: {current} <= {max_tokens} tokens', sub='runner.ai.context')
		return content

	debug(f'truncating: {current} > {max_tokens} tokens', sub='runner.ai.context')

	# Truncate content (ratio-based with 10% safety margin)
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
	"""Manages chat history in litellm message format.

	This is a thin wrapper around a list of message dicts that can be
	passed directly to litellm.completion().

	Attributes:
		messages: List of message dicts with 'role' and 'content' keys
	"""

	messages: List[Dict[str, str]] = field(default_factory=list)
	model: Optional[str] = None
	# Billed token/cost usage accrued by LLM calls this object makes internally
	# (history summarization/compaction). The owning `ai` task drains these into
	# context.ai_tokens so summarization is billed alongside the main loop.
	billed_tokens: int = 0
	billed_prompt_tokens: int = 0
	billed_completion_tokens: int = 0
	billed_cost: float = 0.0

	def set_system(self, content: str) -> None:
		"""Replace the first system message, or insert one at the start.

		Invalidates any cached token count for the system message.
		"""
		for msg in self.messages:
			if msg["role"] == "system":
				msg["content"] = content
				msg.pop("_token_count", None)  # Invalidate cache
				msg.pop("_token_model", None)
				return
		self.messages.insert(0, {"role": "system", "content": content})

	def add_user(self, content: str) -> None:
		self.messages.append({"role": "user", "content": content})

	def add_assistant(self, content: str) -> None:
		self.messages.append({"role": "assistant", "content": content})

	def add_assistant_with_tool_calls(self, content: Optional[str], tool_calls: list) -> None:
		"""Add an assistant message that includes tool calls.

		Args:
			content: Optional text content (None when LLM returns only tool calls)
			tool_calls: List of tool call dicts from the LLM response
		"""
		msg = {"role": "assistant", "tool_calls": tool_calls}
		if content is not None:
			msg["content"] = content
		self.messages.append(msg)

	def add_tool_result(self, name: str, tool_call_id: str, content: str,
						runner_id: str = "", runner_type: str = "") -> None:
		"""Add a tool result message.

		Args:
			name: Function name
			tool_call_id: ID of the tool call this result responds to
			content: The tool's output content
			runner_id: For a store-backed runner tool (run_task/workflow/scan), the id its
				findings are scoped by (``_context.<runner_type>_id``). Stamped as a
				``_runner_*`` message key (mirrors ``_token_count`` — ignored by providers,
				persisted with the message) so compaction can STUB this result to a
				recoverable workspace pointer instead of LLM-summarizing it.
			runner_type: ``task`` / ``workflow`` / ``scan``.
		"""
		msg = {"role": "tool", "tool_call_id": tool_call_id, "name": name, "content": content}
		if name:
			msg["name"] = name
		if runner_id and runner_type:
			msg["_runner_id"] = runner_id
			msg["_runner_type"] = runner_type
		self.messages.append(msg)

	def to_messages(self, max_tokens_total: int = 0) -> List[Dict[str, str]]:
		"""Return a copy of the messages list, trimming if over the effective budget.

		Uses litellm's trim_messages which preserves system messages and recent
		context while removing oldest messages first.

		Args:
			max_tokens_total: Requested hard token limit (0 = no explicit cap).
		"""
		budget = self._trim_budget(max_tokens_total)
		msgs = self.trim(budget) if budget > 0 else self.messages.copy()
		# Repair FORWARD orphan tool_uses before every LLM call: an assistant
		# tool_call with no matching tool_result. `stop` never gets one (the turn ends
		# on it), and a turn interrupted before its results were recorded leaves its
		# calls unmatched. Providers reject/degrade on an unmatched tool_call, so
		# synthesize a result: acknowledged for `stop`, "not run" for anything else
		# (see _repair_orphan_tool_uses).
		# Mutates the returned COPY only — self.messages (live history) is untouched,
		# so the synthetic acks stay ephemeral (rebuilt each turn). trim() already
		# handles LEADING orphans; this covers the forward ones on both paths.
		_repair_orphan_tool_uses(msgs)
		return msgs

	def _trim_budget(self, max_tokens_total: int = 0) -> int:
		"""Effective trim budget, capped to the model's real context window.

		A flat max_tokens_total (e.g. 100k) ignores the model window and
		fails with context_length_exceeded on smaller-window models. Cap it to
		get_context_window(model) - OUTPUT_TOKEN_RESERVATION (headroom for the
		response), and use that window-derived budget even when no explicit cap
		is set. With no model known, keep the legacy caller-driven behavior.
		"""
		if not self.model:
			return max_tokens_total
		window_budget = max(_usable_tokens(self.model), 1)
		if max_tokens_total > 0:
			return min(max_tokens_total, window_budget)
		return window_budget

	def trim(self, max_tokens: int) -> List[Dict[str, str]]:
		"""Trim messages to fit under max_tokens using litellm's trim_messages.

		Preserves system messages and recent context, removing oldest messages first.
		Also attempts to shorten individual messages before dropping them entirely.

		Args:
			max_tokens: Maximum token limit for the messages.

		Returns:
			Trimmed list of messages.
		"""
		from litellm.utils import trim_messages
		from secator.rich import console
		from secator.output_types import Warning

		original_count = len(self.messages)
		# litellm's trim_messages does len(msg["content"]), which raises TypeError when an
		# assistant turn carries only tool_calls (content=None/absent) -- coerce to "" first.
		# Wrap the call so a trimmer bug degrades to untrimmed history instead of crashing.
		sanitized = [dict(m, content="") if m.get("content") is None else m for m in self.messages]
		try:
			trimmed = trim_messages(sanitized, max_tokens=max_tokens)
		except Exception as e:  # noqa: BLE001 - a token-trimming crash must never kill the AI loop
			console.print(Warning(
				message=f'Chat history trim failed ({type(e).__name__}: {e}); using untrimmed history.'
			))
			trimmed = sanitized

		# litellm drops the OLDEST messages with no tool-pairing awareness, so the
		# kept window can START with an orphan tool_result whose assistant(tool_calls)
		# parent was dropped — Anthropic/OpenAI reject that. Drop leading orphans.
		_strip_orphan_tool_blocks(trimmed)
		# Undo the "" coercion on tool-call turns: an assistant message with tool_calls
		# and content "" is read as a text message by some Chat-to-Responses converters,
		# which then drop its tool calls and reject the following tool results.
		for m in trimmed:
			if m.get("role") == "assistant" and m.get("tool_calls") and m.get("content") == "":
				m.pop("content")
		dropped = original_count - len(trimmed)

		if dropped:
			console.print(Warning(
				message=f'Chat history trimmed: dropped {dropped} messages to fit under {max_tokens} tokens.'
			))

		# Update internal state with trimmed messages
		self.messages = trimmed
		return trimmed

	def clear(self) -> None:
		self.messages = []

	def count_tokens(self, model: str = None) -> int:
		"""Count tokens using litellm, with per-message caching.

		Args:
			model: LLM model name (required if self.model not set)

		Returns:
			Total token count across all messages

		Raises:
			ValueError: If no model provided and self.model not set
		"""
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
		"""Count tokens per message role, reusing per-message cache.

		Calls count_tokens() first to ensure cache is populated,
		then aggregates by role.

		Args:
			model: LLM model name (required if self.model not set)

		Returns:
			Dict mapping role to token count, plus 'total' key
		"""
		self.count_tokens(model)
		by_role: Dict[str, int] = {}
		for msg in self.messages:
			role = msg.get("role", "unknown")
			by_role[role] = by_role.get(role, 0) + msg.get("_token_count", 0)
		by_role["total"] = sum(by_role.values())
		return by_role

	def get_available_tokens(self, model: str) -> int:
		"""Return tokens available for new content.

		Args:
			model: LLM model name

		Returns:
			Available tokens (context - reservation - used)
		"""
		context_window = get_context_window(model)
		usable = _usable_tokens(model)
		used = self.count_tokens(model)
		available = usable - used
		debug(
			f'available={available} (context={context_window}, reserved={OUTPUT_TOKEN_RESERVATION}, used={used})',
			sub='runner.ai.context'
		)
		return available

	def should_compact(self, model: str) -> bool:
		"""Check if compaction needed based on % of context used.

		Args:
			model: LLM model name

		Returns:
			True if compaction needed
		"""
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
		"""Summarize history if token usage exceeds percentage threshold.

		Uses should_compact() to determine if compaction is needed based on
		percentage of usable context (default 85%).

		Args:
			model: LLM model name
			api_base: Optional API base URL
			api_key: Optional API key

		Returns:
			tuple: (compacted, old_tokens, new_tokens)
		"""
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
		"""Replace store-backed tool results (those stamped with `_runner_id` — the
		run_task/workflow/scan findings that persist in the workspace) with a compact,
		recoverable stub pointing at how to re-read them. Deterministic (no LLM), lossless
		(``query_workspace`` rehydrates by runner id), and the tool message stays in place
		so tool_call/result pairing is untouched. Mutates the given messages in place (they
		are the same dict objects as ``self.messages``) and returns the count stubbed.
		"""
		stubbed = 0
		for m in msgs:
			if m.get("role") != "tool" or not m.get("_runner_id"):
				continue
			if '"aged_out"' in (m.get("content") or ""):
				continue  # already stubbed (idempotent across repeated compactions)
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
			m.pop("_token_count", None)   # content changed -> invalidate the cached count
			m.pop("_token_model", None)
			stubbed += 1
		return stubbed

	def compact(self, model: str, api_base: Optional[str] = None,
				api_key: Optional[str] = None) -> None:
		"""Summarize non-system messages using an LLM, keeping the initial system prompt
		and the last few messages intact so the LLM retains recent context.

		Args:
			model: LLM model name
			api_base: Optional API base URL
			api_key: Optional API key
		"""
		keep_last = 4
		if len(self.messages) <= 2:
			return

		# Preserve system prompt and first user message, summarize the rest
		system_msgs = [m for m in self.messages if m["role"] == "system"]
		non_system_msgs = [m for m in self.messages if m["role"] != "system"]
		initial_system = system_msgs[0] if system_msgs else None
		first_user = non_system_msgs[0] if non_system_msgs else None
		rest = non_system_msgs[1:] if len(non_system_msgs) > 1 else []

		if not rest:
			return

		# Split rest into messages to summarize and recent messages to keep
		if len(rest) > keep_last:
			to_summarize = rest[:-keep_last]
			to_keep = rest[-keep_last:]
		else:
			to_summarize = rest
			to_keep = []

		from secator.ai.llm import call_llm
		from secator.rich import console
		from secator.utils import format_token_count

		# The blind keep_last tail cut can leave to_keep STARTING with a tool_result
		# whose assistant(tool_calls) parent fell into to_summarize — strip those so
		# the rebuilt window never begins on an orphan tool_result.
		_strip_orphan_tool_blocks(to_keep)

		# Phase 1 — deterministic, recoverable stubbing. Store-backed tool results
		# (run_task/workflow/scan, tagged with `_runner_id`) are the bulk of the window and
		# are losslessly re-readable from the workspace, so clear them to a compact pointer
		# for FREE (no LLM call) instead of summarizing. If that alone brings us back under
		# the threshold, keep the (now-small) messages in place and skip the summary — it's
		# cheaper, lossless, keeps tool_call/result pairing intact, and the prefix stays
		# stable for prompt caching going forward. Only the OLD results (to_summarize) are
		# touched; the kept tail stays full for the model to work with.
		self._stub_recoverable_tool_results(to_summarize)
		if not self.should_compact(model):
			return

		# Phase 2 — still over budget: summarize the remainder (shell output, reasoning,
		# non-recoverable results; stubbed results now cost almost nothing to carry).
		# Calculate target summary size based on available context
		usable = _usable_tokens(model)
		target_tokens = int(usable * 0.3)  # Target 30% of usable context
		max_words = target_tokens // 2  # Rough tokens-to-words ratio

		history_text = json.dumps(to_summarize, indent=None)
		prompt = SUMMARIZATION_PROMPT.format(history=history_text, max_words=max_words)
		token_str = format_token_count(self.count_tokens(model), icon='arrow_up')
		with console.status(f"[bold orange3]Compacting chat history...[/] [gray42] • {token_str}[/]", spinner="dots"):
			result = call_llm(
				[{"role": "user", "content": prompt}], model, 0.3, api_base, api_key, purpose='compaction')

		# Record billed usage of the summarization call so the owning task can
		# roll it into context.ai_tokens. Missing usage counts as 0.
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
		"""Get max tokens allowed for a single action's combined output.

		Returns the smaller of:
		- MAX_ACTION_TOKENS (10k hard cap)
		- 50% of available context

		Args:
			model: LLM model name

		Returns:
			Token budget for action result
		"""
		available = self.get_available_tokens(model)
		budget = min(MAX_ACTION_TOKENS, available // 2)
		debug(
			f'action_budget={budget} (max={MAX_ACTION_TOKENS}, 50% of available={available // 2})',
			sub='runner.ai.context'
		)
		return budget


def _tool_call_fields(tc) -> Tuple[str, str]:
	"""Extract (name, arguments) from a tool_call, handling both the dict shape
	(litellm/OpenAI JSON) and the SDK object shape (attribute access)."""
	fn = tc.get("function", {}) if isinstance(tc, dict) else getattr(tc, "function", None)
	if isinstance(fn, dict):
		return fn.get("name", ""), fn.get("arguments", "")
	if fn is not None:
		return getattr(fn, "name", ""), getattr(fn, "arguments", "")
	return "", ""


def _strip_orphan_tool_blocks(messages: List[Dict]) -> int:
	"""Drop any run of 'tool' messages not rooted at an assistant(tool_calls) parent.

	A tool-result block is valid only right after an ``assistant`` carrying ``tool_calls``. Trim and
	compaction can drop that parent, leaving the window starting with a ``tool`` message or with one
	after a ``user``, which providers reject. Mutates in place; returns the count removed.
	"""
	removed = 0
	i = 0
	while i < len(messages):
		if messages[i].get("role") != "tool":
			i += 1
			continue
		prev = messages[i - 1] if i > 0 else None
		rooted = bool(prev and prev.get("role") == "assistant" and prev.get("tool_calls"))
		if rooted:
			# Within the block, also drop a result whose id is not one of the parent's
			# calls ("No tool call found for function call output with call_id ...").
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
	"""Drop duplicate tool_result messages sharing a tool_call_id.

	Anthropic (and OpenRouter's providers) fold consecutive 'tool' messages into a
	single user turn and reject more than one tool_result per tool_use id
	("each tool_use must have a single result. Found multiple tool_result blocks
	with id X") — a NON-retryable 400. Duplicates arise when batch results are
	grouped out of order (itertools.groupby only groups *consecutive* keys), or
	when history trim/compaction restructures the window. Within each run of
	consecutive 'tool' messages, keep the first result for each id and drop the
	rest (in place). Returns the number removed.
	"""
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
				continue  # a message shifted into j; re-check without advancing
			if tc_id is not None:
				seen.add(tc_id)
			j += 1
		i = j
	return removed


# Tool result recorded for a call that ran but produced nothing to report (e.g. `stop`, which
# ends the turn, or a tool whose only output is a display item).
TOOL_ACK_RESULT = '{"status":"acknowledged"}'


# Placeholder for a tool call that has NO recorded result. Every call the `ai` task dispatches
# gets a result in history (see `_ack_resultless_calls` in the `ai` task), so a call without one
# was interrupted before it returned: the run ended while waiting on a permission answer, or the
# worker stopped mid-turn, and the turn is restored later. Never answer it with TOOL_ACK_RESULT:
# the model would read "ran, no output" for a call that never executed.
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


# Tools whose calls never get a tool_result by design: `stop` ends the turn and the user's
# answer follows it directly (`follow_up` is its former name, still found in older
# transcripts). A missing result for these is expected, not an interruption.
_RESULTLESS_TOOLS = frozenset({"stop", "follow_up"})


def _repair_orphan_tool_uses(messages: List[Dict]) -> int:
	"""Repair orphan tool_use/tool_result pairing for Anthropic/OpenAI.

	Two defects are fixed (both mutate `messages` in place):
	- Orphan tool_results: a tool_result whose assistant(tool_calls) parent was
	  trimmed away (see `_strip_orphan_tool_blocks`).
	- FORWARD orphan tool_uses: an assistant tool_use block not immediately
	  followed by a matching tool_result. A `stop` call gets an acknowledged
	  result; any other call gets TOOL_NOT_RUN_RESULT, since a dispatched call
	  always has a recorded result and a missing one means it was interrupted.

	Args:
		messages: List of message dicts in litellm/OpenAI format.

	Returns:
		Number of messages removed or synthetic tool_results inserted.
	"""
	# Orphan tool_results (leading, or stranded after a user when the assistant(tool_calls)
	# parent was trimmed) have no matching tool_use in this window — drop them so providers
	# don't reject "tool_result without matching tool_use" / "tool after role user".
	repaired = _strip_orphan_tool_blocks(messages)
	# Duplicate tool_results for one id are rejected as a non-retryable 400 — drop
	# extras so the request is valid (and, when hit as a 400, so the retry repairs it).
	repaired += _dedupe_tool_results(messages)
	inserted = 0
	i = 0
	while i < len(messages):
		msg = messages[i]
		tool_calls = msg.get("tool_calls") if msg.get("role") == "assistant" else None
		if not tool_calls:
			i += 1
			continue

		# Scan the contiguous 'tool' messages that follow; record satisfied ids.
		j = i + 1
		satisfied = set()
		while j < len(messages) and messages[j].get("role") == "tool":
			tc_id = messages[j].get("tool_call_id")
			if tc_id:
				satisfied.add(tc_id)
			j += 1

		# Synthesize missing tool_results, inserting them just before the next
		# non-tool message so they stay within the tool-response block.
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
