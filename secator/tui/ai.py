"""AI frontend for the secator TUI.

``AITUI`` subclasses the generic :class:`~secator.tui.app.TUIApp` and adds the AI-specific
item handling: ``_type:"ai"`` items (responses as Markdown, runner cards, finding actions),
the subagent drill-in views and the model view.
"""
from __future__ import annotations

import asyncio
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import timezone

from rich.markup import escape
from rich.text import Text
from textual.containers import VerticalScroll
from textual.widgets import Static

from secator.ai.runner_history import parse_dt
from secator.output_types.ai import AI_TYPES
from secator.tui.app import TUIApp
from secator.tui.model_view import (
	MODEL_VIEW_OFF, MODEL_VIEW_ON, message_signature, model_view_entries, model_view_summary)
from secator.tui.render import markdown_text, user_markdown
from secator.tui.widgets import (
	FINDING_ACTIONS, ConversationScroll, HandbackPanel, ModelMessagePanel, RunGroup, RunnerPanel,
	SelectableStatic, SlashCommand, SubagentRow, TOOL_VERBS, ToolCallPanel, finding_action, query_results)


def _finding_sig(d: dict) -> tuple:
	"""Identity of a finding from the fields that locate it, to match it before it has a _uuid."""
	return (
		d.get("_type"), d.get("name"), d.get("matched_at"), d.get("url"),
		d.get("ip"), d.get("host"), d.get("port"), d.get("severity"),
	)


# the fields an update_finding result names: "Updated finding <uuid> (<field>, <field>)."
_UPDATED_FIELDS = re.compile(r"\(([^()]*)\)\.$")

# A built-in tool's own item -> what its card shows expanded: the extra_data value of that key (the content when
# empty), for a list these keys of each entry. Its title is the summary of its console card (see AI_TYPES).
_TOOL_CARDS = {
	"plan": ("items", ("status", "text")),
	"list_runners": ("runners", ("name", "status", "targets", "start_time", "elapsed_human", "run_id")),
	"web_search": ("results", ("title", "url")),
	"fetch_url": ("", ()),
	"add_note": ("body", ()),
}

# ai_type -> (markup around the escaped content, CSS class) of the one-line notices.
_NOTICES = {
	"error": ("[red]✖ {}[/]", "err"),
	"mode_changed": ("[dim]↻ Switched to [b]{}[/] mode[/]", "note"),
	"model_changed": ("[dim]↻ Model → [b]{}[/] for this turn[/]", "note"),
	"message_blocked": ("[orange3]⛔ {}[/]", "note"),
	"note": ("[dim]{}[/]", "note"),
	"wake": ("[dim]⏰ Woken: {}[/]", "note"),
	"chat_compacted": ("[dim]{}[/]", "note"),
}

# The usage counters a subagent's row and the session totals of the usage view add up.
_SUBAGENT_USAGE = ("tokens", "cached_tokens", "cache_write_tokens", "cost")

# The tool behind a background job -> the jobs panel item kind. run_subagent is a subagent
# (distinct glyph + its own transcript); everything else is the kind of runner it starts.
_JOB_TOOL_KIND = {
	"run_subagent": "subagent", "run_task": "task", "run_workflow": "workflow",
	"run_scan": "scan", "run_shell": "shell", "run_query": "query", "query_workspace": "query",
}


@dataclass
class _RunItem:
	"""One child running right now, as the background jobs panel shows it. Keyed by the spawning tool
	call id, which every record of that child (the background-job start, the runner card, the
	handback) shares — so the start record and the later card land on the same entry."""
	key: str
	kind: str            # subagent | task | workflow | scan | shell | query
	label: str
	started: float       # time.monotonic() when the child was first seen
	sid: str = ""        # a subagent's child session id — opens its transcript on drill-in
	panel: object = None  # a runner's inline card — scrolled into view on drill-in
	detail: str = ""     # what runs: a runner's config and targets, a subagent's objective


class AITUI(TUIApp):
	SLASH_COMMANDS = {
		**TUIApp.SLASH_COMMANDS,
		"/model-view": SlashCommand(
			"", "toggle the model view: the conversation as the model receives it",
			"Shows the model-facing history as sent: the system prompt (folded), user turns and "
			"the loop's injected instructions, assistant replies with their raw tool calls, and "
			"every tool result. With sensitive-data encryption on, hosts, IPs and emails appear "
			"as the [TYPE:hash] placeholders the model received. Display only: nothing sent or "
			"saved changes. Run it again to return to the conversation."),
		"/fallback": SlashCommand(
			"", "re-run the last turn on the fallback model",
			"Sends the last turn again, with the whole conversation, to the fallback model "
			"(--fallback-model / addons.ai.fallback_model), without the reply the model declined it with. "
			"The fallback stays on for the rest of this turn; your next message goes back to your model. "
			"Most refusals, content blocks and outages already fail over on their own — this is the manual "
			"escape hatch for the ones that do not."),
		"/compact": SlashCommand(
			"", "summarize the conversation so far to free context",
			"Replaces the older turns with a summary the model writes (one billed model call); the latest "
			"turns stay as they are. At the end of a turn it runs at once; while the agent works, at its next "
			"step. Offered when the context passes 50% and 75% of the window."),
		"/export": SlashCommand(
			"[md|html]", "save the conversation as Markdown (default) or HTML, secrets masked",
			"Writes session.md or session.html to the session's reports folder: every message, tool call "
			"and tool result (long results cut at 4000 characters), hosts shown as they are, keys, tokens "
			"and passwords masked."),
		"/retry-fallback": SlashCommand(
			"", "re-run the last turn on the fallback model (alias of /fallback)",
			"Deprecated alias of /fallback.", hidden=True),
		"/iterations": SlashCommand(
			"reset", "grant a fresh batch of iterations and continue",
			"At the end-of-turn prompt after the run reached its iteration cap, `/iterations reset` grants a "
			"fresh batch (the mode's cap) and continues with no message. Sending any message continues too; this "
			"is the no-message way to let the run keep going."),
	}
	CSS = TUIApp.CSS + """
	#model-view, #usage-view { display: none; }
	.model-banner { color: #c2a0ff; margin: 0 0 1 0; }
	.model-msg { height: auto; margin: 0 0 1 0; }
	.model-msg-head { height: 1; }
	.model-msg-head:hover { text-style: bold; }
	.model-msg-body { height: auto; margin: 0 0 0 2; padding: 0 0 0 1; border-left: solid #2b3245; }
	/* a folded run of runner cards: one row, its cards indented under it when unfolded */
	.run-group { height: 1; width: auto; margin: 1 0; }
	.run-group:hover { text-style: bold; }
	.run-group:focus { background: #20262f; }
	.runner-panel.run-member { margin: 1 0 1 2; }
	"""

	def __init__(self, runner_builder=None, session="ai", mode="chat", initial_prompt="",
	             initial_dangerous=False, session_name="", resume=False):
		# On resume the run first lists the saved sessions to pick from: say so, and keep the
		# input hidden until one is picked.
		super().__init__(
			runner_builder,
			title="secator ai",
			subtitle=f"session: {session} · mode: {mode}",
			initial_prompt=initial_prompt,
			initial_dangerous=initial_dangerous,
			initial_mode=mode or "auto",
			session_name=session_name or str(session),
			startup_status="Loading sessions…" if resume else "starting…",
			lock_input=bool(resume),
		)
		self._in_subagent: str | None = None   # session of the subagent the current item belongs to
		# Subagent session id -> its row while it runs. Parallel subagents each keep their own
		# row, marked "Ran" when their own handback arrives.
		self._active_subagents: dict = {}
		# Live registry of the children running RIGHT NOW — background jobs AND subagents — keyed by
		# the spawning tool call id. Fed by the item lifecycle (the background-job start/status
		# records, the subagent spawn card, the handback), NOT scraped from the conversation
		# widgets, so a background-by-default child that draws no card inline is still listed. This
		# drives the background jobs panel and the running count (see TUIApp._running_snapshot).
		self._run_registry: dict = {}
		# Signatures of findings shown as an add_finding row. _pending holds the finding yielded
		# right after the row (no _uuid yet) so it is not drawn again as a card; _suppressed
		# keeps that signature until the finding is read again with a persisted _uuid.
		self._pending_finding_sigs: set = set()
		self._suppressed_finding_sigs: set = set()
		# _uuids of the items the on_item feed delivered. A result the runner adds without hooks
		# never reaches the feed: after the run, its errors missing from this set are rendered.
		self._fed_uuids: set = set()
		self._started_runners: list = []   # runners this app drives: quitting finalizes the unfinished ones
		self._save_session = None      # saves the conversation where a resume reads it: once more on quit
		self._model_source = None      # callable returning {"messages": [...], "encrypted": bool}
		self._model_view_on = False
		self._mv_sigs: list = []       # signature of each history message rendered, for incremental refresh
		self._usage_source = None      # callable returning the context use by kind of content (see Tui._usage)
		self._exporter = None          # callable writing the conversation to a file (see commands.export)
		self._last_call: dict = {}     # usage of the main conversation's latest model call (its response item)
		self._subagent_usage: dict = {}   # subagent session id -> _SUBAGENT_USAGE totals of its model calls
		self._decrypt = None           # the run's decrypt: shows placeholders of model-facing text as real values
		self._decrypts: dict = {}      # session id -> the decrypt of a subagent: its own placeholders
		self._query_cards: dict = {}   # tool call id -> its query card, filled with the results of its tool_result
		# View -> the runner cards mounted in a row there with no narration between them (the open
		# run). Any other item closes it: a run of two or more folds into one "Ran N commands" row.
		self._runs: dict = {}

	def tui_set_saver(self, save) -> None:
		"""Register the callable that saves the session (any thread)."""
		self._save_session = save

	# ---- model view: a read-only display of the history as the model receives it ----
	def tui_set_model_source(self, source) -> None:
		"""Register the callable that snapshots the model-facing history (any thread)."""
		self._model_source = source

	def tui_set_decrypt(self, decrypt, session_id=None) -> None:
		"""Register the run's decrypt, for the model-facing text a card shows (any thread). A subagent registers its
		own under its session id: the placeholders it mints are only in its map."""
		if session_id:
			self._decrypts[session_id] = decrypt
		else:
			self._decrypt = decrypt

	def on_mount(self) -> None:
		# Textual already dispatches on_mount along the MRO: calling super() would start the runner twice.
		self._mv_lock = asyncio.Lock()   # one refresh / toggle at a time (they await mounts)
		self.query_one("#views").mount(ConversationScroll(id="model-view", classes="subview"))
		self.query_one("#views").mount(ConversationScroll(Static(id="usage-body"), id="usage-view", classes="subview"))
		self.set_interval(1.0, self._refresh_model_view)   # follow the history while the view is on
		self.set_interval(1.0, self._refresh_usage)

	def _model_view(self) -> VerticalScroll:
		return self.query_one("#model-view", VerticalScroll)

	def _model_snapshot(self):
		"""The model-facing messages, their signatures and the encryption flag (None: try again later)."""
		if self._model_source is None:
			return [], [], False
		try:
			snap = self._model_source()
			return snap["messages"], [message_signature(m) for m in snap["messages"]], snap["encrypted"]
		except Exception:  # noqa: BLE001 - the runner thread writes the history while this one reads it
			return None

	def _model_banner(self, messages, encrypted) -> Text:
		sub = model_view_summary(messages, encrypted) if self._model_source else "no conversation with the model yet"
		return Text.assemble(
			(f"◉ {MODEL_VIEW_ON}", "bold #c2a0ff"), "\n", (f"{sub} · /model-view to turn off", "#6b7187"))

	async def _refresh_model_view(self) -> None:
		"""Show the messages added to the history since the last refresh."""
		async with self._mv_lock:
			if self._model_view_on:
				await self._render_model_view(full=False)

	async def _render_model_view(self, full: bool) -> None:
		"""Append the new messages, or render them all when the history was rewritten or ``full`` is set."""
		snapshot = self._model_snapshot()
		if snapshot is None:
			return
		messages, sigs, encrypted = snapshot
		view = self._model_view()
		n = len(self._mv_sigs)
		rewritten = full or not view.children or sigs[:n] != self._mv_sigs
		if not rewritten and len(sigs) == n:
			return
		at_end = view.max_scroll_y <= 0 or view.scroll_y >= view.max_scroll_y - 1
		banner = self._model_banner(messages, encrypted)
		if rewritten:
			await view.remove_children()
			await view.mount(Static(banner, classes="model-banner", id="model-banner"))
		else:
			self.query_one("#model-banner", Static).update(banner)
		self._mv_sigs = sigs
		entries = model_view_entries(messages if rewritten else messages[n:])
		await view.mount_all([
			ModelMessagePanel(e["role"], e["label"], e["body"], e["collapsed"], e.get("json", False))
			for e in entries])
		if full or at_end:
			view.scroll_end(animate=False)

	async def _slash_model_view(self, text: str) -> None:
		"""`/model-view`: toggle the model view (display only: nothing sent or stored changes)."""
		await self._set_model_view(not self._model_view_on)

	async def _slash_fallback(self, text: str) -> None:
		"""`/fallback`: answer the end-of-turn prompt so the run re-runs the last turn on the fallback model."""
		pend, (messages, _, _) = self._pending_ask, self._model_snapshot() or ([], [], False)
		if pend is None or pend[3] != "stopped" or not any(m.get("role") == "assistant" for m in messages):
			await self._append_note(Text(
				"Nothing to retry: /fallback re-runs the last turn on the fallback model once this turn ends.",
				style="#6b7187"))
			return
		if self._active_choice is not None:
			self._restore_input()
		self._resolve_pending(text)

	async def _slash_compact(self, text: str) -> None:
		"""`/compact`: compact now at the end of a turn, else at the run's next step."""
		pend = self._pending_ask
		if pend is not None and pend[3] == "stopped":
			if self._active_choice is not None:
				self._restore_input()
			self._resolve_pending("/compact")
			return
		with self._control_lock:
			self._control["compact"] = True
		await self._append_note(Text("Compacting the conversation at the next step.", style="#6b7187"))

	async def _slash_export(self, text: str) -> None:
		"""`/export [md|html]`: save the conversation, secrets masked, to the session's reports folder."""
		fmt = (text.split(None, 1)[1:] or ["md"])[0].strip().lower()
		if self._exporter is None or fmt not in ("md", "html"):
			await self._append_note(Text(
				"Nothing to export yet." if self._exporter is None else "Usage: /export [md|html]", style="#6b7187"))
			return
		try:
			path = await asyncio.to_thread(self._exporter, fmt)
		except OSError as e:
			await self._append_note(Text(f"Export failed: {e}", style="#ff6b6b"))
			return
		await self._append_note(Text(f"Conversation saved to {path}", style="#6b7187"))

	def tui_set_exporter(self, exporter) -> None:
		"""Register the callable that writes the conversation to a file (any thread)."""
		self._exporter = exporter

	async def _slash_retry_fallback(self, text: str) -> None:
		"""Deprecated alias of `/fallback`."""
		await self._slash_fallback(text)

	async def _slash_iterations(self, text: str) -> None:
		"""`/iterations reset`: at the end-of-turn prompt, grant a fresh batch of iterations and continue."""
		if text.strip().lower() != "reset":
			await self._append_note(Text("Usage: /iterations reset", style="#6b7187"))
			return
		pend = self._pending_ask
		if pend is None or pend[3] != "stopped":
			await self._append_note(Text(
				"Nothing to reset: /iterations reset continues the run once it has reached its iteration cap.",
				style="#6b7187"))
			return
		if self._active_choice is not None:
			self._restore_input()
		self._resolve_pending("/iterations reset")

	async def _set_model_view(self, on: bool) -> None:
		view = self._model_view()
		async with self._mv_lock:
			self._model_view_on = on
			self._mv_sigs = []
			if on:
				await self._render_model_view(full=True)
				self._usage_view().display = False   # one full view at a time
				self.query_one("#backbar").display = False
				self._convo().display = False
				view.display = True
			else:
				view.display = False
				await view.remove_children()
				self._convo().display = True
		self._render_meta()
		if not on:
			await self._append_note(Text(f"◉ {MODEL_VIEW_OFF}", style="#6b7187"))

	def _show_prompt(self, question, pending, multiple=False, command="", solo=False, ask_type="") -> None:
		# A choice list or an approval needs the conversation's context (the reply explaining
		# it renders there): leave the model view so the question isn't answered blind.
		if self._model_view_on and (pending[3] == "permission" or pending[2]):
			self.call_later(self._set_model_view, False)
		super()._show_prompt(question, pending, multiple, command, solo, ask_type)

	def _meta_extra(self) -> str:
		return "[b #c2a0ff]◉ model view[/] [#5b6070](/model-view)[/]" if self._model_view_on else ""

	# ---- context usage view (ctrl+l / a click on the context %) ----
	def tui_set_usage_source(self, source) -> None:
		"""Register the callable that measures the context use by kind of content (any thread)."""
		self._usage_source = source

	def _usage_view(self) -> VerticalScroll:
		return self.query_one("#usage-view", VerticalScroll)

	def action_toggle_usage(self) -> None:
		view = self._usage_view()
		if view.display:
			self._show_main()
			return
		for node in (self._convo(), self._model_view(), *self._subviews.values()):
			node.display = False
		view.display = True
		self.query_one("#backbar").display = True
		self._refresh_usage()

	def _refresh_usage(self) -> None:
		try:
			if not self._usage_view().display:
				return
			usage = self._usage_source() if self._usage_source else None
		except Exception:  # noqa: BLE001 - the view is gone at teardown; the runner thread writes the history
			return
		subagents = {key: sum(u[key] for u in self._subagent_usage.values()) for key in _SUBAGENT_USAGE}
		self.query_one("#usage-body", Static).update(usage_text(usage, self._last_call, subagents, self.size.width - 4))

	def on_key(self, event) -> None:
		if event.key == "escape" and self._usage_view().display:
			event.stop()
			self._show_main()
			return
		super().on_key(event)

	def _show_main(self) -> None:
		self._usage_view().display = False
		super()._show_main()
		if self._model_view_on:   # back from a drill-in lands on the model view, not the convo
			self._convo().display = False
			self._model_view().display = True

	def _open_subview(self, sid: str) -> None:
		if sid in self._subviews:
			self._model_view().display = False
			self._usage_view().display = False
		super()._open_subview(sid)

	def _active_view(self) -> VerticalScroll:
		view = next((v for v in (self._model_view(), self._usage_view()) if v.display), None)
		return view or super()._active_view()

	# ---- running registry (jobs + subagents): feeds the background jobs panel ----
	def _running_key(self, ctx: dict, fallback: str) -> str:
		# Every record of one child shares its spawning tool_call_id; fall back to the job/session
		# id when a call carried none, so an entry is still keyed consistently.
		return (ctx or {}).get("tool_call_id") or fallback

	def _running_upsert(self, key: str, *, kind: str = "", label: str = "", sid: str = "", panel=None,
	                    detail: str = "") -> None:
		"""Add or enrich the running child under ``key`` (start time set once, on first sight)."""
		if not key:
			return
		item = self._run_registry.get(key)
		if item is None:
			item = _RunItem(key=key, kind=kind or "task", label=label, started=time.monotonic())
			self._run_registry[key] = item
		if kind:
			item.kind = kind
		if label:
			item.label = label
		if sid:
			item.sid = sid
		if panel is not None:
			item.panel = panel
		if detail:
			item.detail = detail

	def _running_remove(self, key: str = "", sid: str = "") -> None:
		"""Drop a child that ended (by its key, and/or by the subagent session that handed back)."""
		for k in [k for k, item in self._run_registry.items() if k == key or (sid and item.sid == sid)]:
			self._run_registry.pop(k, None)

	def _running_snapshot(self) -> list:
		"""The children running now, oldest first (drives the jobs panel)."""
		return sorted(self._run_registry.values(), key=lambda item: item.started)

	def _running_open(self, key: str) -> None:
		"""Drill into a jobs panel item: a subagent opens its transcript (the existing subview + back
		bar), a runner scrolls to and expands its inline card."""
		item = self._run_registry.get(key)
		if item is None:
			return
		if item.sid and item.sid in self._subviews:
			self._close_running()
			self._open_subview(item.sid)
		elif item.panel is not None:
			self._close_running()
			self._show_main()   # the card is in the conversation: leave the usage view or a subagent view
			try:
				for group in self.query(RunGroup):   # a folded run hides the card
					if item.panel in group.cards:
						group.set_collapsed(False)
				item.panel.set_collapsed(False)
				self._convo().scroll_to_widget(item.panel)
			except Exception:  # noqa: BLE001 - the card may be gone
				pass
		else:
			self.notify("Nothing to show yet: it opens once it reports its first step.", timeout=3)

	def _running_row_text(self, item) -> Text:
		"""A panel row, with what runs under it: a runner's config and targets; a subagent's objective
		and the tokens and cost of its model calls so far."""
		text = super()._running_row_text(item)
		usage = self._subagent_usage.get(item.sid) if item.sid else None
		if usage:
			text.append(f" · {usage['tokens']:,} tokens · ${usage['cost']:.4f}", style="#6b7187")
		if item.detail:
			detail = item.detail.splitlines()[0]
			text.append(f"\n  {detail[:117] + '…' if len(detail) > 118 else detail}", style="#6b7187")
		return text

	def action_expand_all(self) -> None:
		# ctrl+o in the model view folds/unfolds its messages instead of the (hidden) runner cards
		if not self._model_view().display:
			super().action_expand_all()
			panels = self.query(RunnerPanel)
			for group in self.query(RunGroup):   # a folded run hides its cards: unfold it with them
				group.set_collapsed(panels.first()._collapsed)
			return
		panels = self._model_view().query(ModelMessagePanel)
		expand = any(p._collapsed for p in panels)
		for p in panels:
			p.set_collapsed(not expand)

	# ---- item rendering ----
	async def _append(self, widget) -> None:
		# Any item but a runner card ends the run of cards before it (see _append_card).
		self._close_run(self._write or self._convo())
		await super()._append(widget)

	async def _append_card(self, panel) -> None:
		"""Mount a runner card, adding it to the open run of the view when it directly follows its last card."""
		target = self._write or self._convo()
		run = self._runs.get(target)
		if run and target.children and target.children[-1] is not run[-1]:
			self._close_run(target)   # something was mounted since without closing the run (e.g. a block)
			run = None
		if run:
			run.append(panel)
		else:
			self._runs[target] = [panel]
		await target.mount(panel)

	def _close_run(self, target) -> None:
		"""Close the open run of ``target``: fold two or more cards under one row. The cards stream live and
		expanded while the run is open; a single card stays an ordinary card."""
		run = self._runs.pop(target, None)
		if run and len(run) > 1 and run[0].parent is target:
			target.mount(RunGroup(run), before=run[0])

	async def _render_block(self, description, reason="", command="", subagent=None) -> None:
		self._close_run(await self._ensure_subview(subagent) if subagent else self._convo())
		await super()._render_block(description, reason, command, subagent)

	def _echo_user(self, text, markdown=True) -> None:
		self._close_run(self._convo())
		super()._echo_user(text, markdown)

	def _card_for_note(self, d: dict):
		"""The query card of the tool call a note is about, while it still waits for its results."""
		return self._query_cards.get((d.get("_context") or {}).get("tool_call_id"))

	def _should_skip_finding(self, d: dict) -> bool:
		"""True for a finding already shown as an add_finding row."""
		sig = _finding_sig(d)
		uid = d.get("_uuid")
		if sig in self._pending_finding_sigs:
			self._pending_finding_sigs.discard(sig)
			if uid:
				self._shown_uuids.add(uid)          # persisted already: _uuid dedup covers re-reads
			else:
				self._suppressed_finding_sigs.add(sig)  # no _uuid yet: keep the sig for the re-read
			return True
		if sig in self._suppressed_finding_sigs:
			if uid:   # read again with its persisted _uuid: hand over to the _uuid dedup
				self._shown_uuids.add(uid)
				self._suppressed_finding_sigs.discard(sig)
			return True
		return False

	async def _route_write(self, d: dict) -> VerticalScroll:
		# A subagent's own items go to that subagent's (hidden) view. Its spawn item has the
		# marker stripped, so its row stays in the main conversation.
		ctx = d.get("_context") or {}
		if ctx.get("subagent"):
			self._in_subagent = ctx.get("session_id") or "subagent"
			# A background subagent's spawn card is only read with its job's items, after its own items
			# stream in: link its jobs panel row to its view from the first item that names the spawning call.
			job = self._run_registry.get(ctx.get("tool_call_id"))
			if job is not None and job.kind == "subagent" and not job.sid:
				job.sid = self._in_subagent
			return await self._ensure_subview(self._in_subagent)
		self._in_subagent = None
		return self._convo()

	async def _render_domain(self, d: dict) -> bool:
		if d.get("_type") != "ai":
			return False
		await self._render_ai(d)
		return True

	async def _render_ai(self, d: dict) -> None:
		at = d.get("ai_type", "")
		content = d.get("content", "") or ""
		ed = d.get("extra_data") or {}
		ctx = d.get("_context") or {}
		if at == "steer" and ed.get("from") == "parent":   # a subagent's view: what its parent told it
			await self._append(Static(Text.from_markup(f"[dim]✉ Message from parent: {escape(content)}[/]"), classes="note"))
			return
		if at == "steer" or (at == "prompt" and not ctx.get("subagent")):   # the user's own: echoed on submit
			return
		# Display hooks at several runner levels can feed the same item more than once (a
		# subagent's steps fire at the subagent and the parent level): render each _uuid once.
		# Items that are not persisted carry an empty one.
		uid = d.get("_uuid")
		if uid:
			if uid in self._shown_uuids:
				return
			self._shown_uuids.add(uid)
		if at == "prompt":
			# The prompt a subagent was spawned with: the first user message of its own view.
			await self._append(SelectableStatic(user_markdown(content.strip()), classes="user"))
		elif at == "response":
			self._finish_current()
			sid = ed.get("subagent_session_id")
			if not sid:
				# a response item carries this turn's iteration budget (used / limit): feed the meta
				# bar's "iterations: n/max" segment, for the right view's own counters
				self._feed_iterations(ed, subagent=ctx.get("subagent"))
				if ctx.get("subagent"):   # a subagent's own call: its usage so far, on its jobs panel row
					self._add_subagent_usage(ed)
				else:   # the usage view reports the main conversation's latest call
					self._last_call = {k: ed.get(k) or 0 for k in ("prompt_tokens", "cached_tokens", "cache_write_tokens")}
					self._drop_partial()   # the reply as it was written gives way to the full one
				# The model narrates meaningful steps only: a call with no text adds no blank line and
				# keeps the run of cards before it open, so routine steps fold into one row.
				if content.strip():
					await self._append(SelectableStatic(markdown_text(content), classes="ai"))
				return
			# A subagent's handback carries its own session id: mark that row "Ran" (parallel
			# subagents hand back independently) and show the verdict at the end of that
			# subagent's view only. In the main conversation it is a model-facing tool result.
			row = self._active_subagents.pop(sid, None)
			if row is not None:
				row.mark_done()
				# a dim handback line in the main conversation, styled like Claude Code's: the
				# subagent name brighter than the surrounding two-tone grey, elapsed as the cards show it
				await self._append(Static(Text.from_markup(
					f"[#6b7187]Background subagent completed · [/][#9aa3b8]{escape(row.label)}[/]"
					f"[#6b7187] · took {escape(row.elapsed_text())}[/]"), classes="note"))
			self._running_remove(key=ctx.get("tool_call_id"), sid=sid)   # it ended: out of the jobs panel
			usage = ed.get("usage") or {}
			if usage:   # its final totals, for the session totals of the usage view
				self._subagent_usage[sid] = {key: usage.get(key) or 0 for key in _SUBAGENT_USAGE}
			sv = await self._ensure_subview(sid)
			self._close_run(sv)
			await sv.mount(HandbackPanel(content, usage))
			sv.scroll_end(animate=False)
		elif at == "background_job":
			# Lifecycle signal for a background job / subagent — emitted when it starts and on each
			# status change, NOT a visible card (the child's own card/handback render on their own
			# items). Running -> list it; any terminal status (done/failed/cancelled/lost) -> drop it.
			# Direct children only: a subagent's OWN background jobs carry its session in the context
			# (they feed its subview) and must not surface in this conversation's jobs panel.
			if not ctx.get("subagent"):
				tool = ed.get("tool")
				# Correlate on the spawning tool_call_id so this start record and the later card land
				# on one entry. A subagent's card is keyed by its own session id, so fall back to the
				# job id only for a NON-subagent job (whose card merely enriches an existing entry) —
				# never for a subagent, or a call that somehow carried no id would list it twice.
				key = self._running_key(ctx, "" if tool == "run_subagent" else (ed.get("job_id") or ""))
				if ed.get("status") == "running":
					self._running_upsert(key, kind=_JOB_TOOL_KIND.get(tool, "task"),
					                     label=ed.get("description") or content)
				else:
					self._running_remove(key=key)
		elif at in ("task", "workflow", "scan", "query", "shell"):
			await self._render_runner(at, content, ed, ctx)
		elif at == "shell_output":
			# A shell's stdout is its result: show it on the command's own card, found by runner
			# id (in a parallel batch self._current may be a sibling's card). An item without a
			# registered id goes to the current card.
			panel = self._leaf_panels.get(ed.get("runner_id"), self._current)
			if panel is not None:
				panel.add_output(content)
		elif at in FINDING_ACTIONS:
			# The finding as its own one-line rendering, marked and followed by what changed.
			fd = ed.get("finding") or {}
			if at == "add_finding":
				# The finding itself is yielded right after: skip its standalone card. It has no
				# _uuid before it is persisted, so it is matched on a field signature.
				self._pending_finding_sigs.add(_finding_sig(fd))
			previous = ed.get("previous")
			if isinstance(previous, dict):   # an update: the fields it set, with their values before
				before, fields = previous, list(previous)
			else:   # a verdict's status before; an older update names its fields in its content
				match = _UPDATED_FIELDS.search(content) if at == "update_finding" else None
				before, fields = {"status": ed.get("previous_status")}, match.group(1).split(", ") if match else []
			await self._append(finding_action(at, fd, before, fields, ed.get("attempt"), label=content))
		elif at in _NOTICES:
			markup, css = _NOTICES[at]
			await self._append(Static(Text.from_markup(markup.format(escape(content))), classes=css))
		elif at == "tool_result":
			# A query's results go to the model only: show them on its card, as the console prints findings.
			message = d.get("message") or {}
			card = self._query_cards.pop(message.get("tool_call_id"), None)
			if card is not None:
				decrypt = self._decrypts.get(ctx.get("session_id")) or self._decrypt
				results = query_results(message.get("content") or "", decrypt)
				if results is not None:
					card.add_note(results)
			# Tool results are yielded once the whole dispatch (one action or a parallel batch)
			# has ended: finish the runner cards now, so the last card of a batch stops spinning
			# before the next response. A subagent's own tool results arrive while its siblings
			# still run: skip those.
			if not ctx.get("subagent"):
				self._finish_current()
			# The result is model-facing (its findings render as cards), but a rejected call is
			# shown so a failing tool is not retried silently. A guardrail denial already renders
			# its own "Blocked" card.
			if ed.get("error") and not ed.get("blocked"):
				reason = ed.get("reason") or content
				tool = ed.get("tool_name") or ""
				label = f"{tool}: {reason}" if tool else reason
				await self._append(Static(
					Text.from_markup(f"[red]✖ tool call failed — {escape(str(label))}[/]"), classes="err"))
		elif at == "usage":
			# A model call no response records (compaction, intent): a subagent's adds to its usage so far.
			if ctx.get("subagent"):
				self._add_subagent_usage(ed)
		elif at == "token_usage":
			# A subagent reports its token count each turn: feed the read-only meta bar shown
			# while its view is open with the share of the usable context.
			if self._in_subagent:
				from secator.ai.history import output_token_reservation
				usable = (ed.get("context_window") or 0) - output_token_reservation()
				pct = (ed.get("tokens") or 0) / usable * 100 if usable > 0 else None
				self._set_meta(None, None, None, pct, True, self._in_subagent)
		elif at == "stopped":
			# End of turn: show the reason as Markdown, then go idle (the prompt that follows
			# renders the next-step choices).
			self._finish_current()
			self._close_run(self._write or self._convo())   # the turn ended: fold its run even without a reason
			if content:
				await self._append(SelectableStatic(markdown_text(content), classes="ai"))
			self._set_status("stopped", False)
		elif at in _TOOL_CARDS:
			await self._append(_tool_card(at, content, ed))
		elif at and at == ctx.get("tool_call_name"):
			# An external tool's own display item (its ai_type is the tool name): show it as a
			# finished tool card, titled by a short content. Loop-internal items a subagent emits
			# carry the subagent's call name, never their own ai_type, so they stay hidden.
			card = {k: v for k, v in ed.items() if k != "ai_query_result"}
			if content and len(content) <= 80 and "\n" not in content:
				card = {"description": content, **card}
			await self._append(ToolCallPanel(at, card, content))

	def _add_subagent_usage(self, ed: dict) -> None:
		usage = self._subagent_usage.setdefault(self._in_subagent, dict.fromkeys(_SUBAGENT_USAGE, 0))
		for key in _SUBAGENT_USAGE:
			usage[key] += ed.get(key) or 0

	def _feed_iterations(self, ed: dict, subagent=False) -> None:
		"""Store the iteration budget (``iteration`` / ``max_iterations``) a response item carries, for
		the meta bar's iterations segment: on the subagent's own meta while inside one, else the main."""
		if ed.get("max_iterations") is None:   # not every response reports it (compaction, older sessions)
			return
		target = self._subagent_meta.setdefault(self._in_subagent, {}) if (subagent and self._in_subagent) else self._meta
		target["iteration"] = ed.get("iteration")
		target["max_iterations"] = ed.get("max_iterations")
		self._render_meta()

	async def _render_runner(self, at: str, content: str, ed: dict, ctx: dict = None) -> None:
		"""Mount a runner card (task, workflow, scan, query, shell) or the row that opens a subagent's view."""
		ctx = ctx or {}
		desc = ed.get("description") or ""
		sub = ed.get("subagent")
		if sub:
			sid = ed.get("subagent_session_id") or ed.get("runner_id") or "subagent"
			label = sub if isinstance(sub, str) else (desc or content or "subagent")
			sv = await self._ensure_subview(sid)
			if not sv.children:
				await sv.mount(Static(
					Text.from_markup(f"[b]Subagent[/] [dim]{escape(label)}[/]"), classes="subview-title"))
			self._finish_current()
			self._active_subagents[sid] = SubagentRow(label, sid, ed.get("objective") or "")
			await self._append(self._active_subagents[sid])
			# List it in the jobs panel with its child session so a drill-in opens its transcript.
			# A background subagent's job start record may have added a provisional entry first (same
			# tool_call_id): this enriches it with the kind + session id; a foreground one is new.
			# (Direct children only — a subagent cannot spawn subagents, so this is always a parent.)
			self._running_upsert(self._running_key(ctx, sid), kind="subagent", label=label, sid=sid,
			                     detail=ed.get("objective") or "")
			return
		rid = ed.get("runner_id", "")
		# panel.source is the _source of the runner's items: it routes their live and buffered
		# output to the card, and tells a workflow's own notes from its child tasks' items.
		if at == "shell":
			panel = RunnerPanel("shell", desc, command=content, runner_id=rid)
			panel.source = "command"   # the unique name of the command task that runs it
		elif at == "query":
			bits = []
			limit = ed.get("limit")
			if limit is not None:
				bits.append(f"limit={limit}")
			if isinstance(limit, int) and limit > 0:
				bits.append(f"page={(ed.get('offset') or 0) // limit + 1}")
			if ed.get("group"):
				bits.append("Grouped")
			panel = RunnerPanel("query", desc or content, command=content, runner_id=rid,
			                    meta="  ·  ".join(bits), result_count=ed.get("results", 0))
		else:
			name = content or ed.get("name") or ""   # the config that runs, shown in the header
			panel = RunnerPanel(at, desc or name, runner_id=rid, config_name=name)
			panel.source = content
		await self._append_card(panel)
		if at == "query" and ctx.get("tool_call_id"):
			self._query_cards[ctx["tool_call_id"]] = panel
		# Workflows and scans are containers: their interleaved children route to them by id.
		self._start_runner(panel, is_container=at in ("workflow", "scan"))
		self._flush_buffer(panel)
		# A background runner is already in the jobs panel from its job start record (same tool_call_id):
		# attach this card so a drill-in scrolls to it. A foreground runner is not a tracked job, so
		# it is left out (its card already shows it). A runner a subagent dispatched is not a direct
		# child: its tool_call_id is never in this registry, so it is skipped.
		tcid = ctx.get("tool_call_id")
		if not ctx.get("subagent") and tcid and tcid in self._run_registry:
			targets = ed.get("targets") or []
			on = f" on {targets[0]}" if len(targets) == 1 else (f" on {len(targets)} targets" if targets else "")
			self._running_upsert(tcid, kind=at, panel=panel, detail=f"{panel.config_name or panel.command}{on}")


def usage_text(usage, last_call, subagents, width) -> Text:
	"""The context usage view: one bar per kind of content, largest first, with its tokens and its share
	of the usable context window (the window less the room kept for the reply, as the meta bar's %);
	then the provider cache use of the latest model call and the session's totals, its subagents' included."""
	from secator.ai.history import output_token_reservation
	out = Text()
	out.append("Context usage\n", style="bold #c2a0ff")
	if not usage:
		return out.append("no conversation with the model yet", style="#6b7187")
	window = usage.get("window") or 0
	usable = max(window - output_token_reservation(), 1)
	rows = dict(usage.get("categories") or {})
	used = sum(rows.values())
	model = str(usage.get("model") or "").rsplit("/", 1)[-1]
	out.append(
		f"{model} · {used:,} of {usable:,} usable tokens ({used / usable:.0%}) · window {window:,}, "
		f"{output_token_reservation():,} kept for the reply\n\n", style="#6b7187")
	label_w = max((len(k) for k in rows), default=0)
	bar_w = max(10, min(60, width - label_w - 20))
	for name, tokens in sorted(rows.items(), key=lambda kv: -kv[1]):
		share = tokens / usable
		filled = min(bar_w, round(share * bar_w))
		out.append(f"{name:<{label_w}}  ", style="#cdd6e4")
		out.append("━" * filled, style="#7fd1e0")
		out.append("━" * (bar_w - filled), style="#2b3245")
		out.append(f"  {tokens:>9,}  {share:>6.1%}\n", style="#9aa3b8")
	totals = usage.get("totals") or {}
	prompt, cached = last_call.get("prompt_tokens") or 0, last_call.get("cached_tokens") or 0
	out.append("\n")
	if prompt:
		out.append(
			f"latest call: {cached / prompt:.0%} of the prompt read from cache · "
			f"{last_call.get('cache_write_tokens') or 0:,} written\n", style="#9aa3b8")
	tokens, cached, written, cost = (
		(totals.get(f"ai_{key}") or 0) + (subagents.get(key) or 0) for key in _SUBAGENT_USAGE)
	out.append(
		f"this session, subagents included: {tokens:,} tokens billed · {cached:,} read from cache · "
		f"{written:,} written to cache · ${cost:.4f}\n", style="#6b7187")
	out.append("esc / ctrl+l: back to the conversation", style="#5b6070")
	return out


# A plan step's status -> the icon its card shows in front of the step.
_PLAN_ICONS = {"done": "✓", "in_progress": "◐", "pending": "○", "skipped": "–"}


def _entry_field(entry, field):
	"""One field of a list entry on a tool card: a list joined, a start time as UTC, a plan step's status as its
	icon, empty when unset."""
	value = entry.get(field)
	if field == "status" and value in _PLAN_ICONS:
		return _PLAN_ICONS[value]
	if field == "start_time":
		dt = parse_dt(value)
		return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if dt else ""
	if isinstance(value, (list, tuple)):
		return ", ".join(str(v) for v in value)
	return str(value or "")


def _tool_card(at, content, ed):
	"""The finished card of a built-in tool's own item, titled like its console card; expanded, what it returned."""
	cfg, (key, fields) = AI_TYPES[at], _TOOL_CARDS[at]
	title = str(ed.get(cfg.get("field")) or content)
	summary = cfg["result"].format_map(defaultdict(str, ed)).strip() if "result" in cfg else ""
	detail = ed.get(key) if key else content
	if isinstance(detail, list):
		sep = " " if at == "plan" else " · "   # a plan step reads "<icon> <text>"
		detail = "\n".join(
			sep.join(v for v in (_entry_field(entry, f) for f in fields) if v)
			for entry in detail if isinstance(entry, dict))
	if at in TOOL_VERBS:   # "Fetched web page · <url>": what came back heads the body instead
		detail = "\n\n".join(part for part in (summary, str(detail or "")) if part)
	elif summary:
		title += f" · {summary}"
	# The item of a call that succeeded: its detail (a note body, a fetched page) is shown as is, never read
	# as a tool result envelope whose `error` key would mark the card failed.
	return ToolCallPanel(at, {"description": title}, str(detail or ""), plain=True)


def _tui_feed(self, item):
	"""on_item hook: render each item on the active TUI (a no-op without one, as on a worker)."""
	# Module-level, never a closure: runners pickle their hooks by qualified name, and the
	# TUI is looked up with get_tui() instead of being closed over.
	from secator.rich import get_tui
	app = get_tui()
	if app is None:
		return item
	# The parent runner's source tells its own notes and errors (shown top-level) from a
	# child runner's (buffered under its card).
	app._parent_source = self.unique_name
	app._fed_uuids.add(item._uuid)
	app.tui_render(item)
	return item


def _tui_track(self):
	"""on_start hook: remember each runner the active TUI drives (module-level, like ``_tui_feed``)."""
	from secator.rich import get_tui
	app = get_tui()
	if app is not None and self not in app._started_runners:
		app._started_runners.append(self)


def _surface_unrendered_errors(app, runner):
	"""Render the runner's own errors that never went through the on_item feed."""
	# A failing driver hook records its Error without hooks and the runner stops before its
	# loop: the TUI owns the display, so nothing else would show why the run never answered.
	for error in runner.self_errors:
		if error._uuid not in app._fed_uuids:
			app._fed_uuids.add(error._uuid)
			app.tui_render(error)


def _finalize_interrupted_runner(runner):
	"""Close a runner the user left by quitting the TUI before it finished."""
	# The runner is driven on a daemon thread, so quitting ends the process without it leaving
	# its loop: no on_end hook runs. Like the interrupt path of Runner.__iter__: mark it
	# revoked, record the error, complete it through its drivers, then turn hooks off so the
	# abandoned thread cannot overwrite the final status.
	if runner.done:
		return
	from secator.output_types import Error
	try:
		runner.revoked = True
		runner.add_result(Error(message="Interrupted by user", _source=runner.unique_name), print=False)
		runner.mark_completed()
	except Exception as e:  # noqa: BLE001 - quitting must never crash
		runner.debug(f"failed to finalize interrupted runner: {e}", sub="end")
	finally:
		runner.enable_hooks = False


def run_ai_tui(runner_cls, config, inputs, opts, hooks, context):
	"""Entry used by the CLI: make this app the active TUI, then run the ai task inside it."""
	from pathlib import Path
	from secator.rich import set_tui

	# The interactivity bridge and the display hooks only work in the process that owns the
	# TUI: dispatched to a worker, the task would find no TUI and never prompt or answer.
	opts = {**opts, "sync": True}

	# A prompt that is the path of an existing file stands for its contents (the task resolves
	# it the same way): the TUI echoes and names the session after the actual prompt.
	prompt = opts.get("prompt") or ""
	try:
		if prompt and Path(prompt).is_file():
			opts["prompt"] = Path(prompt).read_text(encoding="utf-8").strip()
	except OSError:   # e.g. a prompt too long to be a file name
		pass

	session = opts.get("workspace") or opts.get("prompt") or "ai"
	app = AITUI(
		None, session=str(session)[:30], mode=opts.get("mode") or "auto",
		initial_prompt=opts.get("prompt", ""), initial_dangerous=bool(opts.get("dangerous")),
		session_name=opts.get("session_name") or "", resume=bool(opts.get("resume")))

	# The Task wrapper yields nothing to its iterator: tap the item stream with an on_item hook.
	merged = dict(hooks or {})
	cls_hooks = dict(merged.get(runner_cls, {}))
	cls_hooks["on_item"] = list(cls_hooks.get("on_item", [])) + [_tui_feed]
	# Track first: a driver on_start hook can block on a network update, and a quit during it
	# must still find (and finalize) the runner. The driver's create runs earlier, in on_init.
	cls_hooks["on_start"] = [_tui_track] + list(cls_hooks.get("on_start", []))
	merged[runner_cls] = cls_hooks

	state = {}

	def build():
		# Built on the worker thread, once the TUI is active, so the task selects its TUI front end.
		runner = runner_cls(config, inputs, run_opts=opts, hooks=merged, context=context)
		state["runner"] = runner
		yield from runner
		# If nothing was fed (the run failed before its first item), the TUI does not know the
		# parent source yet and would buffer these errors under a card that never renders.
		app._parent_source = app._parent_source or runner.unique_name
		# the Task wrapper builds the real ai runner, which owns the errors
		for started in [*app._started_runners, runner]:
			_surface_unrendered_errors(app, started)

	app._runner_builder = build
	set_tui(app)
	try:
		app.run()
	finally:
		set_tui(None)
		# The run saves at every step; what it showed since (a message being answered, a retry notice) is saved now.
		if app._save_session is not None:
			try:
				app._save_session()
			except Exception:  # noqa: BLE001 - quitting must never crash; the last step's save stays
				pass
		# Quitting while the runner is still going abandons its thread: finalize every unfinished
		# runner (latest first, the outer wrapper last) so the drivers record a final status.
		runners = list(reversed(app._started_runners))
		if "runner" in state and state["runner"] not in runners:
			runners.append(state["runner"])
		for runner in runners:
			_finalize_interrupted_runner(runner)
