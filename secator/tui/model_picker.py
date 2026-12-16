"""The ``/model`` picker: a provider, then one of its models, each list filtered by what is typed."""
from __future__ import annotations

import asyncio

from rich.markup import escape
from rich.text import Text
from textual.containers import Vertical
from textual.widgets import Input, OptionList, Static

from secator.tui.widgets import _ChoiceOptions, _prompt_hint

_STATUS_STYLE = {"ready": "#7bd88f", "not logged in": "#e6c15a", "missing key": "#ff6b6b"}


class ModelPicker(Vertical):
	"""Two steps in the input slot (like a choice box): pick a provider, then one of its models.

	Typing filters the list, ↑/↓ move, Enter picks, Esc goes back to the providers (then closes). A provider that
	cannot be called now shows how to fix it instead of its models. ``providers`` is ``{id: info}`` (see
	``configured_providers``), ``current`` the ``(provider id, model)`` in use, ``models(pid)`` a blocking
	``(model ids, listed live)`` (run in a thread), ``await pick(pid, model)`` and ``close()`` the outcomes.
	"""

	DEFAULT_CSS = """
	ModelPicker #picker-filter { border: none; height: 1; padding: 0 1; margin: 0 0 1 0; background: #1e2230; }
	ModelPicker #picker-list { max-height: 12; }
	ModelPicker #picker-note { height: auto; }
	"""

	def __init__(self, providers: dict, current: tuple, models, pick, close, provider: str = ""):
		super().__init__(classes="choice-box model-picker")
		self._providers, self._current = providers, current
		self._models, self._pick, self._close = models, pick, close
		self._pid = ""        # the provider whose models are listed; '' on the provider step
		self._ids: list = []  # the ids behind the shown options
		self._all: list = []  # the model ids of the provider step 2 shows
		self._start = provider  # `/model <provider>`: opens on its models

	def compose(self):
		yield Static("", classes="choice-q", id="picker-title")
		yield Input(placeholder="type to filter", id="picker-filter")
		yield _ChoiceOptions(classes="choice-list", id="picker-list")
		yield Static("", id="picker-note")
		yield _prompt_hint("type to filter · ↑/↓ to move · enter to pick · esc to go back")

	async def on_mount(self) -> None:
		self._show_providers()
		self.query_one("#picker-filter", Input).focus()
		if self._start:
			await self.open_provider(self._start)

	# ---- steps ----
	def _show_providers(self, keep: str = "") -> None:
		self._pid = ""
		self.query_one("#picker-title", Static).update(Text.from_markup("[b #e6c15a]Pick a provider[/]"))
		self._note("")
		self._fill(keep or self._current[0])

	async def open_provider(self, pid: str) -> None:
		"""Step 2: the models of ``pid``, or why it cannot be used now."""
		info = self._providers[pid]
		if info.get("hint"):
			self._note(f"[#e6c15a]{escape(info['hint'])}[/]")
			return
		self._pid = pid
		self.query_one("#picker-title", Static).update(Text.from_markup(f"[b #e6c15a]Pick a model of {escape(pid)}[/]"))
		self._note("[dim]listing models…[/]")
		self._clear_filter()
		self._all, live = await asyncio.to_thread(self._models, pid)
		if self._pid != pid:  # went back meanwhile
			return
		self._note("" if live else "[dim]could not list the models live: showing the configured list[/]")
		if not self._all:
			self._note(f"[dim]no models listed: type /model {escape(pid)}/<model>[/]")
		self._fill(self._current[1] if pid == self._current[0] else info.get("default") or "")

	def _clear_filter(self) -> None:
		"""Empty the filter without its change event, which would refill the list and lose the highlight."""
		with self.prevent(Input.Changed):
			self.query_one("#picker-filter", Input).value = ""

	def _rows(self) -> list:
		"""``(id, label)`` of every option of the current step."""
		if not self._pid:
			rows = []
			for pid, info in self._providers.items():
				label = Text(pid, style="bold")
				label.append(f"  {info['type']} · {info['auth']} · ", style="#6b7187")
				label.append(info["status"], style=_STATUS_STYLE.get(info["status"], "#6b7187"))
				if pid == self._current[0]:
					label.append("  (current)", style="#c2a0ff")
				rows.append((pid, label))
			return rows
		info, rows = self._providers[self._pid], []
		for model in self._all:
			label = Text(model)
			if (self._pid, model) == tuple(self._current):
				label.append("  (current)", style="#c2a0ff")
			if model == info.get("default"):
				label.append("  (default)", style="#6b7187")
			rows.append((model, label))
		return rows

	def _fill(self, highlight: str = "") -> None:
		text = self.query_one("#picker-filter", Input).value.strip().lower()
		rows = [(i, label) for i, label in self._rows() if text in i.lower()]
		self._ids = [i for i, _ in rows]
		options = self.query_one("#picker-list", OptionList)
		options.clear_options()
		options.add_options([label for _, label in rows])
		if rows:
			options.highlighted = self._ids.index(highlight) if highlight in self._ids else 0

	def _note(self, markup: str) -> None:
		self.query_one("#picker-note", Static).update(Text.from_markup(markup))

	async def _choose(self, index) -> None:
		if index is None or not 0 <= index < len(self._ids):
			return
		picked = self._ids[index]
		if self._pid:
			await self._pick(self._pid, picked)
		else:
			await self.open_provider(picked)

	# ---- events ----
	def on_input_changed(self, event: Input.Changed) -> None:
		event.stop()
		self._fill()

	async def on_input_submitted(self, event: Input.Submitted) -> None:
		event.stop()
		await self._choose(self.query_one("#picker-list", OptionList).highlighted)

	async def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
		event.stop()
		await self._choose(event.option_index)

	def on_key(self, event) -> None:
		if event.key in ("up", "down"):
			event.stop()
			event.prevent_default()
			options = self.query_one("#picker-list", OptionList)
			options.action_cursor_up() if event.key == "up" else options.action_cursor_down()
		elif event.key == "escape":
			event.stop()
			event.prevent_default()
			if self._pid:  # back to the providers, the one just left highlighted
				pid, self._start = self._pid, ""
				self._clear_filter()
				self._show_providers(keep=pid)
			else:
				self._close()
