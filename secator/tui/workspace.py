"""Interactive frontend of ``secator workspace manage``.

A menu of actions, a searchable picker (search input on top, keyboard navigation, space to select
several items) over the workspace findings or runners, then an edit panel. The actions themselves
live in :mod:`secator.workspace_manage`, so they behave the same on every driver.
"""
from __future__ import annotations

from rich.markup import escape
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Footer, Input, OptionList, Select, SelectionList, Static
from textual.widgets.option_list import Option
from textual.widgets.selection_list import Selection

from secator.query.search import QuerySyntaxError
from secator.tui.render import finding_text
from secator.workspace_manage import SEARCH_LIMIT, VULN_STATUSES, editable_fields

MENU = (
	('summary', 'Summarize', 'top ports, hosts, technologies, URLs and vulnerabilities'),
	('tag-duplicates', 'Tag duplicates', 'mark findings already seen in the workspace as duplicates'),
	('findings', 'Edit findings', 'search, mark false positive / acknowledged, status, tags, notes'),
	('runners', 'Edit runners', 'search tasks, workflows and scans, delete them'),
)


class _SearchInput(Input):
	BINDINGS = [Binding('down', 'screen.focus_list', 'List', show=False)]


class _Picks(SelectionList):
	# Enter edits (SelectionList toggles on both space and enter): space stays the multi-select key.
	BINDINGS = [Binding('enter', 'screen.edit', 'Edit')]


class ResultScreen(Screen):
	"""Output of a one-shot action, computed in a thread."""

	BINDINGS = [Binding('escape', 'app.pop_screen', 'Back')]

	def __init__(self, title, compute):
		super().__init__()
		self.title_text = title
		self.compute = compute

	def compose(self) -> ComposeResult:
		yield Static(self.title_text, classes='title')
		with VerticalScroll():
			yield Static('[dim]Running...[/]', id='result')
		yield Footer()

	def on_mount(self):
		self.run_compute()

	@work(thread=True)
	def run_compute(self):
		try:
			out = self.compute()
		except Exception as e:  # shown to the user: the screen stays usable
			out = f'[red]{escape(str(e))}[/]'
		self.app.call_from_thread(self.query_one('#result', Static).update, out)


class ConfirmScreen(ModalScreen[bool]):
	BINDINGS = [Binding('y', 'answer(True)', 'Yes'), Binding('n,escape', 'answer(False)', 'No')]

	def __init__(self, question):
		super().__init__()
		self.question = question

	def compose(self) -> ComposeResult:
		with Vertical(classes='panel'):
			yield Static(self.question)
			yield Static('[dim]y: yes  n: no[/]')

	def action_answer(self, value):
		self.dismiss(value)


class EditFindingsScreen(ModalScreen):
	"""Edit panel of the selected findings: only the fields their types have are shown. Dismissed with
	the edit to run (the picker runs it off the UI thread)."""

	BINDINGS = [Binding('ctrl+s', 'save', 'Save'), Binding('escape', 'app.pop_screen', 'Cancel')]

	def __init__(self, manager, docs):
		super().__init__()
		self.manager = manager
		self.docs = docs
		self.fields = {f for d in docs for f in editable_fields(d.get('_type'))}

	def compose(self) -> ComposeResult:
		with Vertical(classes='panel'):
			yield Static(f'Edit {len(self.docs)} finding(s)', classes='title')
			if len(self.docs) == 1:
				yield Static(finding_text(None, self.docs[0]))
			for field, label in (('is_false_positive', 'false positive'), ('is_acknowledged', 'acknowledged')):
				if field in self.fields:
					yield Select([(f'Mark {label}', 'on'), (f'Unmark {label}', 'off')], prompt=f'{label.capitalize()}: unchanged', id=field)  # noqa: E501
			if 'status' in self.fields:
				yield Input(placeholder=f'Vulnerability status: unchanged (e.g. {", ".join(VULN_STATUSES)})', id='status')
			if 'tags' in self.fields:
				tags = sorted({t for d in self.docs for t in d.get('tags') or []})
				yield Input(placeholder='Tags: +add -remove (unchanged)', id='tags')
				if tags:
					yield Static(f'[dim]Current tags: {escape(", ".join(tags))}[/]')
			yield Input(placeholder='Note (optional)', id='note')
			yield Static('[dim]ctrl+s or enter: save  escape: cancel[/]')

	def on_input_submitted(self, event):
		self.action_save()

	def action_save(self):
		changes = {}
		for field in ('is_false_positive', 'is_acknowledged'):
			for select in self.query(f'#{field}').results(Select):
				if not select.is_blank():
					changes[field] = select.value == 'on'
		add, remove, note = [], [], ''
		for widget in self.query(Input):
			value = widget.value.strip()
			if widget.id == 'status' and value:
				changes['status'] = value
			elif widget.id == 'tags':
				for tag in value.split():
					(remove if tag.startswith('-') else add).append(tag.lstrip('+-'))
			elif widget.id == 'note':
				note = value
		add, remove = [t for t in add if t], [t for t in remove if t]

		def edit():
			written, notes = self.manager.edit_findings(self.docs, changes, add_tags=add, remove_tags=remove, note=note)
			return f'Updated {written} finding(s)' + (f', added {notes} note(s)' if notes else '')
		self.dismiss(edit)


class RunnerActionsScreen(ModalScreen):
	"""Edit panel of the selected runners: the actions every driver supports. Dismissed with the
	action to run."""

	BINDINGS = [Binding('escape', 'app.pop_screen', 'Cancel')]

	def __init__(self, manager, runners):
		super().__init__()
		self.manager = manager
		self.runners = runners

	def compose(self) -> ComposeResult:
		with Vertical(classes='panel'):
			yield Static(f'{len(self.runners)} runner(s)', classes='title')
			yield OptionList(Option('Delete runner(s) and their findings', id='delete'))

	def on_option_list_option_selected(self, event):
		deletable = [r for r in self.runners if self.manager.can_delete(r)]
		skipped = len(self.runners) - len(deletable)
		question = f'Delete {len(deletable)} runner(s) and their findings?'
		if skipped:
			question += f' [dim]({skipped} chunk or child runner(s) skipped: delete their task or root runner)[/]'

		def delete():
			results = [self.manager.delete_runner(r) for r in deletable]
			failed = [m for ok, m in results if not ok]
			message = f'Deleted {len(results) - len(failed)} runner(s)'
			return message + (f', {len(failed)} failed:\n' + '\n'.join(failed) if failed else '')
		self.app.push_screen(ConfirmScreen(question), lambda yes: self.dismiss(delete if yes else None))


class PickerScreen(Screen):
	"""Search input on top of a multi-select list of findings or runners."""

	BINDINGS = [
		Binding('escape', 'app.pop_screen', 'Back'),
		Binding('slash', 'focus_search', 'Search'),
		Binding('f', 'toggle_fp', 'Toggle false positive', show=False),
	]

	def __init__(self, manager, kind):
		super().__init__()
		self.manager = manager
		self.kind = kind
		self.items = {}     # key -> doc of the listed items
		self.selected = {}  # key -> doc of the selected items, kept across searches
		self.busy = False   # an edit is running
		self._timer = None
		self._search_id = 0  # the latest search: results of an older one are dropped

	def compose(self) -> ComposeResult:
		title = 'Edit findings' if self.kind == 'findings' else 'Edit runners'
		yield Static(f'{title} [dim]· {escape(self.manager.workspace_name)} ({self.manager.driver})[/]', classes='title')
		placeholder = 'Search: nginx, *login, severity:high, type:url, -tag:wontfix, is_false_positive:true'
		if self.kind == 'runners':
			placeholder = 'Search: httpx, status:FAILURE, targets:example.com'
		yield _SearchInput(placeholder=placeholder, id='search')
		yield _Picks(id='picks')
		hint = 'space: select  enter: edit' + ('  f: toggle false positive' if self.kind == 'findings' else '')
		yield Static(f'[dim]{hint}  /: search  escape: back[/]', id='status')
		yield Footer()

	def on_mount(self):
		self.reload()

	def on_input_changed(self, event):
		if self._timer:
			self._timer.stop()
		self._timer = self.set_timer(0.3, self.reload)

	def on_input_submitted(self, event):
		self.action_focus_list()

	def on_selection_list_selection_toggled(self, event):
		key = event.selection.value
		if self.selected.pop(key, None) is None:
			self.selected[key] = self.items[key]
		self.show_count()

	def action_focus_list(self):
		self.query_one(_Picks).focus()

	def action_focus_search(self):
		self.query_one(_SearchInput).focus()

	@staticmethod
	def key(doc):
		return str(doc.get('_uuid') or doc.get('_id') or doc.get('_id_str') or id(doc))

	def reload(self):
		self._search_id += 1
		self.search(self._search_id, self.query_one(_SearchInput).value)

	@work(thread=True)
	def search(self, search_id, text):
		search = self.manager.search_findings if self.kind == 'findings' else self.manager.search_runners
		try:
			docs = search(text)
		except QuerySyntaxError as e:
			return self.app.call_from_thread(self.show, search_id, error=str(e))
		self.app.call_from_thread(self.show, search_id, docs)

	def show(self, search_id, docs=(), error=None):
		if search_id != self._search_id:
			return
		if error:
			return self.set_status(f'[red]{escape(error)}[/]')
		picks = self.query_one(_Picks)
		current = picks.get_option_at_index(picks.highlighted).value if picks.highlighted is not None else None
		self.items = {self.key(d): d for d in docs}
		picks.clear_options()
		label = self.finding_label if self.kind == 'findings' else self.runner_label
		picks.add_options([Selection(label(d), k, k in self.selected) for k, d in self.items.items()])
		if self.items:  # keep the cursor on the item it was on
			keys = list(self.items)
			picks.highlighted = keys.index(current) if current in keys else 0
		self.show_count()

	def show_count(self):
		more = ' (first matches: refine the search)' if len(self.items) >= SEARCH_LIMIT and self.kind == 'findings' else ''
		self.set_status(f'[dim]{len(self.items)} {self.kind}{more} · {len(self.selected)} selected[/]')

	def set_status(self, markup):
		self.query_one('#status', Static).update(markup)

	@staticmethod
	def finding_label(doc):
		text = Text()
		if doc.get('is_false_positive'):
			text.append('[FP] ', style='bold red')
		if doc.get('is_acknowledged'):
			text.append('[ack] ', style='green')
		text.append_text(finding_text(None, doc))
		return text

	@staticmethod
	def runner_label(doc):
		rtype = (doc.get('config') or {}).get('type') or str(doc.get('_type', '')).removesuffix('s')
		targets = ', '.join(map(str, doc.get('targets') or []))
		return Text.assemble(
			(rtype, 'bold gold3'), ' ', str(doc.get('name', '')), ' ', (str(doc.get('status', '')), 'cyan'), ' ',
			(f'{targets} · {doc.get("start_time") or ""}', 'dim'))

	def targets(self):
		"""The selected items, else the highlighted one."""
		docs = list(self.selected.values())
		picks = self.query_one(_Picks)
		if not docs and picks.highlighted is not None:
			docs = [self.items[picks.get_option_at_index(picks.highlighted).value]]
		return docs

	def action_edit(self):
		docs = self.targets()
		if not docs or self.busy:
			return
		screen = EditFindingsScreen if self.kind == 'findings' else RunnerActionsScreen
		self.app.push_screen(screen(self.manager, docs), self.apply)

	def action_toggle_fp(self):
		docs = [d for d in self.targets() if 'is_false_positive' in editable_fields(d.get('_type'))]
		if self.kind != 'findings' or not docs or self.busy:
			return
		value = not all(d.get('is_false_positive') for d in docs)

		def toggle():
			written, _ = self.manager.edit_findings(docs, {'is_false_positive': value})
			return f'{"Marked" if value else "Unmarked"} {written} false positive(s)'
		self.apply(toggle)

	def apply(self, action):
		"""Run an edit off the UI thread (a remote driver can be slow), one at a time."""
		if action is None or self.busy:
			return
		self.busy = True
		self.set_status('[dim]Saving...[/]')
		self.run_edit(action)

	@work(thread=True)
	def run_edit(self, action):
		try:
			message = action()
		except Exception as e:  # shown to the user: the picker stays usable
			message = f'Edit failed: {e}'
		self.app.call_from_thread(self.edited, message)

	def edited(self, message):
		self.busy = False
		self.notify(escape(message))
		self.selected.clear()
		self.reload()


class MenuScreen(Screen):
	BINDINGS = [Binding('escape,q', 'app.quit', 'Quit')]

	def compose(self) -> ComposeResult:
		manager = self.app.manager
		yield Static(f'Workspace [bold gold3]{escape(manager.workspace_name)}[/] [dim]({manager.driver})[/]', classes='title')
		yield OptionList(*[Option(Text.from_markup(f'{label}  [dim]{help_}[/]'), id=key) for key, label, help_ in MENU])
		yield Footer()

	def on_option_list_option_selected(self, event):
		app = self.app
		key = event.option.id
		if key == 'summary':
			app.push_screen(ResultScreen('Summary', app.summary))
		elif key == 'tag-duplicates':
			app.push_screen(ResultScreen('Tag duplicates', lambda: (
				f'Tagged {app.manager.tag_duplicates()} new duplicate finding(s).')))
		else:
			app.push_screen(PickerScreen(app.manager, key))


class WorkspaceManageApp(App):
	"""``secator workspace manage``: a menu over a :class:`~secator.workspace_manage.WorkspaceManager`.

	Args:
		manager (WorkspaceManager): the workspace to manage.
		summary (callable): returns the workspace summary (rich markup).
	"""

	CSS = """
	Screen { background: transparent; }
	.title { color: #c2a0ff; padding: 0 1; margin: 0 0 1 0; }
	#status { padding: 0 1; height: auto; }
	#picks { height: 1fr; background: transparent; }
	OptionList { background: transparent; }
	VerticalScroll { padding: 0 1; }
	ModalScreen { align: center middle; }
	.panel { width: 80%; height: auto; max-height: 90%; border: round #2b3245; padding: 0 1; background: $surface; }
	.panel > * { margin: 0 0 1 0; }
	"""

	def __init__(self, manager, summary):
		super().__init__()
		self.manager = manager
		self.summary = summary

	def on_mount(self):
		self.push_screen(MenuScreen())
