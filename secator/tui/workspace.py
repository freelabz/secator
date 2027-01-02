"""Interactive frontend of ``secator workspace manage``.

A menu of actions, then a searchable table (search input on top, keyboard navigation, space to select
several rows) over the workspace findings or runners, and an edit pane. The actions themselves live in
:mod:`secator.workspace_manage`, so they behave the same on every driver. Colors follow the secator TUI
(:mod:`secator.tui.app`).
"""
from __future__ import annotations

from rich.markup import escape
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, Footer, Input, Label, OptionList, Select, Static, TextArea
from textual.widgets.option_list import Option

from secator.query.search import QuerySyntaxError
from secator.workspace_manage import SEARCH_LIMIT, VULN_STATUSES, editable_fields

SEVERITIES = ('critical', 'high', 'medium', 'low', 'info', 'unknown')
SEVERITY_STYLES = {
	'critical': 'bold #ff4f8b', 'high': '#ff6b6b', 'medium': '#f0a04b', 'low': '#e6c15a', 'info': '#7f8fb0',
	'unknown': '#6b7187'}
STATUS_STYLES = {'SUCCESS': '#7fd1e0', 'FAILURE': '#ff6b6b', 'RUNNING': '#e6c15a', 'PENDING': '#6b7187'}
VULN_STATUS_STYLES = {'EXPLOITED': 'bold #ff6b6b', 'EXPLOIT FAILED': '#f0a04b', 'FIXED': '#8fd18f'}
TYPE_LABELS = {'vulnerability': 'vuln', 'technology': 'tech', 'certificate': 'cert', 'user_account': 'account'}
# Fields a finding is named by, and the target it was found on, in order of preference.
NAME_FIELDS = ('name', 'product', 'url', 'host', 'ip', 'username', 'subject_cn', 'domain', 'value')
TARGET_FIELDS = ('matched_at', 'match', 'host', 'ip', 'domain', 'site_name', 'url')
TEXT, MUTED, DIM, ACCENT, TITLE = '#e6ecf5', '#9aa3b8', '#6b7187', '#7fd1e0', '#c2a0ff'
SELECTED_BG = 'on #1b3a34'

MENU = (
	('summary', 'Summarize', 'Top ports, hosts, technologies, URLs and vulnerabilities'),
	('tag-duplicates', 'Tag duplicates', 'Mark findings already seen in the workspace as duplicates'),
	('findings', 'Edit findings', 'Search, mark false positive or acknowledged, set status, tags, notes'),
	('runners', 'Edit runners', 'Search tasks, workflows and scans, delete them'),
)
# (title, query(...) arguments) of the summary sections.
SUMMARY = (
	('Vulnerabilities by severity', ('vulnerability',), {'group': True, 'fmt': 'severity', 'count': True}),
	('Vulnerabilities by status', ('vulnerability',), {'group': True, 'fmt': 'status', 'count': True}),
	('Top vulnerabilities', ('vulnerability',), {'fmt': 'name', 'count': True, 'limit': 10}),
	('Top ports', ('port',), {'fmt': 'port', 'count': True, 'limit': 10}),
	('Top hosts', ('ip',), {'fmt': 'ip', 'count': True, 'limit': 10}),
	('Top subdomains', ('subdomain',), {'fmt': 'host', 'count': True, 'limit': 10}),
	('Top technologies', ('technology',), {'fmt': 'product', 'count': True, 'limit': 10}),
	('Top URLs', ('url',), {'fmt': 'url', 'count': True, 'limit': 10}),
)


def plural(count, word):
	return f'{count} {word}' + ('' if count == 1 else 's')


def _cell(value, width, style=''):
	"""One table cell: a single line, cut with an ellipsis to the column width, one space each side."""
	text = value if isinstance(value, Text) else Text(str(value or ''), style=style)
	text = text.copy()
	text.no_wrap = True
	text.truncate(max(width, 1), overflow='ellipsis', pad=True)
	return Text.assemble(' ', text, ' ')


def finding_cells(doc):
	"""(severity, type, name, target, flags) of a finding row."""
	_type = doc.get('_type', '')
	sev = (doc.get('severity') or '') if _type == 'vulnerability' else ''
	style = SEVERITY_STYLES.get(sev, DIM)
	severity = Text.assemble(('● ', style), (sev, style)) if sev else Text('')
	name = next((str(doc[f]) for f in NAME_FIELDS if doc.get(f)), '')
	if _type == 'port':
		name = f'{doc.get("port", "")}/{doc.get("protocol") or "tcp"} {doc.get("service_name") or ""}'.strip()
	elif _type == 'technology' and doc.get('version'):
		name = f'{name} {doc["version"]}'
	target = next((str(doc[f]) for f in TARGET_FIELDS if doc.get(f) and str(doc[f]) != name), '')
	target = target.split('://', 1)[-1]
	flags = []
	if doc.get('is_false_positive'):
		flags.append(('FP', 'bold #ff6b6b'))
	if doc.get('is_acknowledged'):
		flags.append(('ack', ACCENT))
	if _type == 'vulnerability' and doc.get('status'):
		flags.append((doc['status'].lower(), VULN_STATUS_STYLES.get(doc['status'], MUTED)))
	flags += [(f'#{tag}', TITLE) for tag in doc.get('tags') or []]
	return (
		severity, Text(TYPE_LABELS.get(_type, _type), style=MUTED), Text(name, style=TEXT), Text(target, style=MUTED),
		Text(' ').join(Text(t, style=s) for t, s in flags))


def runner_cells(doc):
	"""(type, name, status, targets, started) of a runner row."""
	rtype = (doc.get('config') or {}).get('type') or str(doc.get('_type', '')).removesuffix('s')
	status = str(doc.get('status') or '')
	started = str(doc.get('start_time') or '')[:16].replace('T', ' ')
	return (
		Text(rtype, style=MUTED), Text(str(doc.get('name') or ''), style=TEXT),
		Text(status, style=STATUS_STYLES.get(status, MUTED)),
		Text(', '.join(map(str, doc.get('targets') or [])), style=MUTED), Text(started, style=DIM))


def summary_rows(markup):
	"""(count, value) rows of a ``query(..., count=True)`` result."""
	rows = []
	for line in Text.from_markup(markup).plain.splitlines():
		count, _, value = line.strip().partition('  ')
		if count.isdigit():
			rows.append((int(count), value.strip()))
	return rows


class _Header(Static):
	"""Top bar: workspace, driver, counts."""

	def on_mount(self):
		self.refresh_stats()

	def refresh_stats(self):
		app = self.app
		stats = app.stats
		text = Text.assemble(
			(' secator ', f'bold #11141b on {TITLE}'), ' ', (app.manager.workspace_name, 'bold gold3'),
			(' · ', '#47516b'), (app.manager.driver, ACCENT))
		if stats:
			for key, label in (('findings', 'findings'), ('false_positives', 'FP'), ('runners', 'runners')):
				text.append(' · ', '#47516b')
				text.append(str(stats[key]), f'bold {TEXT}')
				text.append(f' {label}', MUTED)
		self.update(text)


class _Page(Screen):
	"""A full screen of the app: header on top, key hints in the footer."""

	def compose_header(self):
		yield _Header(id='header')

	def on_screen_resume(self):
		for header in self.query(_Header):
			header.refresh_stats()


class _Busy(_Page):
	"""A page computing its content in a thread."""

	BINDINGS = [Binding('escape', 'app.pop_screen', 'Back')]

	def on_mount(self):
		self.run_compute()

	@work(thread=True)
	def run_compute(self):
		try:
			out, ok = self.compute(), True
		except Exception as e:  # shown to the user: the screen stays usable
			out, ok = Text(str(e), style='#ff6b6b'), False
		self.app.call_from_thread(self.show, out, ok)


class ResultScreen(_Busy):
	"""Output of a one-shot action, in a titled panel."""

	def __init__(self, title, compute):
		super().__init__()
		self.title_text = title
		self.compute = compute

	def compose(self) -> ComposeResult:
		yield from self.compose_header()
		with VerticalScroll(classes='box result-panel') as panel:
			panel.border_title = self.title_text
			yield Static(Text('Running...', style=DIM), id='result')
		yield Footer()

	def show(self, out, ok=True):
		self.query_one('#result', Static).update(out)
		self.app.refresh_stats()


class SummaryScreen(_Busy):
	"""The workspace summary: one box per section, in a grid fitted to the screen width."""

	def __init__(self, query):
		super().__init__()
		self.query_fn = query

	def compose(self) -> ComposeResult:
		yield from self.compose_header()
		with VerticalScroll(classes='box result-panel') as panel:
			panel.border_title = 'Summary'
			yield Static(Text('Running...', style=DIM), id='result')
			yield Grid(id='summary-grid')
		yield Footer()

	def compute(self):
		return [(title, summary_rows(self.query_fn(*args, **kwargs))) for title, args, kwargs in SUMMARY]

	def on_resize(self, event):
		self.fit_grid()

	def fit_grid(self):
		self.query_one('#summary-grid').styles.grid_size_columns = 3 if self.size.width >= 120 else 2

	def show(self, sections, ok=True):
		result = self.query_one('#result', Static)
		if not ok:
			return result.update(sections)
		result.display = False
		self.fit_grid()
		boxes = []
		for title, rows in sections:
			if title.endswith('severity'):
				rows.sort(key=lambda r: SEVERITIES.index(r[1]) if r[1] in SEVERITIES else len(SEVERITIES))
			width = max((len(str(c)) for c, _ in rows), default=1)
			lines = []
			for count, value in rows:
				style = TEXT
				if title.endswith('severity'):
					style = SEVERITY_STYLES.get(value, TEXT)
				elif title.endswith('status'):
					value, style = (value.lower(), VULN_STATUS_STYLES.get(value, TEXT)) if value else ('no status', DIM)
				line = Text.assemble((str(count).rjust(width), f'bold {ACCENT}'), '  ', (value, style))
				line.no_wrap = True
				line.overflow = 'ellipsis'
				lines.append(line)
			box = Static(Text('\n').join(lines) if lines else Text('none', style=DIM), classes='summary-box')
			box.border_title = title
			boxes.append(box)
		self.query_one('#summary-grid').mount_all(boxes)


class ConfirmScreen(ModalScreen[bool]):
	BINDINGS = [Binding('y', 'answer(True)', 'Yes'), Binding('n,escape', 'answer(False)', 'No')]

	def __init__(self, question):
		super().__init__()
		self.question = question

	def compose(self) -> ComposeResult:
		with Vertical(classes='dialog') as dialog:
			dialog.border_title = 'Confirm'
			yield Static(self.question)
			yield Static(Text.assemble(('y', f'bold {ACCENT}'), ' yes   ', ('n', f'bold {ACCENT}'), ' no'), classes='hint')

	def action_answer(self, value):
		self.dismiss(value)


def _hint(*keys):
	text = Text()
	for key, label in keys:
		text.append(key, f'bold {ACCENT}')
		text.append(f' {label}   ', DIM)
	return Static(text, classes='hint')


class _PaneScreen(ModalScreen):
	"""A pane docked right, between the header and the footer of the page below."""

	def on_resize(self, event):
		for pane in self.query('.pane').exclude('.pane-auto'):
			pane.styles.height = max(self.size.height - 2, 6)


class EditFindingsScreen(_PaneScreen):
	"""Edit pane of the selected findings, docked right: only the fields their types have are shown,
	and each starts unchanged. Dismissed with the edit to run (the picker runs it off the UI thread)."""

	BINDINGS = [Binding('ctrl+s', 'save', 'Save', priority=True), Binding('escape', 'app.pop_screen', 'Cancel')]
	FLAGS = (('is_false_positive', 'False positive'), ('is_acknowledged', 'Acknowledged'))

	def __init__(self, manager, docs):
		super().__init__()
		self.manager = manager
		self.docs = docs
		self.fields = {f for d in docs for f in editable_fields(d.get('_type'))}

	def compose(self) -> ComposeResult:
		with Vertical(classes='pane') as pane:
			pane.border_title = f'Edit {plural(len(self.docs), "finding")}'
			with VerticalScroll(classes='pane-body'):
				if len(self.docs) == 1:
					severity, _, name, target, _ = finding_cells(self.docs[0])
					yield Static(Text.assemble(name, '\n', target, '\n', severity), classes='pane-target')
				for field, label in self.FLAGS:
					if field in self.fields:
						count = sum(bool(d.get(field)) for d in self.docs)
						state = 'yes' if count == len(self.docs) else 'no' if not count else f'{count} of {len(self.docs)}'
						yield Label(Text.assemble((label, MUTED), (f'  now: {state}', DIM)), classes='field-label')
						yield Select([('Yes', 'yes'), ('No', 'no')], prompt='Unchanged', id=field, compact=True)
				if 'status' in self.fields:
					yield Label(Text('Vulnerability status', style=MUTED), classes='field-label')
					options = [(s.capitalize(), s) for s in VULN_STATUSES] + [('No status', '')]
					yield Select(options, prompt='Unchanged', id='status', compact=True)
				if 'tags' in self.fields:
					tags = sorted({t for d in self.docs for t in d.get('tags') or []})
					label = Text('Tags', style=MUTED)
					if tags:
						label.append('  ' + ' '.join(f'#{t}' for t in tags), TITLE)
					yield Label(label, classes='field-label')
					yield Input(placeholder='+add -remove', id='tags', compact=True)
				yield Label(Text('Note', style=MUTED), classes='field-label')
				yield TextArea(id='note')
			yield _hint(('ctrl+s', 'save'), ('esc', 'cancel'))

	def on_mount(self):
		self.query('Select, Input, TextArea').first().focus()

	def on_input_submitted(self, event):
		self.action_save()

	def action_save(self):
		changes = {}
		for select in self.query(Select):
			if select.is_blank():
				continue
			changes[select.id] = select.value if select.id == 'status' else select.value == 'yes'
		add, remove = [], []
		for widget in self.query('#tags').results(Input):
			for tag in widget.value.split():
				(remove if tag.startswith('-') else add).append(tag.lstrip('+-'))
		add, remove = [t for t in add if t], [t for t in remove if t]
		note = self.query_one('#note', TextArea).text.strip()

		def edit():
			written, notes = self.manager.edit_findings(self.docs, changes, add_tags=add, remove_tags=remove, note=note)
			return f'Updated {plural(written, "finding")}' + (f', added {plural(notes, "note")}' if notes else '')
		self.dismiss(edit)


class RunnerActionsScreen(_PaneScreen):
	"""Edit pane of the selected runners: the actions every driver supports. Dismissed with the
	action to run."""

	BINDINGS = [Binding('escape', 'app.pop_screen', 'Cancel')]

	def __init__(self, manager, runners):
		super().__init__()
		self.manager = manager
		self.runners = runners

	def compose(self) -> ComposeResult:
		with Vertical(classes='pane pane-auto') as pane:
			pane.border_title = plural(len(self.runners), 'runner')
			if len(self.runners) == 1:
				rtype, name, status, targets, started = runner_cells(self.runners[0])
				yield Static(Text.assemble(name, ' ', rtype, '\n', status, '  ', started, '\n', targets), classes='pane-target')
			running = sum(str(r.get('status')) in ('RUNNING', 'PENDING') for r in self.runners)
			if running:
				yield Static(Text(f'{plural(running, "runner")} still running', style='#e6c15a'), classes='pane-target')
			label = Text.assemble(('✕ ', 'bold #ff6b6b'), (f'Delete {plural(len(self.runners), "runner")} and their findings', TEXT))  # noqa: E501
			yield OptionList(Option(label, id='delete'), classes='menu danger')
			yield _hint(('enter', 'run'), ('esc', 'cancel'))

	def on_option_list_option_selected(self, event):
		deletable = [r for r in self.runners if self.manager.can_delete(r)]
		skipped = len(self.runners) - len(deletable)
		question = f'Delete {plural(len(deletable), "runner")} and their findings?'
		if skipped:
			question += f'\n{plural(skipped, "chunk or child runner")} skipped: delete their task or root runner.'

		def delete():
			results = [self.manager.delete_runner(r) for r in deletable]
			failed = [m for ok, m in results if not ok]
			message = f'Deleted {plural(len(results) - len(failed), "runner")}'
			return message + (f', {len(failed)} failed:\n' + '\n'.join(failed) if failed else '')
		self.app.push_screen(ConfirmScreen(question), lambda yes: self.dismiss(delete if yes else None))


class _Table(DataTable):
	BINDINGS = [
		Binding('space', 'screen.toggle', 'Select'),
		Binding('enter', 'screen.edit', 'Edit'),
		Binding('a', 'screen.toggle_all', 'All'),
	]


class _SearchInput(Input):
	BINDINGS = [Binding('down', 'screen.focus_list', 'List', show=False)]


class PickerScreen(_Page):
	"""Search input on top of a multi-select table of findings or runners."""

	BINDINGS = [
		Binding('escape', 'app.pop_screen', 'Back'),
		Binding('slash', 'focus_search', 'Search'),
		Binding('f', 'toggle_fp', 'FP'),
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
		self._text = ''

	def compose(self) -> ComposeResult:
		yield from self.compose_header()
		placeholder = 'nginx  *login  severity:high  type:url  -tag:wontfix'
		if self.kind == 'runners':
			placeholder = 'httpx  status:FAILURE  targets:example.com'
		with Vertical(classes='box', id='list-box') as box:
			box.border_title = 'Findings' if self.kind == 'findings' else 'Runners'
			with Horizontal(id='search-bar'):
				yield Static(Text('/', style=f'bold {ACCENT}'), id='search-icon')
				yield _SearchInput(placeholder=placeholder, id='search')
				yield Static('', id='count')
			yield _Table(id='table', cursor_type='row', zebra_stripes=False, show_cursor=True, cell_padding=0,
				cursor_foreground_priority='renderable')
			yield Static('', id='empty')
		yield Footer()

	def check_action(self, action, parameters):
		if action == 'toggle_fp' and self.kind != 'findings':
			return False
		return True

	def on_mount(self):
		self.query_one('#empty').display = False
		self.action_focus_list()
		self.reload()

	def on_resize(self, event):
		self.render_rows()

	def on_input_changed(self, event):
		if self._timer:
			self._timer.stop()
		self._timer = self.set_timer(0.3, self.reload)

	def on_input_submitted(self, event):
		self.action_focus_list()

	def action_focus_list(self):
		self.query_one(_Table).focus()

	def action_focus_search(self):
		self.query_one(_SearchInput).focus()

	@staticmethod
	def key(doc):
		return str(doc.get('_uuid') or doc.get('_id') or doc.get('_id_str') or id(doc))

	def reload(self):
		self._search_id += 1
		self._text = self.query_one(_SearchInput).value
		self.search(self._search_id, self._text)

	@work(thread=True)
	def search(self, search_id, text):
		search = self.manager.search_findings if self.kind == 'findings' else self.manager.search_runners
		try:
			docs = search(text)
		except QuerySyntaxError as e:
			return self.app.call_from_thread(self.show, search_id, error=str(e))
		self.app.call_from_thread(self.show, search_id, docs)

	@staticmethod
	def rank(doc):
		"""Vulnerabilities first, most severe first; the search order otherwise (newest first)."""
		if doc.get('_type') != 'vulnerability':
			return len(SEVERITIES) + 1
		sev = doc.get('severity')
		return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)

	def show(self, search_id, docs=(), error=None):
		if search_id != self._search_id:
			return
		if error:
			self.query_one('#count', Static).update(Text(error, style='#ff6b6b'))
			return
		if self.kind == 'findings':
			docs = sorted(docs, key=self.rank)
		self.items = {self.key(d): d for d in docs}
		self.render_rows()

	def columns(self):
		"""(label, width) of the columns, fitted to the screen: the flexible ones share what is left."""
		# the box border and padding, the scrollbar, and one space each side of every cell
		free = max(self.size.width - 7, 60)
		if self.kind == 'findings':
			fixed = [('', 1), ('Severity', 10), ('Type', 9), ('Flags', 16)]
			if self.size.width < 90:
				fixed = [('', 1), ('Severity', 10), ('Type', 0), ('Flags', 12)]
			rest = free - sum(w for _, w in fixed) - 2 * (len(fixed) + 2)
			name = rest * 2 // 3
			return fixed[:3] + [('Name', name), ('Target', rest - name)] + fixed[3:]
		fixed = [('', 1), ('Type', 8), ('Status', 8), ('Started', 16)]
		rest = free - sum(w for _, w in fixed) - 2 * (len(fixed) + 2)
		name = min(28, rest // 2)
		return fixed[:2] + [('Name', name)] + fixed[2:3] + [('Targets', rest - name)] + fixed[3:]

	def render_rows(self):
		"""Fill the table from the listed items, keeping the cursor on the row it was on."""
		table = self.query_one(_Table)
		current = self.current_key()
		table.clear(columns=True)
		cols = self.columns()
		shown = [i for i, (_, width) in enumerate(cols) if width]
		for i in shown:
			label, width = cols[i]
			table.add_column(_cell(Text(label, style=f'bold {DIM}'), width), width=width + 2)
		for key, doc in self.items.items():
			cells = finding_cells(doc) if self.kind == 'findings' else runner_cells(doc)
			picked = key in self.selected
			mark = Text('✓', style=f'bold {ACCENT}') if picked else Text('')
			row = [_cell(c, w) for i, (c, (_, w)) in enumerate(zip([mark, *cells], cols)) if i in shown]
			if picked:
				for cell in row:
					cell.stylize(SELECTED_BG)
			table.add_row(*row, key=key)
		keys = list(self.items)
		if current in keys:
			table.move_cursor(row=keys.index(current), animate=False)
		self.show_count()

	def show_count(self):
		total = (self.app.stats or {}).get(self.kind)
		shown = len(self.items)
		text = Text.assemble((str(shown), f'bold {TEXT}'))
		if total is not None and (self._text or shown != total):
			text.append(f' of {total}', MUTED)
		text.append(f' {self.kind}', MUTED)
		if self.kind == 'findings' and shown >= SEARCH_LIMIT:
			text.append(' (refine)', '#e6c15a')
		if self.selected:
			hidden = sum(k not in self.items for k in self.selected)
			text.append(f'  ✓ {len(self.selected)} selected', f'bold {ACCENT}')
			if hidden:
				text.append(f' ({hidden} hidden)', DIM)
		self.query_one('#count', Static).update(text)
		empty = self.query_one('#empty', Static)
		empty.display = not self.items
		self.query_one(_Table).display = bool(self.items)
		if not self.items:
			what = f'No {self.kind} match "{self._text}"' if self._text else f'No {self.kind} in this workspace'
			empty.update(Text.assemble((what, MUTED), '\n', ('Change the search, or press esc to go back.', DIM)))

	def current_key(self):
		table = self.query_one(_Table)
		if not table.row_count or table.cursor_row is None:
			return None
		return table.coordinate_to_cell_key((table.cursor_row, 0)).row_key.value

	def action_toggle(self):
		key = self.current_key()
		if key is None:
			return
		if self.selected.pop(key, None) is None:
			self.selected[key] = self.items[key]
		self.render_rows()
		table = self.query_one(_Table)
		table.move_cursor(row=min(table.cursor_row + 1, table.row_count - 1), animate=False)

	def action_toggle_all(self):
		if all(k in self.selected for k in self.items):
			for k in self.items:
				self.selected.pop(k, None)
		else:
			self.selected.update(self.items)
		self.render_rows()

	def targets(self):
		"""The selected items, else the one under the cursor."""
		docs = list(self.selected.values())
		key = self.current_key()
		if not docs and key is not None:
			docs = [self.items[key]]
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
			return f'{"Marked" if value else "Unmarked"} {plural(written, "false positive")}'
		self.apply(toggle)

	def apply(self, action):
		"""Run an edit off the UI thread (a remote driver can be slow), one at a time."""
		if action is None or self.busy:
			return
		self.busy = True
		self.query_one('#count', Static).update(Text('Saving...', style='#e6c15a'))
		self.run_edit(action)

	@work(thread=True)
	def run_edit(self, action):
		try:
			message, ok = action(), True
		except Exception as e:  # shown to the user: the picker stays usable
			message, ok = f'Edit failed: {e}', False
		self.app.call_from_thread(self.edited, message, ok)

	def edited(self, message, ok=True):
		self.busy = False
		self.notify(escape(message), severity='information' if ok else 'error')
		self.selected.clear()
		self.app.refresh_stats()
		if self.kind == 'findings':
			self.render_rows()  # finding edits update the listed docs in place
		else:
			self.reload()


class MenuScreen(_Page):
	BINDINGS = [Binding('escape,q', 'app.quit', 'Quit')]

	def compose(self) -> ComposeResult:
		yield from self.compose_header()
		with Vertical(id='menu-box', classes='box') as box:
			box.border_title = 'Manage workspace'
			options = []
			for key, _, _ in MENU:
				options += [Option(self.label(key), id=key), None]
			yield OptionList(*options[:-1], id='menu', classes='menu')
		yield Footer()

	def label(self, key):
		label, help_ = next((label, help_) for k, label, help_ in MENU if k == key)
		stats = self.app.stats or {}
		count = {
			'summary': plural(stats.get('findings'), 'finding'),
			'tag-duplicates': f'{stats.get("duplicates")} tagged',
			'findings': f'{plural(stats.get("findings"), "finding")} · {stats.get("false_positives")} FP',
			'runners': plural(stats.get('runners'), 'runner'),
		}[key] if stats else ''
		return Text.assemble((label, f'bold {TEXT}'), ('  ' + count, ACCENT), '\n', (help_, '#8a93a8'))

	def on_screen_resume(self):
		super().on_screen_resume()
		menu = self.query_one('#menu', OptionList)
		for key, _, _ in MENU:
			menu.replace_option_prompt(key, self.label(key))

	def on_option_list_option_selected(self, event):
		app = self.app
		key = event.option.id
		if key == 'summary':
			app.push_screen(SummaryScreen(app.summary))
		elif key == 'tag-duplicates':
			app.push_screen(ResultScreen('Tag duplicates', app.tag_duplicates))
		else:
			app.push_screen(PickerScreen(app.manager, key))


class WorkspaceManageApp(App):
	"""``secator workspace manage``: a menu over a :class:`~secator.workspace_manage.WorkspaceManager`.

	Args:
		manager (WorkspaceManager): the workspace to manage.
		summary (callable): runs one summary query, ``summary(type, fmt=, count=, ...)``, as
			``workspace summary`` templates do, and returns its rows (rich markup).
	"""

	CSS = """
	Screen, VerticalScroll, DataTable {
		scrollbar-background: transparent; scrollbar-background-hover: transparent;
		scrollbar-background-active: transparent; scrollbar-color: #2b3245;
		scrollbar-color-hover: #47516b; scrollbar-color-active: #47516b; scrollbar-size-vertical: 1;
	}
	Screen { background: transparent; }
	#header { height: 1; padding: 0 1; background: #171a24; color: #cdd6e4; text-wrap: nowrap; text-overflow: ellipsis; }
	Footer { background: #171a24; }
	Footer FooterKey { background: #171a24; color: #9aa3b8; }
	Footer FooterKey .footer-key--key { background: #171a24; color: #7fd1e0; text-style: bold; }

	.box { border: round #2b3245; border-title-color: #c2a0ff; margin: 1 1; background: transparent; }
	#menu-box { height: auto; padding: 0; }
	.menu { background: transparent; border: none; padding: 0; height: auto; }
	.menu > .option-list--option-highlighted { background: #23405a; }
	.menu:focus > .option-list--option-highlighted { background: #23405a; }
	.danger > .option-list--option-highlighted, .danger:focus > .option-list--option-highlighted {
		background: #4a1f2b;
	}
	.result-panel { height: 1fr; padding: 0 1; }
	#result { max-width: 80; }
	#summary-grid { grid-size: 2; grid-gutter: 0 2; height: auto; }
	.summary-box {
		height: auto; border: round #2b3245; border-title-color: #9aa3b8; padding: 0 1;
		text-wrap: nowrap; text-overflow: ellipsis;
	}

	#list-box { height: 1fr; padding: 0 1; }
	#search-bar { height: 2; border-bottom: solid #2b3245; }
	#search-icon { width: 2; height: 1; }
	#search { width: 1fr; border: none; background: transparent; padding: 0; height: 1; color: #e6ecf5; }
	#search:focus { border: none; }
	#count { width: auto; height: 1; padding: 0 0 0 2; content-align: right middle; }
	#table { height: 1fr; background: transparent; }
	#table > .datatable--header { background: transparent; }
	#table > .datatable--cursor { background: #23405a; text-style: none; }
	#table > .datatable--hover { background: #171a24; }
	#table > .datatable--header-hover { background: transparent; }
	#empty { height: 1fr; content-align: center middle; text-align: center; }

	ModalScreen { background: #0b0d12 50%; }
	EditFindingsScreen, RunnerActionsScreen { align: right top; }
	ConfirmScreen { align: center middle; }
	.pane {
		width: 46; max-width: 50%; min-width: 36; margin: 1 0 0 0; padding: 0 1;
		border: round #47516b; border-title-color: #c2a0ff; background: #11141b;
	}
	.pane-auto { height: auto; max-height: 100%; }
	.pane-body { height: 1fr; }
	.pane-auto .pane-body { height: auto; }
	.pane-target { margin: 1 0 0 0; color: #e6ecf5; }
	.field-label { margin: 1 0 0 0; padding: 0; }
	.pane TextArea { border: round #2b3245; background: transparent; padding: 0 1; margin: 0; }
	.pane Input { padding: 0 1; margin: 0; }
	.pane Select { margin: 0; }
	.pane Select, .pane Input { width: 100%; }
	.pane SelectCurrent { border: none; }
	.pane Input.-textual-compact, .pane Select.-textual-compact > SelectCurrent { background: #1b2030; }
	.pane TextArea:focus { border: round #7fd1e0; }
	.pane Input:focus, .pane Select:focus > SelectCurrent { background: #23405a; }
	.pane TextArea { height: 4; }
	.pane TextArea .text-area--cursor-line { background: transparent; }
	.pane TextArea .text-area--cursor-gutter { background: transparent; }
	.pane .menu { margin: 1 0 0 0; }
	.pane .hint { dock: bottom; margin: 0; padding: 0; height: 2; border-top: solid #2b3245; }
	.pane-auto .hint { dock: none; margin: 1 0 0 0; border-top: none; height: 1; }
	.hint { color: #6b7187; margin: 1 0; }
	.dialog {
		width: 60; max-width: 90%; height: auto; padding: 1 2;
		border: round #47516b; border-title-color: #e6c15a; background: #11141b;
	}
	"""

	def __init__(self, manager, summary):
		super().__init__()
		self.manager = manager
		self.summary = summary
		self.stats = None

	def on_mount(self):
		self.push_screen(MenuScreen())
		self.refresh_stats()

	@work(thread=True, group='stats')
	def refresh_stats(self):
		try:
			stats = self.manager.stats()
		except Exception:  # counts are decoration: never break the app over them
			return
		self.call_from_thread(self._stats_ready, stats)

	def _stats_ready(self, stats):
		self.stats = stats
		if isinstance(self.screen, _Page):
			self.screen.on_screen_resume()
		if isinstance(self.screen, PickerScreen):
			self.screen.show_count()

	def tag_duplicates(self):
		"""Tag duplicates; the result as a styled text."""
		count = self.manager.tag_duplicates()
		return Text.assemble(
			(str(count), f'bold {ACCENT}'),
			(f' {"finding" if count == 1 else "findings"} newly tagged as duplicates.\n\n', TEXT),
			('Duplicates stay in the workspace: reports and queries skip them when runners.remove_duplicates '
			 'is set.', DIM))
