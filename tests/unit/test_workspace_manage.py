"""`secator workspace manage`: every action on the json, sqlite, mongodb (mongomock) and api (mocked
HTTP) drivers, on a synthetic workspace copied to each driver, plus the picker driven headless."""
import asyncio
from unittest import mock

import pytest

pytest.importorskip('mongomock')

from click.testing import CliRunner  # noqa: E402
from rich.text import Text  # noqa: E402

from secator.workspace_manage import WorkspaceManager, editable_fields  # noqa: E402
from tests.unit.test_workspace_migrate import COPY, _MigrateCase  # noqa: E402

URL = 'https://example.com/login'


class _Base(_MigrateCase):
	"""The synthetic workspace copied to the driver under test."""

	def setUp(self):
		super().setUp()
		self.migrate()
		self.manager = WorkspaceManager(self.engine(), self.dst, COPY)

	def by_source(self, docs=None):
		docs = self.engine().search({}, scope_only=True) if docs is None else docs
		return {d['_context']['migrated_from']: d for d in docs}


class _ManageTests:
	"""The actions, run on each driver by the subclasses below."""

	def test_editable_fields(self):
		self.assertEqual(editable_fields('vulnerability'), ['is_false_positive', 'is_acknowledged', 'tags', 'status'])
		self.assertNotIn('status', editable_fields('url'))
		self.assertEqual(editable_fields('ai'), [])

	def test_tag_duplicates(self):
		# untag the copy (the sqlite and mongodb drivers tag duplicates on write)
		self.engine().update({}, {'$set': {'_tagged': False, '_context.workspace_duplicate': False}})
		self.assertEqual(self.manager.tag_duplicates(), 1)
		found = self.by_source()
		pair = [found['u-url'], found['u-dup']]
		self.assertTrue(all(d['_tagged'] for d in pair))
		dup, main = sorted(pair, key=lambda d: not d['_context']['workspace_duplicate'])
		self.assertTrue(dup['_context']['workspace_duplicate'])
		self.assertFalse(main['_context']['workspace_duplicate'])
		self.assertIn(dup['_uuid'], main['_related'])
		self.assertEqual(self.manager.tag_duplicates(), 0)  # idempotent

	def test_tag_duplicates_counts_false_positives(self):
		self.engine().update({}, {'$set': {
			'_tagged': False, '_context.workspace_duplicate': False, 'is_false_positive': True}})
		self.assertEqual(self.manager.tag_duplicates(), 1)

	def test_tag_duplicates_cli(self):
		from secator.cli import cli
		with mock.patch.object(WorkspaceManager, 'tag_duplicates', return_value=3) as tag:
			result = CliRunner().invoke(cli, ['workspace', 'manage', '-w', COPY, '--driver', self.dst, '--action', 'tag-duplicates'])  # noqa: E501
		self.assertEqual(result.exit_code, 0, result.output)
		self.assertIn('Tagged 3 new duplicate', Text.from_ansi(result.output).plain)
		tag.assert_called_once()

	def test_summary_cli(self):
		from secator.cli import cli
		result = CliRunner().invoke(cli, ['workspace', 'manage', '-w', COPY, '--driver', self.dst, '--action', 'summary'])
		self.assertEqual(result.exit_code, 0, result.output)
		output = Text.from_ansi(result.output).plain
		self.assertIn('Workspace summary', output)
		self.assertIn('443', output)

	def test_search_findings(self):
		found = self.by_source(self.manager.search_findings('*login'))
		self.assertIn('u-url', found)
		self.assertNotIn('u-port', found)
		self.assertNotIn('a-prompt', self.by_source(self.manager.search_findings()))  # ai records are not listed
		self.assertEqual(set(self.by_source(self.manager.search_findings('type:port'))), {'u-port'})

	def test_mark_false_positive_and_unmark(self):
		url = self.by_source(self.manager.search_findings('*login'))['u-url']
		self.assertEqual(self.manager.edit_findings([url], {'is_false_positive': True}), (1, 0))
		self.assertNotIn('u-url', self.by_source(self.engine().search({})))  # hidden from normal reads
		url = self.by_source(self.manager.search_findings('*login'))['u-url']  # still listed by the picker
		self.assertTrue(url['is_false_positive'])
		self.manager.edit_findings([url], {'is_false_positive': False})
		self.assertIn('u-url', self.by_source(self.engine().search({})))

	def test_bulk_edit_tags_ack_note(self):
		docs = self.manager.search_findings('type:port') + self.manager.search_findings('type:ip')
		written, notes = self.manager.edit_findings(
			docs, {'is_acknowledged': True}, add_tags=['triaged', 'edge'], note='seen in review')
		self.assertEqual((written, notes), (2, 2))
		found = self.by_source()
		for key in ('u-port', 'u-ip'):
			self.assertTrue(found[key]['is_acknowledged'])
			self.assertEqual(found[key]['tags'], ['triaged', 'edge'])
		self.manager.edit_findings([found['u-port']], remove_tags=['edge'])
		self.assertEqual(self.by_source()['u-port']['tags'], ['triaged'])
		bodies = [n for n in self.engine().list_notes() if n['body'] == 'seen in review']
		self.assertEqual(sorted(n['target_type'] for n in bodies), ['ip', 'port'])
		self.assertIn('192.0.2.20', [n['target_key'].get('ip') for n in bodies])

	def test_search_and_delete_runner(self):
		runners = self.manager.search_runners('nmap')
		self.assertTrue(runners)
		self.assertTrue(all(r['name'] == 'nmap' for r in runners))
		self.assertEqual(self.manager.search_runners('status:FAILURE'), [r for r in self.manager.search_runners() if r.get('status') == 'FAILURE'])  # noqa: E501
		root = next(r for r in runners if self.manager.can_delete(r) and not r.get('has_parent'))
		ok, message = self.manager.delete_runner(root)
		self.assertTrue(ok)
		self.assertRegex(message, 'Deleted|Removed')
		self.assertNotIn('\x1b', message)
		self.assertNotIn('u-ip', self.by_source())
		self.assertIn('u-url', self.by_source())


class ManageLocal(_ManageTests, _Base):
	dst = 'local'

	def test_child_runner_not_deletable(self):
		child = next(r for r in self.manager.search_runners() if r.get('has_parent'))
		self.assertFalse(self.manager.can_delete(child))


class ManageSqlite(_ManageTests, _Base):
	dst = 'sqlite'


class ManageMongodb(_ManageTests, _Base):
	dst = 'mongodb'


class ManageApi(_ManageTests, _Base):
	dst = 'api'

	def setUp(self):
		super().setUp()
		# the fake server deletes a runner and its findings
		fake = self.api

		def call(method, endpoint, data=None):
			path = endpoint.partition('?')[0]
			if method == 'DELETE' and path.startswith('runner/'):
				rtype = endpoint.partition('type=')[2]
				fake.db.findings.delete_many({f'_context.{rtype}_id': path.split('/')[1]})
				return {}
			return fake(method, endpoint, data)
		self._patch(mock.patch('secator.hooks.api._make_request', side_effect=call))


class PickerLocal(_Base):
	"""The picker, driven headless: search filters the list, marking persists."""
	dst = 'local'

	def run_app(self, steps):
		from secator.tui.workspace import WorkspaceManageApp

		async def run():
			app = WorkspaceManageApp(self.manager, summary=lambda: 'summary')
			async with app.run_test() as pilot:
				await steps(app, pilot)
		asyncio.run(run())

	async def open_findings(self, app, pilot):
		await pilot.press('down', 'down', 'enter')  # Edit findings
		await self.settle(app, pilot)
		return app.screen.query_one('#picks')

	@staticmethod
	async def settle(app, pilot):
		await pilot.pause(0.4)  # search debounce
		await app.workers.wait_for_complete()
		await pilot.pause()

	def test_search_filters_then_toggle_fp(self):
		marked = []

		async def steps(app, pilot):
			picks = await self.open_findings(app, pilot)
			self.assertEqual(picks.option_count, 4)  # url, its duplicate, port, ip
			await pilot.press(*'example')
			await self.settle(app, pilot)
			self.assertEqual(picks.option_count, 2)
			await pilot.press('down', 'f')
			await self.settle(app, pilot)
			marked.append(picks.get_option_at_index(picks.highlighted).value)
			self.assertIn('[FP]', str(picks.get_option_at_index(picks.highlighted).prompt))  # FP items stay listed
		self.run_app(steps)
		self.assertEqual([d['_uuid'] for d in self.manager.search_findings() if d.get('is_false_positive')], marked)

	def test_multi_select_and_edit_panel(self):
		async def steps(app, pilot):
			picks = await self.open_findings(app, pilot)
			app.screen.query_one('#search').value = 'type:port,ip'
			await self.settle(app, pilot)
			self.assertEqual(picks.option_count, 2)
			await pilot.press('down', 'space', 'down', 'space', 'enter')
			await pilot.pause()
			panel = app.screen
			self.assertEqual(len(panel.docs), 2)
			panel.query_one('#is_false_positive').value = 'on'
			panel.query_one('#tags').value = '+wontfix'
			panel.query_one('#note').value = 'lab hosts'
			await pilot.press('ctrl+s')
			await self.settle(app, pilot)
		self.run_app(steps)
		found = self.by_source()
		for key in ('u-port', 'u-ip'):
			self.assertTrue(found[key]['is_false_positive'])
			self.assertEqual(found[key]['tags'], ['wontfix'])
		self.assertEqual(sum(n['body'] == 'lab hosts' for n in self.engine().list_notes()), 2)


class PickerSqlite(PickerLocal):
	dst = 'sqlite'
