"""Tests for the AI `create_report` tool + the api backend report write.

The report store lives on the api driver's remote backend, so the tool is offered only to a
run whose drivers list `api`, asks the user before writing, and posts the report (with the
matching workspace findings embedded per type) through the api query backend.
"""

import unittest
from unittest import mock
from unittest.mock import MagicMock

from secator.definitions import ADDONS_ENABLED
from secator.query.api import ApiBackend
from secator.query._base import QueryBackendError

if ADDONS_ENABLED['ai']:
	from secator.ai.actions import ActionContext, dispatch_action
	from secator.ai.tools import build_tool_schemas, tool_call_to_action
	from secator.ai.interactivity import AutoBackend, CLIBackend
	from secator.output_types import Ai, Error, Warning

WS = '0123456789abcdef01234567'


def _names(mode, **kwargs):
	return {s['function']['name'] for s in build_tool_schemas(mode, **kwargs)}


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestCreateReportExposure(unittest.TestCase):

	def test_not_offered_without_api_driver(self):
		for drivers in (None, [], ['mongodb'], ['json']):
			for mode in ('scan', 'chat', 'exploit', 'research'):
				with self.subTest(mode=mode, drivers=drivers):
					self.assertNotIn('create_report', _names(mode, drivers=drivers))

	def test_offered_with_api_driver(self):
		for mode in ('scan', 'chat', 'exploit', 'research'):
			with self.subTest(mode=mode):
				self.assertIn('create_report', _names(mode, drivers=['api']))
		for mode in ('monitor', 'contribute'):
			with self.subTest(mode=mode):
				self.assertNotIn('create_report', _names(mode, drivers=['api']))

	def test_follows_the_resolved_query_backend(self):
		# A local store listed with the api driver is the run's query backend: no report store.
		self.assertNotIn('create_report', _names('scan', drivers=['mongodb', 'api']))
		self.assertIn('create_report', _names('scan', drivers=['api', 'gcs']))

	def test_not_offered_without_a_user_to_approve(self):
		self.assertNotIn('create_report', _names('scan', drivers=['api'], backend=AutoBackend()))
		self.assertIn('create_report', _names('scan', drivers=['api'], backend=CLIBackend()))

	def test_tool_call_maps_to_action(self):
		self.assertEqual(tool_call_to_action('create_report', {'name': 'r'})['action'], 'create_report')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestCreateReportTool(unittest.TestCase):

	def _ctx(self, backend_name='api', answer='allow', dangerous=False):
		engine = MagicMock()
		engine.count.return_value = 2
		engine.backend.name = backend_name
		engine.backend.create_report.return_value = {
			'_id': 'r1', 'url': 'https://example.com/report/r1', 'counts': {'vulnerabilities': 2}, 'truncated': False,
			'skipped': 0}
		ui = MagicMock()
		ui.ask_user.return_value = {'answer': answer} if answer else None
		ctx = ActionContext(targets=[], model='m', context={'workspace_id': WS, 'drivers': ['api']},
		                    backend=ui, dangerous=dangerous)
		ctx._query_engine = engine
		return ctx, engine.backend, ui

	def _run(self, ctx, **args):
		return list(dispatch_action({'action': 'create_report', 'name': 'Acme pentest',
		                             'executive_summary': 'Two critical issues.', **args}, ctx))

	def test_creates_report_after_approval(self):
		ctx, backend, ui = self._ctx()
		out = self._run(ctx, report_type='web_application', language='fr', company_name='Acme')
		ui.ask_user.assert_called_once()
		self.assertEqual(ui.ask_user.call_args.kwargs['permission_type'], 'create_report')
		self.assertIn('Two critical issues.', ui.ask_user.call_args.kwargs['command'])
		report, query = backend.create_report.call_args.args
		self.assertEqual(report, {'name': 'Acme pentest', 'executiveSummary': 'Two critical issues.',
		                          'companyName': 'Acme', 'type': 'web_application', 'language': 'fr'})
		self.assertEqual(query['_type'], 'vulnerability')
		result = [o for o in out if isinstance(o, dict)][0]
		self.assertEqual(result['report_id'], 'r1')
		self.assertEqual(result['url'], 'https://example.com/report/r1')
		self.assertTrue(result['_context']['ai_query_result'])
		ai = [o for o in out if isinstance(o, Ai)][0]
		self.assertEqual(ai.ai_type, 'create_report')
		self.assertIn('https://example.com/report/r1', ai.content)

	def test_defaults_and_unknown_values(self):
		ctx, backend, _ = self._ctx()
		self._run(ctx, report_type='bogus', language='de')
		report, _ = backend.create_report.call_args.args
		self.assertEqual((report['type'], report['language']), ('external_pentest', 'en'))

	def test_finding_uuids_select_exact_findings(self):
		ctx, backend, _ = self._ctx()
		self._run(ctx, finding_uuids=['u1', ' ', 'u2'])
		_, query = backend.create_report.call_args.args
		self.assertEqual(query, {'_uuid': {'$in': ['u1', 'u2']}})

	def test_finding_uuids_as_a_plain_string(self):
		ctx, backend, _ = self._ctx()
		self._run(ctx, finding_uuids='u1')
		self.assertEqual(backend.create_report.call_args.args[1], {'_uuid': {'$in': ['u1']}})

	def test_finding_uuids_of_a_wrong_type(self):
		for bad in ({'u1': 1}, {}, 0, False):
			with self.subTest(finding_uuids=bad):
				ctx, backend, _ = self._ctx()
				out = self._run(ctx, finding_uuids=bad)
				backend.create_report.assert_not_called()
				self.assertTrue(any(isinstance(o, Error) for o in out))

	def test_requires_executive_summary(self):
		ctx, backend, _ = self._ctx()
		out = self._run(ctx, executive_summary=' ')
		backend.create_report.assert_not_called()
		self.assertTrue(any(isinstance(o, Error) for o in out))

	def test_dry_run_writes_nothing(self):
		for dangerous in (False, True):
			with self.subTest(dangerous=dangerous):
				ctx, backend, ui = self._ctx(dangerous=dangerous)
				ctx.dry_run = True
				out = self._run(ctx)
				ui.ask_user.assert_not_called()
				backend.create_report.assert_not_called()
				self.assertIn('[DRY RUN]', out[-1].message)

	def test_nothing_matched_asks_nothing(self):
		ctx, backend, ui = self._ctx()
		ctx._query_engine.count.return_value = 0
		out = self._run(ctx, finding_uuids=['stale'])
		ui.ask_user.assert_not_called()
		backend.create_report.assert_not_called()
		self.assertIn('no matching finding', [o for o in out if isinstance(o, Error)][0].message)

	def test_placeholders_are_decrypted_before_the_write(self):
		ctx, backend, _ = self._ctx()
		ctx.encryptor = MagicMock()
		ctx.encryptor.decrypt.side_effect = lambda v: v.replace('[HOST_1]', 'app.example.com')
		self._run(ctx, executive_summary='SQL injection on [HOST_1].')
		self.assertEqual(backend.create_report.call_args.args[0]['executiveSummary'], 'SQL injection on app.example.com.')

	def test_skipped_findings_are_reported(self):
		ctx, backend, _ = self._ctx()
		backend.create_report.return_value['skipped'] = 3
		out = self._run(ctx)
		self.assertIn('3 finding(s)', [o for o in out if isinstance(o, dict)][0]['message'])

	def test_denied_creates_nothing(self):
		for answer in ('deny', None):
			with self.subTest(answer=answer):
				ctx, backend, _ = self._ctx(answer=answer)
				out = self._run(ctx)
				backend.create_report.assert_not_called()
				self.assertTrue(any(isinstance(o, Warning) for o in out))

	def test_dangerous_skips_the_prompt(self):
		ctx, backend, ui = self._ctx(answer=None, dangerous=True)
		self._run(ctx)
		ui.ask_user.assert_not_called()
		backend.create_report.assert_called_once()

	def test_requires_api_backend(self):
		ctx, backend, ui = self._ctx(backend_name='mongodb')
		out = self._run(ctx)
		ui.ask_user.assert_not_called()
		backend.create_report.assert_not_called()
		self.assertIn('api driver', [o for o in out if isinstance(o, Error)][0].message)

	def test_requires_name(self):
		ctx, backend, _ = self._ctx()
		out = list(dispatch_action({'action': 'create_report', 'name': ' '}, ctx))
		backend.create_report.assert_not_called()
		self.assertTrue(any(isinstance(o, Error) for o in out))

	def test_backend_error_is_reported(self):
		ctx, backend, _ = self._ctx()
		backend.create_report.side_effect = RuntimeError('HTTP 403')
		out = self._run(ctx)
		self.assertIn('HTTP 403', [o for o in out if isinstance(o, Error)][0].message)

	def test_cli_prompt_is_a_plain_yes_no(self):
		menu = MagicMock()
		menu.return_value.show.return_value = (0, None)
		with mock.patch('secator.rich.InteractiveMenu', menu):
			res = CLIBackend().ask_user('Create report?', ['allow', 'deny'], 's', prompt_type='permission',
			                            permission_type='create_report', value='r', engine=MagicMock())
		self.assertEqual(res, {'answer': 'allow'})
		self.assertEqual([c['label'] for c in menu.call_args.args[1]], ['Create it', 'Deny'])


class TestApiBackendCreateReport(unittest.TestCase):

	DOCS = [
		{'_id': 'f1', '_type': 'vulnerability', 'name': 'CVE-1'},
		{'_id': 'f2', '_type': 'target', 'name': 'host.example.com'},
		{'_id': 'f3', '_type': 'vulnerability', 'name': 'CVE-2'},
		{'_type': 'port'},  # no remote id: skipped
		{'_id': 'f4', '_type': 'exploit'},  # no report section: skipped
		{'_id': 'f5', '_type': 'vulnerability', '_context': {'workspace_duplicate': True}},  # left out
	]

	def _backend(self, docs=None, created=None, page_size=1000):
		backend = ApiBackend(workspace_id=WS)
		backend.api_url = 'https://example.com/api'
		calls = []

		def request(method, endpoint, data=None):
			calls.append((method, endpoint, data))
			if endpoint.startswith(backend.search_endpoint):
				offset = int(endpoint.split('skip=')[1].split('&')[0])
				return {'items': list(self.DOCS if docs is None else docs)[offset:offset + page_size]}
			return {'created': True, '_id': 'r1'} if created is None else created

		backend._make_request = request
		return backend, calls

	def test_posts_findings_grouped_by_section(self):
		backend, calls = self._backend()
		with mock.patch('secator.query.api.CONFIG.addons.api.report_url', ''):
			res = backend.create_report({'name': 'r', 'type': 'external_pentest'}, {'_type': 'vulnerability'})
		search, _, post = calls  # the 2nd search page is empty
		self.assertEqual(search[2]['_context.workspace_id'], WS)
		self.assertEqual(search[2]['is_false_positive'], {'$ne': True})
		self.assertEqual(post[:2], ('POST', 'reports'))
		payload = post[2]
		self.assertEqual(payload['workspace_id'], WS)
		self.assertEqual([d['_id'] for d in payload['vulnerabilities']], ['f1', 'f3'])
		self.assertEqual([d['_id'] for d in payload['hosts']], ['f2'])
		self.assertNotIn('ports', payload)
		self.assertEqual(res, {'_id': 'r1', 'url': 'https://example.com/report/r1',
		                       'counts': {'vulnerabilities': 2, 'hosts': 1}, 'truncated': False, 'skipped': 2})

	def test_pages_through_short_pages(self):
		backend, calls = self._backend(page_size=2)
		res = backend.create_report({'name': 'r'}, {})
		self.assertEqual(res['counts'], {'vulnerabilities': 2, 'hosts': 1})
		self.assertEqual(len([c for c in calls if c[0] == 'POST' and c[1] == 'reports']), 1)

	def test_nothing_to_embed_raises_before_posting(self):
		backend, calls = self._backend(docs=[{'_id': 'f4', '_type': 'exploit'}])
		with self.assertRaises(QueryBackendError):
			backend.create_report({'name': 'r'}, {})
		self.assertFalse([c for c in calls if c[1] == 'reports'])

	def test_workspace_scope_cannot_be_overridden(self):
		backend, calls = self._backend()
		backend.create_report({'name': 'r'}, {'_context.workspace_id': 'other'})
		self.assertEqual(calls[0][2]['_context.workspace_id'], WS)

	def test_report_url(self):
		cases = [
			('https://example.com/api/', '', 'https://example.com/report/r1'),
			('http://localhost:8081', '', ''),
			('http://localhost:8081', 'http://localhost:8080/report/{report_id}', 'http://localhost:8080/report/r1'),
		]
		for api_url, template, expected in cases:
			with self.subTest(api_url=api_url, template=template), \
					mock.patch('secator.query.api.CONFIG.addons.api.report_url', template):
				backend, _ = self._backend()
				backend.api_url = api_url
				self.assertEqual(backend.create_report({'name': 'r'}, {})['url'], expected)

	def test_truncated_at_limit(self):
		backend, calls = self._backend()
		res = backend.create_report({'name': 'r'}, {}, limit=2)
		self.assertTrue(res['truncated'])
		self.assertIn('limit=3', calls[0][1])
		self.assertEqual(len([c for c in calls if c[1].startswith(backend.search_endpoint)]), 1)
		self.assertEqual(sum(res['counts'].values()), 2)

	def test_missing_report_id_raises(self):
		backend, _ = self._backend(created={'created': True})
		with self.assertRaises(QueryBackendError):
			backend.create_report({'name': 'r'}, {})


if __name__ == '__main__':
	unittest.main()
