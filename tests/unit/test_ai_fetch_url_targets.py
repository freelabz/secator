"""fetch_url under the permission engine: deny rules and the scope apply to the URL and to every redirect."""
import copy
import json
import types
from unittest import mock

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

if ADDONS_ENABLED['ai']:
	from secator.ai.guardrails import PermissionEngine
	from secator.ai.interactivity import Frontend
	from secator.ai.tools.base import ActionContext
	from secator.ai.tools.pipeline import execute
	from secator.config import CONFIG, AiAddon
	from secator.output_types import Ai, Error


class Response:
	"""What ``requests.Session.get`` returns: a page, or a redirect to ``location``."""
	encoding = 'utf-8'

	def __init__(self, url, location=None):
		self.url, self.is_redirect, self.status_code = url, bool(location), 302 if location else 200
		self.headers = {'location': location} if location else {'Content-Type': 'text/html'}
		self.raw = mock.Mock(**{'read.return_value': b'<title>Doc</title><p>hello</p>'})

	def close(self):
		pass


def fetch(url, redirect_to=None, deny=(), **ctx_args):
	"""One fetch_url call through the pipeline: (outcome, items, URLs requested)."""
	permissions = copy.deepcopy(AiAddon.model_fields['permissions'].default)
	permissions['deny'] = permissions.get('deny', []) + list(deny)
	scope = {key: ctx_args.pop(key) for key in ('in_scope', 'out_of_scope') if key in ctx_args}
	engine = PermissionEngine(permissions, targets=['in.test'], workspace='/srv/ws', **scope)
	ctx = ActionContext(targets=['in.test'], model='m', results=[], permission_engine=engine, backend=Frontend(),
	                    tools={'fetch_url'}, **ctx_args)
	requested = []

	def get(session, hop, **kwargs):
		requested.append(hop)
		return Response(hop, redirect_to if hop == url else None)

	function = types.SimpleNamespace(name='fetch_url', arguments=json.dumps({'url': url}))
	call = types.SimpleNamespace(id='c1', function=function)
	items, batch = [], execute([call], ctx)
	with mock.patch.dict(CONFIG.addons.ai, {'fetch_url_ssrf_protection': False, 'web_proxy_url': ''}), \
		mock.patch('requests.Session.get', get), mock.patch('secator.rich.display_denial'):
		while True:
			try:
				items.append(next(batch))
			except StopIteration as done:
				return done.value, items, requested


def test_url_no_rule_names_is_fetched_without_a_prompt():
	outcome, items, requested = fetch('https://docs.test/page')
	assert requested == ['https://docs.test/page'] and outcome.results[0].kind == 'ok'
	assert any(isinstance(i, Ai) and i.ai_type == 'fetch_url' for i in items)


def test_denied_host_is_refused_before_any_request():
	outcome, items, requested = fetch('http://meta.test/latest', deny=['target(meta.test)'])
	assert requested == [] and outcome.ran == [] and outcome.results[0].kind == 'denied'
	assert json.loads(outcome.results[0].content) == {
		'error': 'Action denied by guardrails: Denied by rule: target(meta.test)'}


def test_out_of_scope_host_is_refused():
	outcome, _, requested = fetch('http://out.test/x', in_scope=['in.test'], out_of_scope=['out.test'])
	assert requested == [] and 'not in the allowed scope (reason: out_of_scope)' in outcome.results[0].content


def test_scope_hard_deny_refuses_what_is_not_in_scope():
	with mock.patch.dict(CONFIG.security.__dict__, {'scope_hard_deny': True}):
		denied, _, _ = fetch('https://docs.test/page', in_scope=['in.test'])
		allowed, _, requested = fetch('http://in.test/page', in_scope=['in.test'])
	assert denied.ran == [] and 'reason: out_of_scope' in denied.results[0].content
	assert requested == ['http://in.test/page'] and allowed.results[0].kind == 'ok'


def test_redirect_to_a_denied_host_is_not_followed():
	outcome, items, requested = fetch(
		'https://docs.test/go', redirect_to='http://meta.test/latest', deny=['target(meta.test)'])
	assert requested == ['https://docs.test/go']
	[error] = [i for i in items if isinstance(i, Error)]
	assert 'meta.test' in error.message and 'Denied by rule: target(meta.test)' in error.message
	body = outcome.results[0].content.removeprefix('<workspace_data>').removesuffix('</workspace_data>')
	assert json.loads(body)['status'] == 'error'


@pytest.mark.parametrize('fault', [ValueError('bad'), OSError('no answer')])
def test_a_target_the_engine_cannot_check_is_refused(fault):
	outcome, _, requested = fetch('https://docs.test/page')
	assert outcome.results[0].kind == 'ok'
	with mock.patch.object(PermissionEngine, 'check_value', side_effect=fault):
		outcome, _, requested = fetch('https://docs.test/page')
	assert requested == [] and 'target check error (fail-closed)' in outcome.results[0].content


def test_bypassed_engine_checks_nothing():
	outcome, _, requested = fetch('http://meta.test/latest', deny=['target(meta.test)'], dangerous=True)
	assert requested == ['http://meta.test/latest'] and outcome.results[0].kind == 'ok'


@pytest.mark.parametrize('name,args', [
	('run_shell', {'command': 'nmap -sV in.test'}),
	('run_shell', {'command': 'sudo nmap in.test'}),
	('run_task', {'name': 'nmap', 'targets': ['in.test']}),
])
def test_disabled_task_refused_even_when_checks_are_bypassed(name, args):
	from secator.ai.tools.base import Call
	from secator.ai.tools.permissions import disabled_denial
	ctx = ActionContext(targets=['in.test'], model='m', results=[], backend=Frontend(), dangerous=True)
	call = Call(name, args, id='c1')
	assert disabled_denial(call, ctx) is None
	with mock.patch.dict('secator.config.CONFIG.tasks', {'disabled': ['nmap']}):
		denial = disabled_denial(call, ctx)
		assert 'Disabled task: nmap' in (denial or '')
		assert disabled_denial(Call('run_shell', {'command': 'curl in.test'}, id='c2'), ctx) is None
