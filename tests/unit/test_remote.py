"""`--remote` runs nothing locally: the run is created through the configured API (api addon), followed
through it and stopped through it. The HTTP layer is mocked."""
import contextlib
import io
import json
from unittest import mock

import pytest
import requests
from click.testing import CliRunner
from rich.console import Console

from secator import remote
from secator.config import CONFIG
from secator.hooks import api
from secator.template import TemplateLoader

API = 'http://api.test'
WS_ID = 'a' * 24
RUN_ID = 'b' * 24
URL = {'_type': 'url', '_uuid': 'u1', 'url': 'http://example.com', 'status_code': 200, '_source': 'httpx'}
RUNNING = {'status': 'RUNNING', 'done': False}
SUCCESS = {'status': 'SUCCESS', 'done': True}


def _response(status_code, body):
	resp = mock.Mock(status_code=status_code, ok=status_code < 400, text=json.dumps(body))
	resp.json.return_value = body
	if status_code >= 400:
		resp.raise_for_status.side_effect = requests.HTTPError(f'{status_code} Error')
	return resp


class FakeApi:
	"""The API behind both HTTP sessions of the api addon (driver hook and query backend)."""

	def __init__(self, states=(SUCCESS,), items=(), create=(200, {'id': RUN_ID, 'type': 'task', 'celery_id': 'c1'})):
		self.states, self.items, self.create = list(states), list(items), create
		self.calls = []
		self.search_status = 200

	def request(self, method, url, data=None, **kwargs):
		path = url[len(API) + 1:]
		self.calls.append((method, path))
		if (method, path) == ('GET', 'workspaces'):
			return _response(200, [{'_id': WS_ID, 'name': 'ws'}])
		if (method, path) == ('POST', 'runners'):
			self.created = json.loads(data)
			if self.create is KeyboardInterrupt:
				raise KeyboardInterrupt
			return _response(*self.create)
		if (method, path) == ('GET', f'runner/{RUN_ID}?type=task'):
			state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
			if state is None:
				return _response(404, {'detail': 'Task not found'})
			return _response(200, {'_id': RUN_ID, **state})
		if method == 'POST' and path.startswith('findings/_search?'):
			self.query = json.loads(data)
			if self.search_status != 200:
				return _response(self.search_status, {'detail': 'search failed'})
			params = dict(p.split('=') for p in path.split('?')[1].split('&'))
			skip, limit = int(params['skip']), int(params['limit'])
			# Items are stored while the run is not done: none is visible on its first read.
			visible = self.items if self.calls.count(('GET', f'runner/{RUN_ID}?type=task')) > 1 else []
			return _response(200, {'items': visible[skip:skip + limit]})
		if (method, path) == ('GET', f'runner/{RUN_ID}/stop?type=task'):
			return _response(200, {'updated': True})
		return _response(404, {'detail': f'no route {method} {path}'})

	def count(self, method, prefix):
		return len([c for c in self.calls if c[0] == method and c[1].startswith(prefix)])


@pytest.fixture
def run():
	"""Run `--remote` against a fake API; returns (exit code, stdout, console output)."""
	def _run(fake, opts=None, run_opts=None, inputs=('example.com',), name='httpx', sleep=None, key='k', **kwargs):
		out, err = io.StringIO(), io.StringIO()
		api.resolve_workspace.cache_clear()
		patches = [
			mock.patch.dict(CONFIG.addons.api, {'url': API, 'key': key}),
			mock.patch.object(api, 'API_URL', API),
			mock.patch.object(api, 'API_KEY', key),
			mock.patch.object(api._session, 'request', side_effect=fake.request),
			mock.patch('secator.query.api._session.request', side_effect=fake.request),
			mock.patch.object(api, 'console', Console(file=err, width=500, color_system=None)),
			mock.patch.object(remote, 'console', Console(file=err, width=500, color_system=None)),
			mock.patch.object(remote, 'console_stdout', Console(file=out, width=500, color_system=None)),
			mock.patch.object(remote, 'sleep', side_effect=sleep),
			mock.patch('sys.stdout', out),
		]
		with contextlib.ExitStack() as stack:
			for patch in patches:
				stack.enter_context(patch)
			code = remote.run_remote(
				TemplateLoader(input={'name': name, 'type': 'task'}), list(inputs), opts or {}, run_opts or {}, 'ws',
				**kwargs)
		return code, out.getvalue(), err.getvalue()

	return _run


def test_run_is_created_then_followed_to_success(run):
	fake = FakeApi(states=[RUNNING, RUNNING, SUCCESS], items=[URL])
	code, out, err = run(fake, run_opts={'rate_limit': 5})
	assert code == 0
	# The API is asked to execute the run: no driver declared, only the passed options travel.
	assert fake.created['execute_on'] == 'workers'
	assert fake.created['context'] == {'workspace_id': WS_ID, 'workspace_name': 'ws', 'drivers': []}
	assert fake.created['targets'] == ['example.com']
	assert fake.created['run_opts'] == {'rate_limit': 5}
	assert (fake.created['config']['name'], fake.created['config']['type']) == ('httpx', 'task')
	# Followed through the API: the run's items are read by its id and printed once.
	assert fake.query['_context.task_id'] == RUN_ID
	assert out.split().count(URL['url']) == 1 and URL['url'] not in err.split()
	assert 'runs remotely' in err and 'may consume remote quota' in err
	assert 'finished with status SUCCESS' in err
	assert fake.count('GET', f'runner/{RUN_ID}/stop') == 0


def test_items_are_printed_as_json_lines(run):
	code, out, err = run(FakeApi(states=[RUNNING, SUCCESS], items=[URL]), opts={'print_json': True})
	assert code == 0
	assert [json.loads(line) for line in out.splitlines()] == [URL]


def test_every_page_of_items_is_read(run):
	items = [{**URL, '_uuid': f'u{i}', 'url': f'http://example.com/{i}'} for i in range(250)]
	code, out, err = run(FakeApi(states=[RUNNING, RUNNING, SUCCESS], items=items), opts={'print_raw': True})
	assert code == 0
	assert out.splitlines() == [item['url'] for item in items]
	assert 'returned 250 items' in err


def test_items_hidden_by_print_options_are_not_printed(run):
	stat = {'_type': 'stat', '_uuid': 's1', 'name': 'httpx', 'pid': 1, 'cpu': 1, 'memory': 1}
	code, out, err = run(FakeApi(states=[RUNNING, SUCCESS], items=[stat, URL]), opts={'print_stat': False})
	assert code == 0
	assert URL['url'] in out.split() and 'pid' not in out


def test_run_ends_on_a_final_status(run):
	code, out, err = run(FakeApi(states=[RUNNING, {'status': 'REVOKED', 'done': False}]))
	assert code == 1
	assert 'finished with status REVOKED' in err


def test_failed_read_of_the_final_items_is_not_a_success(run):
	fake = FakeApi(states=[SUCCESS], items=[URL])
	fake.search_status = 500
	code, out, err = run(fake)
	assert code == 1
	assert 'no longer followed' in err and 'may still be running' in err


def test_markup_sent_by_the_api_is_printed_literally(run):
	failure = {'status': 'FAILURE', 'done': True, 'errors': [{'message': 'boom [/x] [bold red]'}]}
	title = {**URL, 'title': 'page [/oops]'}
	code, out, err = run(FakeApi(states=[RUNNING, failure], items=[title]))
	assert code == 1
	assert 'boom [/x] [bold red]' in err
	assert URL['url'] in out.split()
	code, out, err = run(FakeApi(create=(400, {'detail': 'bad [/target]'})))
	assert code == 1 and 'bad [/target]' in err


def test_failed_run_exits_non_zero(run):
	failure = {'status': 'FAILURE', 'done': True, 'errors': [{'message': 'httpx crashed'}]}
	code, out, err = run(FakeApi(states=[RUNNING, failure]))
	assert code == 1
	assert 'httpx crashed' in err and 'finished with status FAILURE' in err


def test_detach_prints_the_run_id_and_returns(run):
	fake = FakeApi(states=[RUNNING])
	code, out, err = run(fake, detach=True)
	assert code == 0
	assert out.strip() == RUN_ID
	assert fake.count('GET', 'runner/') == 0


def test_interrupt_asks_the_api_to_stop_the_run(run):
	fake = FakeApi(states=[RUNNING])
	code, out, err = run(fake, sleep=KeyboardInterrupt)
	assert code == remote.EXIT_INTERRUPTED
	assert fake.calls[-1] == ('GET', f'runner/{RUN_ID}/stop?type=task')


def test_interrupt_while_creating_the_run_is_reported(run):
	fake = FakeApi(create=KeyboardInterrupt)
	code, out, err = run(fake)
	assert code == remote.EXIT_INTERRUPTED
	assert 'may have been created' in err
	assert fake.count('GET', 'runner/') == 0


def test_api_refusal_is_reported(run):
	fake = FakeApi(create=(400, {'detail': {'name': 'Some targets are invalid', 'invalid_targets': ['x (email)']}}))
	code, out, err = run(fake)
	assert code == 1
	assert 'Remote run not created' in err and 'Some targets are invalid' in err
	assert fake.count('GET', 'runner/') == 0


def test_run_the_api_did_not_start_is_reported(run):
	fake = FakeApi(create=(200, {'id': RUN_ID, 'type': 'task', 'celery_id': None}))
	code, out, err = run(fake)
	assert code == 1
	assert 'Remote run not started' in err
	assert fake.count('GET', 'runner/') == 0


def test_unreadable_run_is_given_up(run):
	fake = FakeApi(states=[None])
	code, out, err = run(fake)
	assert code == 1
	assert 'cannot be read' in err
	assert fake.count('GET', f'runner/{RUN_ID}?') == remote.MAX_READ_FAILURES


@pytest.mark.parametrize('case', ['option', 'target', 'output', 'fmt', 'sync', 'dry_run', 'ai'])
def test_what_cannot_travel_is_refused(run, tmp_path, case):
	local = tmp_path / 'local.txt'
	local.write_text('admin\n')
	kwargs = {
		'option': {'run_opts': {'wordlist': str(local)}},
		'target': {'inputs': [str(tmp_path)]},
		'output': {'opts': {'output': 'json'}},
		'fmt': {'opts': {'print_format': '{url}'}},
		'sync': {'opts': {'sync': True}},
		'dry_run': {'opts': {'dry_run': True}},
		'ai': {'name': 'ai'},
	}[case]
	fake = FakeApi()
	code, out, err = run(fake, **kwargs)
	assert code == 1
	assert '--remote' in err
	if case in ('option', 'target'):
		assert tmp_path.name in err.replace('\n', '')
	assert fake.calls == []


def test_option_values_that_are_not_strings_are_never_paths(run, tmp_path, monkeypatch):
	(tmp_path / '5').write_text('')
	(tmp_path / 'True').write_text('')
	monkeypatch.chdir(tmp_path)
	fake = FakeApi()
	code, out, err = run(fake, run_opts={'rate_limit': 5, 'follow_redirect': True})
	assert code == 0
	assert fake.created['run_opts'] == {'rate_limit': 5, 'follow_redirect': True}


def test_api_addon_must_be_configured(run):
	fake = FakeApi()
	code, out, err = run(fake, key='')
	assert code == 1
	assert 'addons.api.key' in err
	assert fake.calls == []


# --- CLI wiring ---------------------------------------------------------------

def _cli(*args):
	from secator.cli import cli
	with mock.patch('secator.remote.run_remote', return_value=0) as run_remote:
		result = CliRunner().invoke(cli, ['x', 'httpx', 'example.com', *args])
	return result, run_remote


def test_cli_sends_only_the_options_passed_on_the_command_line():
	result, run_remote = _cli('--remote', '-ws', 'ws', '--rate-limit', '5', '-pf', 'aggressive, passive', '-json')
	assert result.exit_code == 0, result.output
	config, inputs, opts, run_opts, workspace = run_remote.call_args.args
	assert (config.name, inputs, workspace) == ('httpx', 'example.com', 'ws')
	assert run_opts == {'rate_limit': 5, 'profiles': ['aggressive', 'passive']}
	assert opts['print_json'] is True
	assert run_remote.call_args.kwargs == {'detach': False}


def test_cli_remote_and_sync_are_mutually_exclusive():
	from secator.cli import cli
	with mock.patch('secator.hooks.api._session.request') as request, mock.patch.dict(CONFIG.addons.api, {'key': 'k'}):
		result = CliRunner().invoke(cli, ['x', 'httpx', 'example.com', '--remote', '--sync'])
	assert result.exit_code == 1
	request.assert_not_called()


def test_cli_detach_needs_remote():
	result, run_remote = _cli('--detach')
	assert result.exit_code == 1
	run_remote.assert_not_called()
