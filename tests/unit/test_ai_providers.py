"""Named model providers: `<provider>/<model>` resolution, per-call auth (key / OAuth2), switching, migration."""
import json
import os
import stat
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from secator.ai import endpoint, llm, providers
from secator.ai.agent import State
from secator.ai.providers import migrate_legacy_config, resolve_model, split_ref
from secator.config import CONFIG, Config
from secator.definitions import ADDONS_ENABLED
from tests.unit.test_ai_agent import Script, make_run, started, step

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

GW = 'https://gw.example.com/v1'
TOKEN_URL = 'https://auth.example.com/oauth2/token'
LEGACY = dict.fromkeys(providers.LEGACY_KEYS, '')
TWO = {
	'tok': {'type': 'anthropic', 'auth': 'token', 'api_key': 'sk-test-token-1', 'default_model': 'claude-x'},
	'oa': {'type': 'openai', 'api_base': GW, 'auth': 'oauth2', 'oauth2_endpoint': TOKEN_URL,
	       'oauth2_client_id': 'client-1', 'oauth2_client_secret': 'client-secret-1'},
}


def ai_config(providers=None, default_provider='', **legacy):
	"""``addons.ai`` patched with these providers and legacy keys (restored on exit)."""
	return patch.dict(CONFIG.addons.ai, {
		**LEGACY, **legacy, 'providers': providers or {}, 'default_provider': default_provider})


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
	monkeypatch.setattr(endpoint, '_oauth2_tokens', endpoint.OAuth2TokenCache())
	monkeypatch.setattr(providers, '_warned', set())


def _token(token, expires_in=300):
	r = MagicMock(status_code=200)
	r.json.return_value = {'access_token': token, 'expires_in': expires_in}
	return r


def _llm_resp():
	msg = SimpleNamespace(content='ok', tool_calls=None)
	usage = SimpleNamespace(total_tokens=2, prompt_tokens=1, completion_tokens=1)
	return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason='stop')], usage=usage)


@pytest.fixture
def api():
	"""The model endpoints and the token URL, mocked: no network."""
	with patch('litellm.completion', return_value=_llm_resp()) as completion, patch('requests.post') as post:
		yield SimpleNamespace(completion=completion, post=post)


def call(ref, **kwargs):
	return llm.call_llm([{'role': 'user', 'content': 'hi'}], ref, wait=lambda seconds: None, **kwargs)


class TestResolve:

	@pytest.mark.parametrize('ref, default, expected', [
		('tok/claude-x', '', ('tok', 'claude-x')),                                   # explicit provider
		('oa/openai/claude-opus-5-5', '', ('oa', 'openai/claude-opus-5-5')),          # slashes in the model
		('nope/llama3', 'tok', ('tok', 'nope/llama3')),                               # unknown prefix: default, whole
		('claude-x', 'tok', ('tok', 'claude-x')),                                     # bare model: default provider
		('claude-x', '', ('', 'claude-x')),                                           # no default: addons.ai settings
		('default/openai/m', 'tok', ('', 'openai/m')),                                # the settings, by name
		('claude-x', 'gone', ('', 'claude-x')),                                       # default not configured
	])
	def test_split(self, ref, default, expected):
		with ai_config(TWO, default):
			assert split_ref(ref) == expected

	def test_configured_provider_wins_over_a_litellm_route_of_its_name(self):
		with ai_config({'openai': {'type': 'openai', 'api_base': GW, 'auth': 'none'}}, 'tok'):
			target = resolve_model('openai/gpt-x')
		assert (target.provider, target.model, target.api_base) == ('openai', 'openai/gpt-x', GW)

	def test_old_config_shape_is_served_by_the_addons_ai_settings(self):
		with ai_config(api_key='sk-legacy-key-000', api_base=GW):
			target = resolve_model('openai/qwen', GW, 'sk-legacy-key-000')
		assert (target.provider, target.model, target.api_base) == ('', 'openai/qwen', GW)
		assert target.api_key == 'sk-legacy-key-000'

	def test_provider_credentials_never_the_runs(self):
		with ai_config(TWO):
			target = resolve_model('tok/claude-x', 'https://other.example.com/v1', 'sk-run-key')
		assert (target.model, target.api_base, target.api_key) == ('anthropic/claude-x', None, 'sk-test-token-1')

	def test_key_from_env_var_and_missing_key_hint(self, monkeypatch):
		entry = {'k': {'type': 'mistral', 'api_key_env': 'TEST_PROVIDER_KEY'}}
		monkeypatch.setenv('TEST_PROVIDER_KEY', 'sk-from-env-123')
		with ai_config(entry):
			assert resolve_model('k/m').api_key == 'sk-from-env-123'
			monkeypatch.delenv('TEST_PROVIDER_KEY')
			assert 'export TEST_PROVIDER_KEY' in resolve_model('k/m').problem

	def test_oauth2_provider_without_its_client_is_not_logged_in(self):
		with ai_config({'oa': {**TWO['oa'], 'oauth2_client_secret': ''}}):
			problem = resolve_model('oa/m').problem
			status = providers.configured_providers()['oa']['status']
		assert 'sign oa in again from `secator ai --setup`' in problem and status == 'not logged in'

	def test_plain_http_to_a_remote_host_is_refused(self):
		with ai_config({'p': {'type': 'openai', 'api_base': 'http://llm.example.com/v1', 'api_key': 'k'}}):
			target = resolve_model('p/m')
		assert target.api_key is None and 'https' in target.problem

	def test_no_auth_provider_never_gets_an_ambient_key(self, monkeypatch):
		monkeypatch.setenv('OPENAI_API_KEY', 'sk-ambient-0')
		with ai_config({'local': {'type': 'openai', 'api_base': 'http://localhost:8000/v1', 'auth': 'none'}}):
			target = resolve_model('local/m')
		assert (target.api_key, target.problem) == (providers.NO_AUTH_KEY, '')

	def test_oauth2_provider_needs_an_api_base_and_an_https_token_url(self):
		with ai_config({'oa': {**TWO['oa'], 'api_base': ''}}):
			assert 'no api_base' in resolve_model('oa/m').problem
		with ai_config({'oa': {**TWO['oa'], 'oauth2_endpoint': 'http://auth.example.com/token'}}):
			assert 'https' in resolve_model('oa/m').problem

	def test_keyless_ollama_provider_is_ready(self, monkeypatch):
		monkeypatch.delenv('OLLAMA_API_BASE', raising=False)
		with ai_config({'local': {'type': 'ollama', 'auth': 'token'}}):
			assert resolve_model('local/llama3').problem == ''

	def test_secrets_stay_out_of_the_repr(self):
		with ai_config(TWO):
			text = repr(resolve_model('oa/m')) + repr(resolve_model('tok/m'))
		assert 'client-secret-1' not in text and 'sk-test-token-1' not in text


class TestCalls:

	def test_token_and_oauth2_providers_side_by_side(self, api):
		api.post.return_value = _token('tok-oauth-1')
		with ai_config(TWO, 'tok'):
			first, second = call('claude-x'), call('oa/gpt-x')
		calls = [c.kwargs for c in api.completion.call_args_list]
		assert [(c['model'], c['api_base'], c.get('api_key')) for c in calls] == [
			('anthropic/claude-x', None, 'sk-test-token-1'), ('openai/gpt-x', GW, 'tok-oauth-1')]
		assert (first.model, first.usage['provider'], first.usage['provider_model']) == (
			'claude-x', 'tok', 'anthropic/claude-x')
		assert (second.model, second.usage['provider'], second.usage['provider_model']) == (
			'oa/gpt-x', 'oa', 'openai/gpt-x')

	def test_the_token_providers_key_reaches_litellm(self, api):
		seen = []
		import litellm
		api.completion.side_effect = lambda **kw: seen.append((kw.get('api_key'), litellm.api_key)) or _llm_resp()
		with ai_config(TWO):
			call('tok/claude-x')
		assert seen == [('sk-test-token-1', None)]  # with the call, never process-wide

	def test_oauth2_token_refreshed_on_expiry(self, api, monkeypatch):
		clock = [1000.0]
		monkeypatch.setattr('time.monotonic', lambda: clock[0])
		api.post.side_effect = [_token('tok-1', 60), _token('tok-2', 60)]
		with ai_config(TWO):
			call('oa/m')
			call('oa/m')
			clock[0] += 61
			call('oa/m')
		assert [c.kwargs['api_key'] for c in api.completion.call_args_list] == ['tok-1', 'tok-1', 'tok-2']

	def test_refresh_failure_is_an_auth_reply_with_the_login_hint(self, api):
		api.post.return_value = MagicMock(status_code=401)
		with ai_config(TWO):
			reply = call('oa/m')
		assert reply.stop == 'auth' and 'sign oa in again from `secator ai --setup`' in reply.error
		assert 'client-secret-1' not in reply.error
		api.completion.assert_not_called()

	def test_not_logged_in_provider_never_calls_the_model(self, api):
		with ai_config({'oa': {**TWO['oa'], 'oauth2_client_id': ''}}):
			reply = call('oa/m')
		assert reply.stop == 'auth' and 'sign oa in again' in reply.error
		api.post.assert_not_called()
		api.completion.assert_not_called()


class TestSwitch:

	def test_switch_mid_session_to_a_model_of_another_provider(self, api, tmp_path):
		"""A /model switch reaches the next call: same conversation, the other provider's endpoint and token."""
		api.post.return_value = _token('tok-oauth-1')
		frontend = Script()
		with ai_config(TWO, 'tok'):
			run = make_run(tmp_path, frontend, model='tok/claude-x', announced=True)
			agent = started(run)
			run.history.add_user('hi')
			step(agent, State.PREPARE)
			step(agent, State.MODEL)
			frontend.changes = {'model': 'oa/gpt-x'}
			items, _ = step(agent, State.PREPARE)
			step(agent, State.MODEL)
		changed = [i for i in items if getattr(i, 'ai_type', '') == 'model_changed']
		assert [(i.content, i.extra_data['from'], i.extra_data['until']) for i in changed] == [
			('oa/gpt-x', 'tok/claude-x', 'session')]
		assert (run.model, run.context['ai_model']) == ('oa/gpt-x', 'oa/gpt-x')
		calls = [c.kwargs for c in api.completion.call_args_list]
		assert [(c['model'], c['api_base'], c.get('api_key')) for c in calls] == [
			('anthropic/claude-x', None, 'sk-test-token-1'), ('openai/gpt-x', GW, 'tok-oauth-1')]
		assert {'role': 'user', 'content': 'hi'} in calls[1]['messages']  # the conversation goes on

	def test_switch_restores_the_window_an_overflow_shrank(self, tmp_path):
		frontend = Script(control={'model': 'oa/gpt-x'})
		with ai_config(TWO):
			run = make_run(tmp_path, frontend, model='tok/claude-x', announced=True)
			run.window, run.window_set = 1000, 0  # shrunk after an overflow of tok/claude-x; no cap set
			step(started(run), State.PREPARE)
		assert (run.model, run.window, run.window_set) == ('oa/gpt-x', 0, None)

	def test_switch_to_a_provider_that_is_not_logged_in_stays_put(self, tmp_path):
		frontend = Script(control={'model': 'oa/gpt-x'})
		with ai_config({**TWO, 'oa': {**TWO['oa'], 'oauth2_client_secret': ''}}):
			run = make_run(tmp_path, frontend, model='tok/claude-x', announced=True)
			items, _ = step(started(run), State.PREPARE)
		assert run.model == 'tok/claude-x'
		assert any('sign oa in again from `secator ai --setup`' in getattr(i, 'message', '') for i in items)


class TestLegacy:

	def test_both_set_the_provider_wins_and_says_so(self, api):
		with ai_config(TWO, 'tok', api_key='sk-legacy-key-000'), patch('secator.rich.console.print') as printed:
			call('claude-x')
			call('claude-x')
		warnings = [str(c.args[0].message) for c in printed.call_args_list if hasattr(c.args[0], 'message')]
		assert len([w for w in warnings if 'addons.ai.api_key' in w]) == 1  # once per process
		assert "provider 'tok'" in warnings[0]
		assert api.completion.call_args.kwargs['model'] == 'anthropic/claude-x'

	def _config(self, tmp_path, data):
		path = tmp_path / 'config.yml'
		path.write_text(yaml.safe_dump(data))
		return path, Config.parse(path=path, print_errors=False)

	LEGACY_FILE = {'addons': {'ai': {
		'api_base': GW, 'oauth2_endpoint': TOKEN_URL, 'oauth2_client_id': 'client-1',
		'oauth2_client_secret': 'client-secret-1', 'default_model': 'openai/qwen'}}}

	def test_legacy_file_is_migrated_once_with_a_backup(self, tmp_path):
		path, config = self._config(tmp_path, self.LEGACY_FILE)
		before = path.read_text()
		backup = migrate_legacy_config(config)
		saved = yaml.safe_load(path.read_text())['addons']['ai']
		assert saved['providers'] == {'default': {
			'type': '', 'auth': 'oauth2', 'api_base': GW, 'oauth2_endpoint': TOKEN_URL,
			'oauth2_client_id': 'client-1', 'oauth2_client_secret': 'client-secret-1'}}
		assert saved['default_provider'] == 'default' and saved['default_model'] == 'openai/qwen'
		assert not set(providers.LEGACY_KEYS) & set(saved)
		assert open(backup).read() == before and stat.S_IMODE(os.stat(backup).st_mode) == 0o600
		assert migrate_legacy_config(config) is None  # idempotent
		assert migrate_legacy_config(Config.parse(path=path, print_errors=False)) is None
		assert len(list(tmp_path.glob('config.yml.bak-*'))) == 1

	def test_migrated_config_resolves_bare_models_and_keeps_the_oauth2_token(self, tmp_path, api):
		api.post.return_value = _token('tok-before')
		path, config = self._config(tmp_path, self.LEGACY_FILE)
		legacy = {k: config.addons.ai[k] for k in providers.LEGACY_KEYS}
		with ai_config(**legacy):  # before: the addons.ai settings fetch a token
			call('openai/qwen', api_base=GW)
		migrate_legacy_config(config)
		with ai_config(dict(config.addons.ai.providers), config.addons.ai.default_provider):
			assert split_ref('openai/qwen') == ('default', 'openai/qwen')
			call('openai/qwen')
		assert api.post.call_count == 1  # same client settings: the token fetched before is reused
		assert [c.kwargs['api_key'] for c in api.completion.call_args_list] == ['tok-before', 'tok-before']
		assert api.completion.call_args.kwargs['api_base'] == GW

	def test_read_only_file_is_left_alone(self, tmp_path):
		path, config = self._config(tmp_path, self.LEGACY_FILE)
		path.chmod(0o400)
		try:
			assert migrate_legacy_config(config) is None
		finally:
			path.chmod(0o600)
		assert yaml.safe_load(path.read_text()) == self.LEGACY_FILE
		assert not list(tmp_path.glob('config.yml.bak-*'))

	def test_settings_set_only_through_the_environment_are_never_written(self, tmp_path, api):
		path, config = self._config(tmp_path, {'addons': {'ai': {'default_model': 'openai/qwen'}}})
		config.addons.ai.api_key = 'sk-env-only-key-0'  # as an environment override leaves it
		assert migrate_legacy_config(config) is None
		assert yaml.safe_load(path.read_text()) == {'addons': {'ai': {'default_model': 'openai/qwen'}}}
		with ai_config(api_key='sk-env-only-key-0'):
			assert split_ref('openai/qwen') == ('', 'openai/qwen')
			call('openai/qwen', api_key='sk-env-only-key-0')
		assert api.completion.call_args.kwargs['model'] == 'openai/qwen'

	def test_not_migrated_when_providers_or_these_keys_come_from_the_environment(self, tmp_path, monkeypatch):
		path, config = self._config(tmp_path, self.LEGACY_FILE)
		config.addons.ai.providers = {'envp': {'type': 'openai'}}  # as SECATOR_ADDONS_AI_PROVIDERS leaves it
		assert migrate_legacy_config(config) is None
		path, config = self._config(tmp_path, self.LEGACY_FILE)
		monkeypatch.setenv('SECATOR_ADDONS_AI_OAUTH2_CLIENT_SECRET', 'env-secret')
		assert migrate_legacy_config(config) is None
		assert yaml.safe_load(path.read_text()) == self.LEGACY_FILE

	def test_never_in_a_worker(self, tmp_path, monkeypatch):
		_, config = self._config(tmp_path, self.LEGACY_FILE)
		monkeypatch.setattr('secator.definitions.IN_WORKER', True)
		assert migrate_legacy_config(config) is None


class TestCommands:

	def test_ai_test_takes_a_provider_model(self):
		from tests.unit.test_ai_cli import invoke
		with patch('secator.ai.check.check_ai', return_value=True) as check:
			result, captured = invoke(['ai', '--test', '--model', 'tok/claude-x'])
		assert result.exit_code == 0, result.output
		check.assert_called_once_with('tok/claude-x', '', '')
		assert not captured

	@pytest.mark.parametrize('default_model, models, default', [
		('default/openai/gpt-x', ['openai/gpt-x'], 'openai/gpt-x'),  # its own id, listed once without the prefix
		('tok/claude-x', [], ''),  # a named provider's model: listed under it, not as the settings default
	])
	def test_the_settings_row_lists_its_own_model_ids(self, default_model, models, default):
		with ai_config(TWO), patch.dict(CONFIG.addons.ai, {'default_model': default_model, 'intent_model': '',
		                                                    'fallback_model': ''}):
			info = providers.configured_providers()[providers.SETTINGS_ID]
		assert (info['models'], info['default']) == (models, default)

	def test_setup_sends_the_no_auth_placeholder_for_an_auth_none_provider(self):
		from secator.ai import setup
		assert setup._bearer({'cred': setup._blank_cred('none')}) == providers.NO_AUTH_KEY

	def test_setup_starts_from_the_provider_route(self):
		from secator.ai import setup
		local = {'local': {'type': 'ollama_chat', 'default_model': 'llama3.2'}}
		with ai_config(local, 'local'), patch.dict(CONFIG.addons.ai, {'default_model': 'local/llama3.2'}):
			saved = setup._saved_setup()
		assert (saved['route'], saved['model']) == ('ollama_chat', 'llama3.2')

	def test_a_local_flag_migrates_the_legacy_config_first(self):
		from click.testing import CliRunner
		from secator.cli import cli
		with patch('secator.ai.providers.migrate_legacy_config') as migrate, patch('secator.ai.setup.setup_ai') as wizard:
			result = CliRunner().invoke(cli, ['-q', 'ai', '--setup'])
		assert result.exit_code == 0, result.output
		migrate.assert_called_once_with()
		wizard.assert_called_once_with()

	def test_a_run_with_its_own_endpoint_is_not_migrated(self):
		from click.testing import CliRunner
		from secator.cli import cli
		with patch('secator.ai.providers.migrate_legacy_config') as migrate, patch('secator.ai.check.check_ai') as check:
			result = CliRunner().invoke(cli, ['-q', 'ai', '--test', '--api-base', GW, '--api-key', 'sk-run-key-0123'])
		assert result.exit_code in (0, 1), result.output
		check.assert_called_once()
		migrate.assert_not_called()

	def test_providers_flag_lists_the_configured_ones_then_the_catalog(self):
		from tests.unit.test_ai_cli import listing
		with ai_config(TWO, 'oa'):
			result, text = listing(['ai', '--providers'])
		assert result.exit_code == 0, result.output
		lines = {line.split()[0]: line for line in text.splitlines() if line.strip()}
		assert '● default' in lines['oa'] and '● default' not in lines['tok']
		assert text.index('Configured providers') < text.index('Providers the setup offers') < text.index('openrouter')

	def test_models_flag_lists_a_configured_provider_offline_with_its_default_marked(self):
		from tests.unit.test_ai_cli import listing
		work = {'type': 'openai', 'api_base': GW, 'default_model': 'gpt-x', 'models': ['gpt-x', 'gpt-x-mini']}
		with ai_config({**TWO, 'work': work}, 'work'), patch('secator.ai.setup.fetch_openai_compatible_models') as live:
			result, text = listing(['ai', '--models'])
			named, named_text = listing(['ai', '--models', 'work'])
		live.assert_not_called()
		assert result.exit_code == named.exit_code == 0, result.output
		assert text == named_text
		assert 'of work' in text and 'gpt-x ● current' in text and 'gpt-x-mini' in text

	def test_models_flag_of_a_provider_without_a_list_points_to_the_setup(self):
		from tests.unit.test_ai_cli import listing
		with ai_config({'bare': {'type': '', 'api_base': GW}}):
			result, text = listing(['ai', '--models', 'bare'])
		assert result.exit_code == 0, result.output
		assert 'bare has no model list' in text

	def test_setup_providers_menu_signs_out_removes_and_sets_the_default(self):
		from rich.console import Console
		from secator.ai import setup
		# Providers menu pick, then the provider (tok, oa): sign oa out, remove tok, make oa the default, back.
		picks = [3, 1, 4, 0, 5, 1, 6]
		with ai_config(TWO, 'tok'), patch.object(setup, 'console', Console(record=True)), \
				patch.object(setup, '_choose', side_effect=lambda *a, **k: picks.pop(0)), \
				patch.object(setup, '_yes', return_value=True), patch.object(setup, '_set_provider') as set_provider, \
				patch.object(Config, 'set') as config_set, patch.object(Config, 'save'):
			with pytest.raises(setup._Back):
				setup._step_providers({}, {})
		oa = {k: v for k, v in TWO['oa'].items() if k != 'oauth2_client_secret'}
		assert set_provider.call_args_list == [(('oa', oa),), (('tok', None),)]
		assert config_set.call_args_list == [
			(('addons.ai.default_provider', ''),), (('addons.ai.default_provider', 'oa'),)]

	def test_check_reports_a_provider_that_is_not_logged_in_without_a_ping(self, api):
		from rich.console import Console
		from secator.ai import check as c
		rec = Console(record=True, width=300)
		with ai_config({'oa': {**TWO['oa'], 'oauth2_client_secret': ''}}), patch.object(c, 'console', rec):
			assert c.check_ai('oa/m') is False
		assert 'sign oa in again from `secator ai --setup`' in rec.export_text()
		api.completion.assert_not_called()

	def test_check_explains_a_refused_oauth2_refresh(self, api):
		from rich.console import Console
		from secator.ai import check as c
		api.post.return_value = MagicMock(status_code=401)
		rec = Console(record=True, width=300)
		with ai_config(TWO), patch.object(c, 'console', rec):
			assert c.check_ai('oa/m') is False
		text = rec.export_text()
		assert 'sign oa in again from `secator ai --setup`' in text and 'client-secret-1' not in text

	def test_providers_list_marks_the_default(self):
		from rich.console import Console
		from secator.ai import setup
		rec = Console(record=True, width=200)
		with ai_config(TWO, 'oa'), patch.object(setup, 'console', rec):
			setup._print_providers()
		lines = {line.split()[0]: line for line in rec.export_text().splitlines() if line.strip()}
		assert '● default' in lines['oa'] and '● default' not in lines['tok'] and 'default' in lines

	def test_terminal_model_switch(self):
		from secator.ai import interactivity
		menus = []

		class Menu:
			def __init__(self, title, options, **kwargs):
				menus.append((title, [o['label'] for o in options]))

			def show(self):
				return picks.pop(0)

		listed = patch.object(providers, 'list_models', return_value=(['gpt-a', 'gpt-b'], False))
		with ai_config(TWO, 'tok'), patch('secator.rich.InteractiveMenu', Menu), listed:
			assert interactivity.pick_model('oa/gpt-x', 'tok/claude-x') == 'oa/gpt-x'   # direct
			picks = [(1, None), None, (1, None), (1, None)]  # oa, Esc back, oa, gpt-b
			assert interactivity.pick_model('', 'tok/claude-x') == 'oa/gpt-b'
			assert [title for title, _ in menus] == ['Provider', 'Model (oa)', 'Provider', 'Model (oa)']
			assert menus[0][1][0] == 'tok (current)'
			assert interactivity.pick_model('nope', 'tok/claude-x') == 'tok/nope'  # the default provider's
		with ai_config({'oa': {**TWO['oa'], 'oauth2_client_id': ''}}):
			assert interactivity.pick_model('oa/gpt-x', 'claude-x') == ''


class TestEnvVars:
	"""``SECATOR_ADDONS_AI_PROVIDERS_<ID>_<FIELD>`` sets one field of a provider, e.g. in a container or CI."""

	PREFIX = 'SECATOR_ADDONS_AI_PROVIDERS_'
	WORK = {
		'WORK_TYPE': 'openai', 'WORK_API_BASE': GW, 'WORK_AUTH': 'oauth2', 'WORK_OAUTH2_ENDPOINT': TOKEN_URL,
		'WORK_OAUTH2_CLIENT_ID': 'secator', 'WORK_OAUTH2_CLIENT_SECRET': 'client-secret-1'}

	def _config(self, tmp_path, env, data=None):
		path = tmp_path / 'config.yml'
		path.write_text(yaml.safe_dump(data or {}))
		with patch.dict(os.environ, {k if k.startswith('SECATOR_') else self.PREFIX + k: v for k, v in env.items()}):
			return path, Config.parse(path=path, print_errors=False)

	def test_an_oauth2_provider_from_env_vars_only(self, tmp_path, api):
		env = {**self.WORK, 'SECATOR_ADDONS_AI_DEFAULT_PROVIDER': 'work'}
		_, config = self._config(tmp_path, env)
		work = config.addons.ai.providers.work
		assert (work.type, work.api_base, work.auth) == ('openai', GW, 'oauth2')
		assert (work.oauth2_endpoint, work.oauth2_client_id, work.oauth2_client_secret) == (
			TOKEN_URL, 'secator', 'client-secret-1')
		assert work.api_key == '' and work.models == []  # the other fields keep the model defaults
		assert config.addons.ai.default_provider == 'work'
		assert 'client-secret-1' not in Config.dump(config, partial=False, mask=True)
		api.post.return_value = _token('tok-env-1')
		with ai_config(dict(config.addons.ai.providers), 'work'):
			assert resolve_model('work/openai/gpt-x').api_base == GW
			call('work/openai/gpt-x')
		assert api.post.call_args.args[0] == TOKEN_URL
		kwargs = api.completion.call_args.kwargs
		assert (kwargs['model'], kwargs['api_base'], kwargs['api_key']) == ('openai/gpt-x', GW, 'tok-env-1')

	def test_ids_with_underscores_and_the_longest_field_wins(self, tmp_path):
		_, config = self._config(tmp_path, {
			'MY_WORK_TYPE': 'openai', 'ANTHROPIC_API_KEY_ENV': 'ANTHROPIC_API_KEY', 'TOK_API_KEY': 'sk-env-1'})
		got = config.addons.ai.providers
		assert set(got) == {'my_work', 'anthropic', 'tok'}
		assert got.my_work.type == 'openai'
		assert (got.anthropic.api_key_env, got.anthropic.api_key) == ('ANTHROPIC_API_KEY', '')
		assert (got.tok.api_key, got.tok.api_key_env) == ('sk-env-1', '')

	def test_an_unknown_field_is_ignored(self, tmp_path):
		with patch('secator.config.console') as console:
			with patch.dict(os.environ, {self.PREFIX + 'WORK_BOGUS': '1'}):
				config = Config.parse(path=tmp_path / 'none.yml', print_errors=True)
		printed = ' '.join(str(c.args[0]) for c in console.print.call_args_list if c.args)
		assert f'{self.PREFIX}WORK_BOGUS (unknown config key, ignored)' in printed
		assert config.addons.ai.providers == {}

	def test_field_vars_override_the_json_var_and_the_file(self, tmp_path):
		data = {'addons': {'ai': {'providers': {
			'work': {'type': 'openai', 'api_base': 'https://file.example.com/v1', 'default_model': 'm-file'},
			'tok': {'type': 'anthropic', 'api_key': 'sk-file-1'}}}}}
		env = {
			'SECATOR_ADDONS_AI_PROVIDERS': json.dumps({'work': {
				'type': 'openai', 'api_base': 'https://json.example.com/v1', 'default_model': 'm-json'}}),
			'WORK_API_BASE': GW, 'TOK_API_KEY': 'sk-env-1'}
		path, config = self._config(tmp_path, env, data)
		got = config.addons.ai.providers
		assert (got.work.api_base, got.work.default_model) == (GW, 'm-json')
		assert (got.tok.type, got.tok.api_key) == ('', 'sk-env-1')  # the JSON var replaced the file's providers
		assert yaml.safe_load(path.read_text()) == data  # env values stay out of the file

	def test_a_field_var_overrides_a_file_value(self, tmp_path):
		data = {'addons': {'ai': {'providers': {'work': {'type': 'openai', 'api_base': 'https://file.example.com/v1'}}}}}
		_, config = self._config(tmp_path, {'WORK_API_BASE': GW}, data)
		assert (config.addons.ai.providers.work.type, config.addons.ai.providers.work.api_base) == ('openai', GW)

	@pytest.mark.parametrize('value', ['m1,m2', '["m1", "m2"]'])
	def test_models_from_env(self, tmp_path, value):
		_, config = self._config(tmp_path, {'WORK_MODELS': value})
		assert list(config.addons.ai.providers.work.models) == ['m1', 'm2']

	def test_an_invalid_auth_is_rejected_and_the_provider_left_unchanged(self, tmp_path):
		data = {'addons': {'ai': {'providers': {'work': {'type': 'openai', 'auth': 'none'}}}}}
		_, config = self._config(tmp_path, {'WORK_AUTH': 'basic', 'NEW_AUTH': 'basic'}, data)
		assert config.addons.ai.providers.work.auth == 'none'
		assert 'new' not in config.addons.ai.providers  # not created by a rejected value
		assert 'new' not in config._partial.addons.ai.providers  # nor in what a later save writes

	def test_providers_from_field_vars_are_not_migrated(self, tmp_path):
		path, config = self._config(tmp_path, self.WORK, TestLegacy.LEGACY_FILE)
		assert migrate_legacy_config(config) is None
		assert yaml.safe_load(path.read_text()) == TestLegacy.LEGACY_FILE
