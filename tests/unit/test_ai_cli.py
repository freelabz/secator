"""`secator ai` is `secator x ai`: its --setup / --test / --modes / --providers / --models flags run in the
terminal, and --test pings the model and explains a failure with a hint."""
import re
import sys
from contextlib import ExitStack
from unittest import mock

import pytest
from click.testing import CliRunner
from rich.console import Console

from secator.config import CONFIG
from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED.get('ai', False), reason='ai addon not installed')


def invoke(args):
	"""Run `secator <args>` with no worker; returns (result, run options and inputs of the runner if one was built)."""
	import secator.cli_helper as cli_helper
	from secator.cli import cli
	captured = {}

	def fake_init(self, config, inputs, run_opts=None, hooks=None, context=None):
		captured.update(inputs=inputs, run_opts=run_opts or {})

	with ExitStack() as stack:
		stack.enter_context(mock.patch('secator.celery.is_celery_worker_alive', return_value=False))
		stack.enter_context(mock.patch('secator.ai.providers.migrate_legacy_config'))  # never the user's config file
		stack.enter_context(mock.patch.object(cli_helper.Task, '__init__', fake_init))
		stack.enter_context(mock.patch.object(cli_helper.Task, '__iter__', lambda self: iter([])))
		result = CliRunner().invoke(cli, ['-q', *args])
	return result, captured


class TestAiCommand:

	def test_ai_is_the_task_command(self):
		from secator.cli import cli
		assert cli.commands['ai'] is cli.commands['task'].commands['ai']

	def test_help_lists_the_flags(self):
		result, _ = invoke(['ai', '--help'])
		assert result.exit_code == 0, result.output
		for flag in ('--setup', '--test', '--resume', '--modes', '--providers', '--models'):
			assert flag in result.output

	@pytest.mark.parametrize('args', [['x', 'ai', '--setup'], ['ai', '--setup']])
	def test_setup_runs_the_wizard(self, args):
		with mock.patch('secator.ai.setup.setup_ai') as wizard:
			result, captured = invoke(args)
		assert result.exit_code == 0, result.output
		wizard.assert_called_once_with()
		assert not captured  # no runner

	@pytest.mark.parametrize('args', [['x', 'ai', '--test'], ['ai', '--test']])
	def test_test_runs_the_check(self, args):
		with mock.patch('secator.ai.check.check_ai', return_value=True) as check:
			result, captured = invoke(args)
		assert result.exit_code == 0, result.output
		check.assert_called_once_with(CONFIG.addons.ai.default_model, '', '')
		assert not captured

	def test_test_forwards_options_and_fails_non_zero(self):
		with mock.patch('secator.ai.check.check_ai', return_value=False) as check:
			result, _ = invoke(['ai', '--test', '--model', 'openai/m', '--api-base', 'https://llm.example/v1'])
		assert result.exit_code == 1
		check.assert_called_once_with('openai/m', 'https://llm.example/v1', '')

	def test_ai_runs_the_task_with_its_targets_and_options(self):
		result, captured = invoke(['ai', 'example.com', '-p', 'hi', '--headless', '--resume'])
		assert result.exit_code == 0, result.output
		assert captured['inputs'] == 'example.com'
		assert captured['run_opts']['prompt'] == 'hi'
		assert captured['run_opts']['resume'] is True

	@pytest.mark.parametrize('word', ['test', 'modes', 'resume'])
	def test_a_word_is_a_target_not_a_subcommand(self, word):
		result, captured = invoke(['ai', word, '-p', 'hi', '--headless'])
		assert result.exit_code == 0, result.output
		assert captured['inputs'] == word

	def test_ai_rejects_unknown_options_like_the_task(self):
		result, captured = invoke(['ai', '--no-such-option'])
		assert result.exit_code == 2
		assert not captured


class TestAiScan:

	@pytest.mark.parametrize('tty', [False, True])
	def test_the_ai_scan_is_not_the_ai_task(self, tty):
		"""`secator s ai` is a scan named `ai`: no task local flags, no setup gate, no TUI, the scan runner is built."""
		from click.testing import _NamedTextIOWrapper
		import secator.cli_helper as cli_helper
		from secator.cli import cli
		built = {}
		with mock.patch('secator.celery.is_celery_worker_alive', return_value=False), \
				mock.patch.object(_NamedTextIOWrapper, 'isatty', return_value=tty), \
				mock.patch('secator.tui.ai.run_ai_tui') as tui, \
				mock.patch.object(cli_helper.Scan, '__init__', lambda self, *a, **k: built.update(scan=True)), \
				mock.patch.object(cli_helper.Scan, '__iter__', lambda self: iter([])):
			result = CliRunner().invoke(cli, ['-q', 's', 'ai', 'example.com', '--sync'])
		assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
		tui.assert_not_called()
		assert built == {'scan': True}


class TestUnconfigured:
	"""No model configured: an interactive terminal is walked through the setup, anything else gets the error."""

	def run(self, setup_returns, tty=True, setup=None, args=()):
		with ExitStack() as stack:
			stack.enter_context(mock.patch.dict(CONFIG.addons.ai, {'default_model': ''}))
			terminal = stack.enter_context(mock.patch('secator.cli_helper.sys', wraps=sys))
			terminal.stdin.isatty.return_value = terminal.stdout.isatty.return_value = tty
			wizard = stack.enter_context(mock.patch('secator.ai.setup.setup_ai', return_value=setup_returns, side_effect=setup))
			result, captured = invoke(['ai', 'example.com', '-p', 'hi', '--headless', '--model', '', *args])
		return result, captured, wizard

	def test_the_setup_starts_then_the_run_goes_on_with_its_model(self):
		result, captured, wizard = self.run('anthropic/m')
		assert result.exit_code == 0, result.output
		wizard.assert_called_once_with()
		assert captured['run_opts']['model'] == 'anthropic/m'

	def test_the_run_goes_on_with_the_intent_model_the_setup_saved(self):
		def setup():
			CONFIG.addons.ai['intent_model'] = 'anthropic/i'
			return 'anthropic/m'
		with mock.patch.dict(CONFIG.addons.ai, {'intent_model': ''}):
			result, captured, _ = self.run(None, setup=setup)
		assert result.exit_code == 0, result.output
		assert captured['run_opts']['intent_model'] == 'anthropic/i'

	def test_an_explicit_intent_model_wins_over_the_saved_one(self):
		def setup():
			CONFIG.addons.ai['intent_model'] = 'anthropic/i'
			return 'anthropic/m'
		with mock.patch.dict(CONFIG.addons.ai, {'intent_model': ''}):
			result, captured, _ = self.run(None, setup=setup, args=['--intent-model', 'anthropic/x'])
		assert result.exit_code == 0, result.output
		assert captured['run_opts']['intent_model'] == 'anthropic/x'

	def test_a_cancelled_setup_exits(self):
		result, captured, _ = self.run(None)
		assert result.exit_code == 1 and not captured

	def test_no_terminal_no_wizard(self):
		result, captured, wizard = self.run('anthropic/m', tty=False)
		wizard.assert_not_called()
		assert captured['run_opts']['model'] == ''  # the task reports the missing model


def _reply(error, model='anthropic/m'):
	from secator.ai.llm import _failure
	return _failure(error, model)


@pytest.fixture
def ai_config(monkeypatch):
	for name in ('ANTHROPIC_API_KEY', 'SECATOR_ADDONS_AI_API_KEY'):
		monkeypatch.delenv(name, raising=False)
	config = {'default_model': 'anthropic/m', 'api_key': 'sk-ant-secret-0123456789', 'api_base': '',
	          'oauth2_endpoint': '', 'oauth2_client_secret': '', 'custom_disallow_config_token': False}
	with mock.patch.dict(CONFIG.addons.ai, config):
		yield


def check(reply):
	"""Run check_ai with call_llm answering ``reply``; returns (ok, call_llm mock, printed text)."""
	from secator.ai import check as c
	rec = Console(record=True, width=300)
	with mock.patch.object(c, 'console', rec), mock.patch.object(c, 'call_llm', return_value=reply) as llm:
		ok = c.check_ai()
	return ok, llm, rec.export_text()


class TestCheckAi:

	def test_success(self, ai_config):
		from secator.ai.llm import Reply
		ok, llm, text = check(Reply(content='OK', model='anthropic/m'))
		assert ok is True
		assert llm.call_args.args[1] == 'anthropic/m'
		assert llm.call_args.kwargs['api_key'] == 'sk-ant-secret-0123456789'
		assert 'anthropic/m replied' in text

	def test_an_empty_completion_is_no_answer(self, ai_config):
		from secator.ai.llm import Reply
		ok, _, text = check(Reply(stop='end', error='empty response from the provider (finish_reason=stop)'))
		assert ok is False and 'replied' not in text

	def test_missing_key(self, ai_config):
		import litellm
		rejected = litellm.AuthenticationError('x-api-key header is required', 'anthropic', 'anthropic/m')
		with mock.patch.dict(CONFIG.addons.ai, {'api_key': ''}):
			ok, llm, text = check(_reply(rejected))
		assert ok is False
		assert not llm.call_args.kwargs['api_key']
		assert 'No API key for anthropic/m (missing ANTHROPIC_API_KEY)' in text
		assert 'secator ai --setup' in text

	def test_missing_env_var_is_not_a_failure_when_the_model_replies(self, ai_config):
		# e.g. ollama: litellm reports OLLAMA_API_BASE missing, yet the call goes to its default local base.
		from secator.ai.llm import Reply
		with mock.patch.dict(CONFIG.addons.ai, {'api_key': '', 'default_model': 'ollama_chat/llama3.2'}):
			ok, llm, _ = check(Reply(content='OK', model='ollama_chat/llama3.2'))
		assert ok is True
		llm.assert_called_once()

	def test_connection_failure_is_not_blamed_on_a_missing_env_var(self, ai_config):
		import litellm
		refused = litellm.APIConnectionError('Connection refused', 'ollama_chat', 'ollama_chat/llama3.2')
		with mock.patch.dict(CONFIG.addons.ai, {'api_key': '', 'default_model': 'ollama_chat/llama3.2'}):
			ok, _, text = check(_reply(refused, 'ollama_chat/llama3.2'))
		assert ok is False
		assert 'Could not reach the provider' in text and 'No API key' not in text

	def test_credential_in_a_url_of_the_error_is_masked(self, ai_config):
		import litellm
		url = 'https://llm.example/oauth2/token?api_key=disposable-token-0123456789'
		refused = litellm.APIConnectionError(f'Connection refused: {url}', 'openai', 'openai/m')
		with mock.patch.dict(CONFIG.addons.ai, {'oauth2_endpoint': url}):
			ok, _, text = check(_reply(refused, 'openai/m'))
		assert ok is False
		assert 'disposable-token-0123456789' not in text

	@pytest.mark.parametrize('error', [
		'401 Client Error: Unauthorized for url: /oauth2/token?client_secret=disposable-secret-0123&scope=x',
		'Connection refused: https://user:disposable-secret-0123@llm.example/v1/models',
	])
	def test_a_credential_in_any_url_of_the_error_is_masked(self, error):
		from secator.ai.check import explain_failure
		message, _ = explain_failure(Exception(error))
		assert 'disposable-secret-0123' not in message and ('scope=x' in message or 'llm.example' in message)

	def test_no_model(self, ai_config):
		with mock.patch.dict(CONFIG.addons.ai, {'default_model': ''}):
			ok, llm, text = check(None)
		assert ok is False
		llm.assert_not_called()
		assert 'No AI model configured' in text

	@pytest.mark.parametrize('error, message, hint', [
		('auth', 'API key rejected by the provider', 'secator ai --setup'),
		('timeout', 'No answer within', 'addons.ai.request_timeout'),
		('rate_limit', 'Rate limited by the provider', 'quota'),
		('connection', 'Could not reach the provider', 'proxy'),
		('not_found', 'Unknown model', 'secator ai --setup'),
	])
	def test_failures_are_explained(self, ai_config, error, message, hint):
		import litellm
		secret = 'sk-ant-secret-0123456789'
		errors = {
			'auth': litellm.AuthenticationError(f'invalid x-api-key {secret}', 'anthropic', 'anthropic/m'),
			'timeout': litellm.Timeout('Request timed out', model='anthropic/m', llm_provider='anthropic'),
			'rate_limit': litellm.RateLimitError('Too many requests', 'anthropic', 'anthropic/m'),
			'connection': litellm.APIConnectionError('Connection refused', 'anthropic', 'anthropic/m'),
			'not_found': litellm.NotFoundError('model: anthropic/m', 'anthropic/m', 'anthropic'),
		}
		ok, _, text = check(_reply(errors[error]))
		assert ok is False
		assert message in text and hint in text
		assert secret not in text
		assert 'Traceback' not in text


def plain(result):
	"""The output without colours: CI forces them, and their codes split the rendered text."""
	return re.sub(r'\x1b\[[0-9;]*m', '', result.output)


class TestAiModes:

	def test_every_registered_mode_is_listed_with_the_default_marked(self):
		from secator.ai.prompts import MODES
		result, captured = invoke(['ai', '--modes'])
		assert result.exit_code == 0, result.output
		for mode in MODES:
			assert mode in plain(result)
		assert 'auto (default)' in plain(result)
		assert '--mode exploit -p' in plain(result)
		assert not captured

	def test_every_registered_mode_has_a_user_description(self):
		from secator.ai.prompts import MODE_HELP, MODES
		assert set(MODES) | {'auto'} <= set(MODE_HELP)

	@pytest.mark.parametrize('args', [['ai', '--modes', 'exploit'], ['x', 'ai', '--modes', 'EXPLOIT']])
	def test_one_mode_shows_its_detail(self, args):
		result, _ = invoke(args)
		assert result.exit_code == 0, result.output
		assert 'Tools' in plain(result) and '--mode exploit' in plain(result)
		assert 'Proves one known vulnerability' in plain(result)
		assert 'run_shell' in plain(result) and '*' not in plain(result).split('Usage')[0]
		assert 'chat' not in plain(result).split('Usage')[0]

	def test_pinned_chat_does_not_list_change_mode(self):
		result, _ = invoke(['ai', '--modes', 'chat'])
		assert result.exit_code == 0, result.output
		assert 'query_workspace' in plain(result) and 'change_mode' not in plain(result)

	def test_an_alias_shows_its_mode(self):
		result, _ = invoke(['ai', '--modes', 'attack'])
		assert result.exit_code == 0, result.output
		assert 'scan (alias: attack)' in plain(result)

	def test_unknown_mode_is_a_friendly_error(self):
		result, _ = invoke(['ai', '--modes', 'bogus'])
		assert result.exit_code == 2
		assert "Unknown mode 'bogus'" in plain(result) and 'exploit' in plain(result)
		assert 'Traceback' not in plain(result)


@pytest.fixture
def anthropic_setup(monkeypatch):
	monkeypatch.delenv('SECATOR_ADDONS_AI_API_KEY', raising=False)
	config = {'default_model': 'anthropic/claude-haiku-4-5', 'intent_model': '', 'api_key': 'sk-ant-secret-0123456789',
	          'api_base': '', 'oauth2_client_id': '', 'oauth2_client_secret': '', 'oauth2_endpoint': ''}
	with mock.patch.dict(CONFIG.addons.ai, config):
		yield


def listing(args):
	"""Run a listing flag on a wide console; returns (result, plain text)."""
	from secator.ai import setup
	rec = Console(record=True, width=300)
	with mock.patch.object(setup, 'console', rec):
		result, captured = invoke(args)
	assert not captured
	return result, rec.export_text()


class TestAiProviders:

	def test_providers_are_listed_with_the_configured_one_marked_and_its_key_masked(self, anthropic_setup):
		result, text = listing(['ai', '--providers'])
		assert result.exit_code == 0, result.output
		assert 'anthropic ● current' in text and 'openrouter' in text and 'gateway' in text
		assert 'sk-ant-secret-0123456789' not in text and 'sk-an' in text
		assert 'Custom' not in text  # a setup choice, not a provider

	def test_nothing_configured_marks_nothing(self):
		with mock.patch.dict(CONFIG.addons.ai, {'default_model': '', 'api_key': '', 'api_base': ''}):
			result, text = listing(['ai', '--providers'])
		assert result.exit_code == 0, result.output
		assert 'current' not in text and 'anthropic' in text


class TestAiModels:

	def test_models_of_the_configured_provider_with_the_model_marked(self, anthropic_setup):
		result, text = listing(['ai', '--models'])
		assert result.exit_code == 0, result.output
		assert 'models of Anthropic' in text and 'anthropic/claude-haiku-4-5 ● current' in text
		assert 'more: type +' not in text  # every model, not one page

	def test_models_of_another_provider(self, anthropic_setup):
		result, text = listing(['ai', '--models', 'OpenRouter'])
		assert result.exit_code == 0, result.output
		assert 'models of OpenRouter' in text and 'openrouter/' in text and 'current' not in text

	def test_a_gateway_without_a_bundled_list_points_to_the_setup(self, anthropic_setup):
		result, text = listing(['ai', '--models', 'orcarouter'])
		assert result.exit_code == 0, result.output
		assert 'no bundled model list' in text

	@pytest.mark.parametrize('args, error', [
		(['ai', '--models', 'bogus'], "Unknown provider 'bogus'"),
		(['ai', '--models'], 'No AI provider configured'),
	])
	def test_errors(self, args, error):
		with mock.patch.dict(CONFIG.addons.ai, {'default_model': '', 'api_key': '', 'api_base': ''}):
			result, _ = listing(args)
		assert result.exit_code == 2 and error in plain(result)
