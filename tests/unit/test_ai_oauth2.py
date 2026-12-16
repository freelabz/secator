"""OAuth2 client-credentials token for the configured LLM endpoint (call_llm)."""

import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import litellm
import pytest

from secator.config import CONFIG
from secator.ai import endpoint, llm as u
from secator.ai.setup import default_oauth2_token_url

BASE = 'https://llm.example.com/v1'
TOKEN_URL = 'https://auth.example.com/oauth2/token'
SECRET = 's3cr3t-client-value'


def _token_resp(token, expires_in=300, status=200):
	r = MagicMock(status_code=status)
	body = {'access_token': token, 'token_type': 'Bearer'}
	if expires_in is not None:
		body['expires_in'] = expires_in
	r.json.return_value = body
	return r


def _llm_resp():
	msg = SimpleNamespace(content='ok', tool_calls=None)
	usage = SimpleNamespace(total_tokens=2, prompt_tokens=1, completion_tokens=1)
	return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason='stop')], usage=usage)


def _auth_error():
	return litellm.AuthenticationError(message='401 invalid token', llm_provider='openai', model='openai/m')


@pytest.fixture
def oauth2(monkeypatch):
	monkeypatch.setattr(endpoint, '_oauth2_tokens', endpoint.OAuth2TokenCache())
	clock = [1000.0]
	monkeypatch.setattr('time.monotonic', lambda: clock[0])
	cfg = {
		'api_base': BASE, 'api_key': '', 'oauth2_endpoint': TOKEN_URL,
		'oauth2_client_id': 'client-1', 'oauth2_client_secret': SECRET, 'oauth2_scope': '',
	}
	# patch.dict restores every key on exit, including ones a test reassigns.
	with patch.dict(CONFIG.addons.ai, cfg), patch('requests.post') as post, patch('litellm.completion') as completion:
		completion.return_value = _llm_resp()
		yield SimpleNamespace(post=post, completion=completion, clock=clock)


def _call(api_base=BASE, api_key=None):
	return u.call_llm(
		[{'role': 'user', 'content': 'hi'}], 'openai/m', api_base=api_base, api_key=api_key, wait=lambda seconds: None)


def test_first_fetch_sends_client_credentials(oauth2):
	oauth2.post.return_value = _token_resp('tok-1')
	_call()
	args, kwargs = oauth2.post.call_args
	assert args[0] == TOKEN_URL
	assert kwargs['data'] == {'grant_type': 'client_credentials'}
	assert kwargs['auth'] == ('client-1', SECRET)
	assert kwargs['allow_redirects'] is False
	assert oauth2.completion.call_args.kwargs['api_key'] == 'tok-1'


def test_cached_token_reused(oauth2):
	oauth2.post.return_value = _token_resp('tok-1')
	_call()
	oauth2.clock[0] += 200
	_call()
	assert oauth2.post.call_count == 1
	assert oauth2.completion.call_args.kwargs['api_key'] == 'tok-1'


def test_refresh_before_expiry(oauth2):
	oauth2.post.side_effect = [_token_resp('tok-1'), _token_resp('tok-2')]
	_call()
	oauth2.clock[0] += 300 - 29  # inside the refresh margin
	_call()
	assert oauth2.post.call_count == 2
	assert oauth2.completion.call_args.kwargs['api_key'] == 'tok-2'


def test_refetch_and_retry_once_on_401(oauth2):
	oauth2.post.side_effect = [_token_resp('tok-1'), _token_resp('tok-2')]
	oauth2.completion.side_effect = [_auth_error(), _llm_resp()]
	assert _call().content == 'ok'
	assert oauth2.post.call_count == 2
	assert [c.kwargs['api_key'] for c in oauth2.completion.call_args_list] == ['tok-1', 'tok-2']


def test_second_401_is_an_auth_reply(oauth2):
	oauth2.post.side_effect = [_token_resp('tok-1'), _token_resp('tok-2')]
	oauth2.completion.side_effect = [_auth_error(), _auth_error()]
	reply = _call()
	assert (reply.stop, '401 invalid token' in reply.error) == ('auth', True)
	assert oauth2.completion.call_count == 2


def test_config_change_refetches(oauth2):
	oauth2.post.side_effect = [_token_resp('tok-1'), _token_resp('tok-2')]
	_call()
	CONFIG.addons.ai.oauth2_client_secret = 'rotated'
	_call()
	assert oauth2.completion.call_args.kwargs['api_key'] == 'tok-2'


@pytest.mark.parametrize('resp', [
	_token_resp('tok-1', status=400),
	_token_resp(''),  # empty token would let litellm fall back to another key
	_token_resp('tok-1', expires_in='soon'),
	_token_resp('tok-1', expires_in=0),
])
def test_bad_token_response_is_an_error_reply(oauth2, resp):
	oauth2.post.return_value = resp
	reply = _call()
	assert (reply.stop, 'RuntimeError: OAuth2' in reply.error) == ('error', True)
	oauth2.completion.assert_not_called()


def test_scope_sent_when_set(oauth2):
	CONFIG.addons.ai.oauth2_scope = 'llm.invoke'
	oauth2.post.return_value = _token_resp('tok-1')
	_call()
	assert oauth2.post.call_args.kwargs['data']['scope'] == 'llm.invoke'


@pytest.mark.parametrize('api_base,api_key', [
	('https://other.example.com/v1', None),  # caller-supplied base: token never sent there
	(BASE, 'caller-key'),  # explicit key wins
])
def test_token_only_for_configured_base_without_key(oauth2, api_base, api_key):
	_call(api_base=api_base, api_key=api_key)
	oauth2.post.assert_not_called()
	assert oauth2.completion.call_args.kwargs.get('api_key') == api_key  # no token: the caller's key, if any


def test_http_token_endpoint_rejected(oauth2):
	CONFIG.addons.ai.oauth2_endpoint = 'http://auth.example.com/token'
	reply = _call()
	assert (reply.stop, 'oauth2_endpoint must be https' in reply.error) == ('error', True)
	oauth2.post.assert_not_called()


def test_basic_auth_parts_form_encoded(oauth2):
	CONFIG.addons.ai.oauth2_client_id = 'client+blue'
	CONFIG.addons.ai.oauth2_client_secret = 'a:b/c'
	oauth2.post.return_value = _token_resp('tok-1')
	_call()
	assert oauth2.post.call_args.kwargs['auth'] == ('client%2Bblue', 'a%3Ab%2Fc')


def test_token_never_sent_over_plain_http(oauth2):
	CONFIG.addons.ai.api_base = 'http://llm.example.com/v1'
	reply = _call(api_base='http://llm.example.com/v1')
	assert (reply.stop, 'api_base must be https' in reply.error) == ('error', True)
	oauth2.post.assert_not_called()
	oauth2.completion.assert_not_called()


def test_missing_expires_in_defaults_to_300s(oauth2):
	oauth2.post.side_effect = [_token_resp('tok-1', expires_in=None), _token_resp('tok-2')]
	_call()
	oauth2.clock[0] += 269
	_call()
	assert oauth2.post.call_count == 1
	oauth2.clock[0] += 2  # past 300 - 30
	_call()
	assert oauth2.post.call_count == 2


def test_localhost_http_api_base_allowed(oauth2):
	CONFIG.addons.ai.api_base = 'http://localhost:4000/v1'
	CONFIG.addons.ai.oauth2_endpoint = 'http://localhost:4000/oauth2/token'
	oauth2.post.return_value = _token_resp('tok-1')
	_call(api_base='http://localhost:4000/v1')
	assert oauth2.post.call_args.args[0] == 'http://localhost:4000/oauth2/token'
	assert oauth2.completion.call_args.kwargs['api_key'] == 'tok-1'


@pytest.mark.parametrize('api_base,expected', [
	('https://company.com/v1', 'https://company.com/oauth2/token'),
	('https://company.com:8443/api/v1/', 'https://company.com:8443/oauth2/token'),
	('https://user:pw@company.com/v1', 'https://company.com/oauth2/token'),
	('', ''),
	('not a url', ''),
])
def test_default_oauth2_token_url(api_base, expected):
	assert default_oauth2_token_url(api_base) == expected


def test_empty_endpoint_skips_oauth2(oauth2):
	# Client credentials alone never trigger a token request: the secret only goes to an explicit URL.
	CONFIG.addons.ai.oauth2_endpoint = ''
	_call()
	oauth2.post.assert_not_called()
	assert 'api_key' not in oauth2.completion.call_args.kwargs


def _run_start_warnings():
	"""The warnings about OAuth2 of a real run of the task (one scripted model call, nobody to ask)."""
	from secator.tasks.ai import ai
	runner = ai([], prompt='hi', mode='chat', model='openai/m', interactive='auto')
	with patch('secator.ai.agent.call_llm', return_value=u.Reply(content='ok', model='openai/m')) as model_call:
		results = list(runner.yielder())
	assert model_call.call_count == 1, 'run stopped before the model call'
	return [r.message for r in results if r._type == 'warning' and 'oauth2_endpoint' in r.message]


def test_warns_when_client_credentials_set_without_endpoint(oauth2):
	CONFIG.addons.ai.oauth2_endpoint = ''
	warnings = _run_start_warnings()
	assert len(warnings) == 1
	assert 'OAuth2 is skipped' in warnings[0] and 'secator config set addons.ai.oauth2_endpoint' in warnings[0]
	assert SECRET not in warnings[0]
	oauth2.post.assert_not_called()


def test_no_warning_with_endpoint_set(oauth2):
	assert _run_start_warnings() == []


def test_secret_and_token_never_logged(oauth2, caplog):
	printed = []
	oauth2.post.side_effect = [_token_resp('tok-SECRET-1'), _token_resp('tok-SECRET-2'), _token_resp('x', status=401)]
	oauth2.completion.side_effect = [_auth_error(), _auth_error()]
	with caplog.at_level(logging.DEBUG), patch.object(u.console, 'print', side_effect=lambda *a, **k: printed.append(a)):
		reply = _call()
		with pytest.raises(RuntimeError) as exc:
			endpoint._oauth2_tokens.get(force=True)
	assert reply.stop == 'auth'
	output = caplog.text + repr(printed) + str(exc.value) + reply.error
	for value in (SECRET, 'tok-SECRET-1', 'tok-SECRET-2'):
		assert value not in output
