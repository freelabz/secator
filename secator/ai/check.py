"""`ai --test`: ping the configured model, and explain a failure with a hint to fix it."""
import re

from rich.markup import escape

from secator.ai.llm import call_llm
from secator.ai.providers import login_hint, resolve_model
from secator.config import CONFIG, SECRET_MASK, is_secret_key, mask_secret, mask_url
from secator.rich import console

# Reply.stop values that mean the model never answered (a refusal or a content block is an answer).
_FAILED = ('auth', 'rate_limit', 'connection', 'unavailable', 'overflow', 'error')
_UNKNOWN_MODEL_RE = re.compile(
	r'NotFoundError|model_not_found|LLM Provider NOT provided|does not exist|not found|invalid model', re.I)
_SETUP_HINT = 'Run `secator ai --setup` to pick another provider or model.'
# A credential in any URL of an error, whole or path and query only: userinfo, secret-named query parameters.
_USERINFO_RE = re.compile(r'://[^/\s@]+@')
_QUERY_PARAM_RE = re.compile(r'([?&])([^=&#\s]+)=([^&#\s]+)')


class PingFailed(Exception):
	"""The model did not answer the ping: ``stop`` is why (a ``Reply.stop``), the message the provider's error."""

	def __init__(self, reply):
		super().__init__(reply.error or reply.stop)
		self.stop = reply.stop


def ping_model(model, api_base=None, api_key=None, resolve=True):
	"""Ask ``model`` to reply OK. Raises ``PingFailed`` when it does not answer.

	``resolve=False``: ``model`` as is, on ``api_base`` with ``api_key`` (credentials not saved yet).
	"""
	import litellm
	try:
		with console.capture():  # call_llm's own retry / auth logs would bury the result
			reply = call_llm([{"role": "user", "content": "Reply with only: OK"}], model, temperature=0,
			                 api_base=api_base, api_key=api_key, purpose='setup check', resolve=resolve)
	finally:
		litellm.api_key = None  # the key / token must not linger in the process
	if reply.stop in _FAILED or (reply.stop == 'end' and reply.error):  # an empty completion is no answer
		raise PingFailed(reply)


def explain_failure(error, api_base=None, *secrets):
	"""``(message, hint)`` for a failed ping: what went wrong in one line, and how to fix it."""
	text = _USERINFO_RE.sub(f'://{SECRET_MASK}@', str(error))
	text = _QUERY_PARAM_RE.sub(lambda m: f'{m[1]}{m[2]}={SECRET_MASK}' if is_secret_key(m[2]) else m[0], text)
	for secret in secrets:
		if secret:
			text = text.replace(secret, mask_secret(secret))
	text = ' '.join(text.split())
	detail = escape(text if len(text) <= 300 else text[:300] + '…')
	stop = getattr(error, 'stop', 'error')
	where = f' ({escape(mask_url(api_base))})' if api_base else ''
	if stop == 'auth':
		return f'API key rejected by the provider: {detail}', 'Check the key, or run `secator ai --setup` to set a new one.'
	if stop == 'rate_limit':
		return f'Rate limited by the provider: {detail}', 'Wait a minute and retry, or check the plan / quota of this key.'
	if stop == 'connection':
		return (f'Could not reach the provider{where}: {detail}',
		        'Check the network, the proxy (HTTPS_PROXY / HTTP_PROXY) and addons.ai.api_base.')
	if text.startswith('Timeout'):
		return (f'No answer within {CONFIG.addons.ai.request_timeout}s: {detail}',
		        'Retry, or raise addons.ai.request_timeout.')
	if _UNKNOWN_MODEL_RE.search(text):
		return f'Unknown model: {detail}', 'Pick a listed model with `secator ai --setup`, or pass --model.'
	return f'The provider returned an error: {detail}', _SETUP_HINT


def _missing_keys(model, api_base, api_key):
	"""The env vars the provider of ``model`` needs for a key, when no key, OAuth2 or custom base is set."""
	if api_key or api_base:  # a custom base may need no key (e.g. a local server)
		return []
	import litellm
	try:
		return litellm.validate_environment(model).get('missing_keys') or []
	except Exception:  # noqa: BLE001 - an unknown model is reported by the ping itself
		return []


def check_ai(model=None, api_base=None, api_key=None):
	"""Ping the model the `ai` task would use (caller's values first, then the config). True when it replied."""
	from secator.tasks.ai import resolve_llm_credentials
	config = CONFIG.addons.ai
	model = model or config.default_model
	api_base, api_key, credential_error = resolve_llm_credentials(
		api_base, api_key, config.api_base, config.api_key, config.custom_disallow_config_token)

	def fail(message, hint):
		console.print(f'[bold red]✗[/] {message}')
		console.print(f'  [dim]→ {hint}[/]')
		return False

	if credential_error:
		return fail(credential_error, 'Pass --api-key along with --api-base.')
	if not model:
		return fail('No AI model configured.', 'Run `secator ai --setup`, or set addons.ai.default_model.')
	target = resolve_model(model, api_base, api_key)
	if target.problem:  # a named provider that cannot be called now: no ping
		return fail(escape(target.problem[0].upper() + target.problem[1:]) + '.', _SETUP_HINT)
	if target.provider:  # its own endpoint and credentials, never the run's
		api_base, api_key = target.api_base, target.api_key
	on = f' on {escape(mask_url(api_base))}' if api_base else ''
	via = f' (provider {escape(target.provider)}: {escape(target.model)})' if target.provider else ''
	console.print(f'[dim]Checking {escape(model)}{via}{on}…[/]')
	try:
		ping_model(model, api_base=api_base, api_key=api_key)
	except Exception as e:  # noqa: BLE001 - explained to the user with a hint
		# Pinged anyway: a provider with a default local base (e.g. ollama) works without its env var.
		# A connection failure is explained as one: a local provider's missing base var does not cause it.
		skip = getattr(e, 'stop', '') == 'connection' or target.oauth2 is not None
		missing = [] if skip else _missing_keys(target.model, api_base, api_key)
		if missing:
			return fail(f'No API key for {escape(model)} (missing {", ".join(missing)}).',
			            'Run `secator ai --setup` to save a key, or export it.')
		message, hint = explain_failure(e, api_base, api_key, config.oauth2_client_secret, *(target.oauth2 or ())[2:3])
		if target.oauth2 and target.provider and getattr(e, 'stop', '') == 'auth':
			hint = f'The OAuth2 token was refused or could not be refreshed: {login_hint(target.provider)}.'
		return fail(f'{escape(model)}: {message}', hint)
	console.print(f'[bold green]✓[/] {escape(model)} replied.')
	return True
