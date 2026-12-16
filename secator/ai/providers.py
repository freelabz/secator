"""Named model providers (``addons.ai.providers``): the endpoint and credentials of a ``<provider>/<model>`` reference.

A model reference names its provider: ``anthropic/claude-sonnet-4-6``, ``local/llama3``. The provider entry says
how its calls are routed (its ``type``: a LiteLLM provider or a gateway of ``providers.json``), where they go
(``api_base``) and how they are authenticated (``auth``: an API key, OAuth2 client credentials, or none). Every
model call resolves its reference again, so switching to a model of another provider mid-session needs nothing
else: the next call takes that provider's endpoint and credentials.

A reference whose first segment is no configured provider is served by the ``addons.ai`` settings as before
(``claude-sonnet-4-6``, ``openai/gpt-x`` on ``addons.ai.api_base``): configs without providers are unchanged.
"""
import os
from dataclasses import dataclass, field
from typing import Optional

from secator.config import CONFIG

# Provider id of the addons.ai settings themselves, for when a reference must name them (the `/model` picker), and
# the id they are migrated to.
SETTINGS_ID = 'default'
# The addons.ai keys a provider entry replaces (deprecated): addons.ai.<key> -> addons.ai.providers.<id>.<key>.
LEGACY_KEYS = ('api_key', 'api_base', 'oauth2_endpoint', 'oauth2_client_id', 'oauth2_client_secret', 'oauth2_scope')
_warned = set()  # deprecation notices already shown by this process
NO_AUTH_KEY = 'none'  # the key of an `auth: none` provider


@dataclass(frozen=True)
class Target:
	"""Where one model call goes: the model as LiteLLM routes it, and its endpoint and credentials."""
	model: str
	api_base: Optional[str] = None
	api_key: Optional[str] = field(default=None, repr=False)
	# (token URL, client id, client secret, scope): the key is a token from there
	oauth2: Optional[tuple] = field(default=None, repr=False)
	provider: str = ''              # provider id; '' for the addons.ai settings
	problem: str = ''               # why the provider cannot be called now (a missing key, no OAuth2 client)


def provider(pid):
	"""The ``AiProvider`` entry of ``pid``, defaults filled in (an entry set at runtime is a plain dict)."""
	from secator.config import AiProvider
	return AiProvider.model_validate(dict(CONFIG.addons.ai.providers[pid]))


def split_ref(ref):
	"""``(provider id, model)`` of a model reference: the one resolver of every model the ai task is given.

	- ``<provider>/<model>`` where ``<provider>`` is a configured provider id: that provider, and the rest as the
	  model, slashes included (``work/openai/gpt-x`` -> ``work``, ``openai/gpt-x``). A configured id wins over a
	  LiteLLM route of the same name: a provider named ``openai`` serves ``openai/gpt-x``.
	- ``default/<model>`` with no provider named ``default``: the addons.ai settings, and the rest as the model.
	- Anything else (a bare model, or an unknown first segment such as a LiteLLM route): ``default_provider`` when it
	  is a configured id, with the WHOLE reference as the model; else the addons.ai settings (id ''), as before.
	"""
	ai = CONFIG.addons.ai
	providers = ai.providers or {}
	head, sep, rest = (ref or '').partition('/')
	if sep and head in providers:
		return head, rest
	if sep and head == SETTINGS_ID:
		return '', rest
	return (ai.default_provider if ai.default_provider in providers else ''), ref or ''


def provider_route(entry):
	"""``(LiteLLM route, default API base)`` of a provider entry's type: a registry gateway, else a LiteLLM provider."""
	from secator.ai.setup import load_ai_providers
	kind = entry.type or ''
	gateway = next((g for g in load_ai_providers() if g['name'] == kind), None) if kind else None
	if gateway:
		return gateway.get('litellm_provider') or 'openai', gateway['api_base']
	return kind, ''


def routed(route, model):
	"""``model`` with the LiteLLM route prefix (``ollama/llama3``); as is without a route or when it has it."""
	return model if not route or model.startswith(f'{route}/') else f'{route}/{model}'


def login_hint(pid):
	return f'sign {pid} in again from `secator ai --setup` (Providers)'


def _provider_target(pid, name):
	p = provider(pid)
	route, base = provider_route(p)
	model = routed(route, name or p.default_model)
	base = (p.api_base or base or '').rstrip('/') or None
	from secator.ai.endpoint import _normalize_api_base
	if base and _normalize_api_base(base)[1]:  # never send a credential in clear to a remote host
		return Target(model, None, None, None, pid, f'provider {pid!r}: {_normalize_api_base(base)[1]}')
	if p.auth == 'oauth2':
		settings = (p.oauth2_endpoint, p.oauth2_client_id, p.oauth2_client_secret, p.oauth2_scope)
		problem = '' if all(settings[:3]) else f'provider {pid!r} is not logged in: {login_hint(pid)}'
		if not problem and not base:
			problem = f'provider {pid!r} uses OAuth2 but has no api_base: set addons.ai.providers.{pid}.api_base'
		elif not problem and _normalize_api_base(p.oauth2_endpoint)[1]:
			problem = f'provider {pid!r}: oauth2_endpoint must be https:// (http:// only for a bare localhost host)'
		return Target(model, base, None, settings, pid, problem)
	if p.auth == 'none':
		# An explicit placeholder: with no key, LiteLLM would send an ambient one (OPENAI_API_KEY...) to this base.
		return Target(model, base, NO_AUTH_KEY, None, pid)
	key = p.api_key or (os.environ.get(p.api_key_env) if p.api_key_env else '') or None
	problem = ''
	if not key and p.api_key_env:
		problem = f'no API key for provider {pid!r}: export {p.api_key_env}, or {login_hint(pid)}'
	elif not key and not base:  # a custom base may need no key (e.g. a local server)
		missing = [k for k in _missing_env(model) if k != 'OLLAMA_API_BASE']  # LiteLLM defaults it to localhost
		if missing:
			problem = f'no API key for provider {pid!r}: export {" or ".join(missing)}, or {login_hint(pid)}'
	return Target(model, base, key, None, pid, problem)


def _missing_env(model):
	"""The env vars LiteLLM needs for ``model``'s provider and does not find."""
	import litellm
	try:
		return litellm.validate_environment(model).get('missing_keys') or []
	except Exception:  # noqa: BLE001 - an unknown route: the call itself reports it
		return []


def _route_of(model):
	"""The LiteLLM provider of ``model`` ('' when LiteLLM cannot tell)."""
	import litellm
	try:
		return litellm.get_llm_provider(model)[1] if model else ''
	except Exception:  # noqa: BLE001 - an unknown model
		return model.partition('/')[0] if '/' in model else ''


def resolve_model(ref, api_base=None, api_key=None):
	"""The ``Target`` of a model reference.

	A provider's model gets that provider's endpoint and credentials, never ``api_base`` / ``api_key`` (those of the
	run, for the addons.ai settings): a key is only ever sent to the endpoint it was configured for.
	"""
	from secator.ai import endpoint
	pid, name = split_ref(ref)
	_warn_legacy(pid)
	if pid:
		return _provider_target(pid, name)
	oauth2 = None
	if endpoint._uses_oauth2(api_base, api_key):
		ai = CONFIG.addons.ai
		oauth2 = (ai.oauth2_endpoint, ai.oauth2_client_id, ai.oauth2_client_secret, ai.oauth2_scope)
	return Target(name, api_base or None, api_key or None, oauth2)


def litellm_model(ref):
	"""The model LiteLLM knows ``ref`` as (for its metadata: window, price); ``ref`` when no provider serves it."""
	try:
		pid, name = split_ref(ref)
		return routed(provider_route(provider(pid))[0], name) if pid else name
	except Exception:  # noqa: BLE001 - metadata lookups never fail on a reference
		return ref


def ref_of(pid, model):
	"""The reference of ``model`` on provider ``pid`` ('' = the addons.ai settings)."""
	return f'{pid or SETTINGS_ID}/{model}'


def configured_providers():
	"""``{id: info}`` of every provider a model can be picked from: the configured ones, then the addons.ai settings.

	``info``: type, auth, status (``ready``, ``not logged in``, ``missing key``), hint, default model, models.
	"""
	ai = CONFIG.addons.ai
	out = {}
	for pid in ai.providers or {}:
		p = provider(pid)
		target = _provider_target(pid, p.default_model or 'x')
		status = 'ready' if not target.problem else 'not logged in' if p.auth == 'oauth2' else 'missing key'
		out[pid] = {
			'type': p.type or '-', 'auth': p.auth, 'status': status, 'hint': target.problem,
			'default': p.default_model, 'models': list(p.models or [])}
	if SETTINGS_ID not in out:
		oauth2 = bool(ai.oauth2_endpoint and ai.api_base and not ai.api_key)
		refs = dict.fromkeys((ai.default_model, ai.intent_model, ai.fallback_model))
		# Their own model ids (`default/<model>` without its prefix); those of a named provider are listed under it.
		models = [split_ref(m)[1] for m in refs if m and not split_ref(m)[0]]
		default = split_ref(ai.default_model)[1] if ai.default_model and not split_ref(ai.default_model)[0] else ''
		route = _route_of(ai.default_model)
		missing = [] if ai.api_key or ai.api_base or not ai.default_model else _missing_env(ai.default_model)
		# No hint (that blocks a pick): a run may bring its own key (--api-key); the agent checks the switch.
		out[SETTINGS_ID] = {
			'type': route or ('openai' if ai.api_base else '-'), 'auth': 'oauth2' if oauth2 else 'token',
			'status': 'missing key' if missing else 'ready', 'hint': '', 'default': default, 'models': models}
	return out


def list_models(pid, timeout=5, live=True):
	"""``(models, live)``: the model ids of provider ``pid`` (without the provider id), and whether they were listed
	live. Asks the provider's list-models endpoint first (unless ``live`` is False); on any failure, its static list
	(``models``, else LiteLLM's catalog of its route). Never raises."""
	from secator.ai import endpoint
	from secator.ai.setup import _list_provider_models, _provider_catalog, fetch_openai_compatible_models
	info = configured_providers()[pid]
	static = list(dict.fromkeys(m for m in (info['default'], *info['models']) if m))
	if pid == SETTINGS_ID and SETTINGS_ID not in (CONFIG.addons.ai.providers or {}):
		return static, False
	route = provider_route(provider(pid))[0]
	if live:
		target = _provider_target(pid, info['default'] or 'x')
		try:
			key = endpoint._oauth2_tokens.get(settings=target.oauth2) if target.oauth2 else target.api_key
			if target.api_base:
				ids = fetch_openai_compatible_models(target.api_base, key or '', timeout=timeout)
			else:
				ids = _list_provider_models(route, key) if route else None
			if ids:
				return [i[len(route) + 1:] if route and i.startswith(f'{route}/') else i for i in ids], True
		except Exception:  # noqa: BLE001 - listing is best effort: the static list stands in
			pass
	if not static and route:
		static = [m[len(route) + 1:] if m.startswith(f'{route}/') else m for m in _provider_catalog(route)]
	return static, False


def _legacy_entry(ai):
	"""The provider entry the deprecated addons.ai keys of ``ai`` amount to; {} when none is set."""
	values = {key: ai[key] for key in LEGACY_KEYS if key in ai and ai[key]}
	if not values:
		return {}
	oauth2 = bool(values.get('oauth2_endpoint') and not values.get('api_key'))
	# type '': the models keep the route they are written with (`openai/qwen` on the API base), as before.
	return {'type': '', 'auth': 'oauth2' if oauth2 else 'token', **values}


def _warn_legacy(pid):
	"""Once per process: the deprecated addons.ai keys in use, or set next to the provider that overrides them."""
	from secator.output_types import Warning
	from secator.rich import console
	ai = CONFIG.addons.ai
	keys = [f'addons.ai.{key}' for key in LEGACY_KEYS if ai[key]]
	if not keys or pid in _warned:
		return
	_warned.add(pid)
	if pid:
		console.print(Warning(message=(
			f'{", ".join(keys)} {"is" if len(keys) == 1 else "are"} set next to addons.ai.providers: provider {pid!r} '
			f'serves this model with its own settings (addons.ai.providers.{pid}.*). Remove the deprecated keys.')))
	else:
		console.print(Warning(message=(
			f'{", ".join(keys)} {"is" if len(keys) == 1 else "are"} deprecated: set addons.ai.providers.<id>.'
			f'{LEGACY_KEYS[0]} etc. instead (`secator ai --setup`, Providers). Kept working for now.')))


def migrate_legacy_config(config=CONFIG):
	"""Move the deprecated addons.ai keys of the user's config FILE to ``addons.ai.providers.default``, once.

	Only the file's own values move (never values set through environment variables), as they are: secrets
	included. The file is backed up first (``config.yml.bak-<timestamp>``). Skipped in a worker, for a file that
	cannot be written, when providers are set, and when one of those keys is also set through the environment: the
	keys then keep working as read. The OAuth2 token cache is keyed by the client settings, which do not change,
	so a fetched token stays in use.
	Returns the backup path, or None when nothing was migrated.
	"""
	import shutil
	import time
	from secator.definitions import IN_WORKER
	from secator.output_types import Info
	from secator.rich import console
	path = getattr(config, '_path', None)
	partial = getattr(config, '_partial', None)
	path = str(path or '')
	writable = os.path.isfile(path) and os.access(path, os.W_OK) and os.access(os.path.dirname(path) or '.', os.W_OK)
	if IN_WORKER or partial is None or not writable:
		return None
	ai = partial['addons']['ai'] if 'addons' in partial and 'ai' in partial['addons'] else {}
	entry = _legacy_entry(ai)
	if not entry or ('providers' in ai and ai['providers']) or config.addons.ai.providers:
		return None
	if any(f'SECATOR_ADDONS_AI_{key.upper()}' in os.environ for key in LEGACY_KEYS):
		return None  # environment overrides of these keys: the file is left as is, read as before
	backup = f'{path}.bak-{time.strftime("%Y%m%d%H%M%S")}'
	with open(path, 'rb') as src, os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as out:
		shutil.copyfileobj(src, out)  # created 0600: the secrets are never readable by others
	for key in LEGACY_KEYS:
		ai.pop(key, None)
		config.addons.ai[key] = ''
	config.set('addons.ai.providers', {SETTINGS_ID: entry})
	if 'default_provider' not in ai or not ai['default_provider']:
		config.set('addons.ai.default_provider', SETTINGS_ID)
	config.save()
	console.print(Info(message=(
		f'AI config migrated: addons.ai.{{{",".join(k for k in LEGACY_KEYS if k in entry)}}} moved to '
		f'addons.ai.providers.{SETTINGS_ID} (the default provider). Backup: {backup}')))
	return backup
