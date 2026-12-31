"""The `ai --setup` wizard: pick a provider, sign in, choose a model."""
import json
import os
import re

from rich.markup import escape

from secator.ai.endpoint import OAuth2TokenCache, _normalize_api_base, _ssl_verify
from secator.ai.check import check_ai, ping_model
from secator.ai.llm import _model_info
from secator.config import CONFIG, mask_secret, mask_url
from secator.rich import console, maybe_status


def default_oauth2_token_url(api_base):
	"""Suggested OAuth2 token URL for an API base: its origin + ``/oauth2/token`` ('' without a base).

	Only a prefilled suggestion for setup: never used as a runtime fallback, so the client
	secret is only ever sent to a token URL the user set explicitly.

	``https://company.com/v1`` -> ``https://company.com/oauth2/token``.
	"""
	from urllib.parse import urlsplit
	parts = urlsplit((api_base or '').strip())
	if not parts.scheme or not parts.netloc:
		return ''
	host = parts.netloc.rpartition('@')[2]  # never carry userinfo into the token URL
	return f'{parts.scheme}://{host}/oauth2/token'


def fetch_openai_compatible_models(api_base, api_key, timeout=15):
	"""List model ids from an OpenAI-compatible endpoint's ``/models`` route.

	A custom base may or may not already include ``/v1``, so try ``{base}/models``
	then ``{base}/v1/models``. Returns a sorted list of model-id strings; raises on
	network / auth / parse failure so the caller can fall back to manual entry.

	TLS verification follows ``SSL_VERIFY`` (same knob as the inference call), so a
	gateway with a self-signed cert lists models iff it also runs.
	"""
	from secator.requests import requests
	verify = _ssl_verify()
	if not verify:
		# Silence the per-request urllib3 InsecureRequestWarning spam at setup time.
		import urllib3
		urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
	base = (api_base or '').rstrip('/')
	candidates = [f'{base}/models']
	if not base.endswith('/v1'):
		candidates.append(f'{base}/v1/models')
	headers = {'Authorization': f'Bearer {api_key}', 'Accept': 'application/json'}
	last_err = None
	for url in candidates:
		try:
			resp = requests.get(url, headers=headers, timeout=timeout, verify=verify)
			resp.raise_for_status()
			data = resp.json()
		except Exception as e:  # noqa: BLE001 - try the next candidate, surface at the end
			last_err = e
			continue
		items = data.get('data') if isinstance(data, dict) else data
		ids = sorted({
			str(m['id']) for m in (items or [])
			if isinstance(m, dict) and m.get('id')
		})
		if ids:
			return ids
		last_err = ValueError(f'no models listed at {url}')
	raise last_err or ValueError('could not list models from the endpoint')


def load_ai_providers():
	"""Named OpenAI-compatible providers offered in `ai --setup`, on top of LiteLLM.

	Merges a bundled registry (``secator/ai/providers.json``) with an optional user
	file (``<SECATOR_DIRS_DATA>/ai_providers.json``); the user file overrides bundled
	entries by ``name``. This lets any gateway/router be added by a small JSON entry —
	no code. Per-entry schema: ``name``, ``label``, ``api_base`` (https, OpenAI-compatible),
	optional ``docs``, ``key_hint`` and ``litellm_provider`` (native LiteLLM route used as the
	model prefix instead of ``openai/``). A malformed/missing file is skipped, never fatal.
	"""
	from pathlib import Path
	providers = {}
	bundled = Path(__file__).parent / 'providers.json'
	user = Path(str(CONFIG.dirs.data)) / 'ai_providers.json'
	for path in (bundled, user):
		try:
			if not path.exists():
				continue
			data = json.loads(path.read_text())
			for p in data.get('providers', []):
				if not (isinstance(p, dict) and p.get('name') and p.get('api_base')):
					continue
				# SECURITY: a registry entry's base must pass the SAME https-or-localhost
				# rule as a hand-entered base - else an http://remote/v1 entry would ship
				# the Bearer key in cleartext when selected.
				norm, err = _normalize_api_base(p['api_base'])
				if err:
					console.print(f"[dim]  (skipped provider {p['name']}: {err})[/]")
					continue
				providers[p['name']] = {**p, 'api_base': norm}
		except Exception as e:  # noqa: BLE001 - a bad provider file must not break setup
			console.print(f"[dim]  (skipped provider file {path}: {e})[/]")
	return list(providers.values())


# Short, well-known tokens to upper-case (not Title-case) when prettifying a
# snake_case provider id (so `vertex_ai` -> "Vertex AI", not "Vertex Ai").
_PROVIDER_ACRONYMS = {'ai', 'aws', 'gcp', 'api', 'llm', 'xai', 'ibm', 'hf'}


def pretty_provider(provider_id):
	"""snake_case / kebab-case provider id -> Normal Case, Capitalized.

	e.g. ``vertex_ai`` -> ``Vertex AI``, ``text-completion-openai`` -> ``Text Completion Openai``.
	"""
	return ' '.join(
		w.upper() if w in _PROVIDER_ACRONYMS else w.capitalize()
		for w in str(provider_id).replace('-', '_').split('_') if w
	) or str(provider_id)


# Model modes (litellm metadata) that are NOT text chat: such models are hidden from
# `ai --setup`, and so are providers whose every known model is one of these.
_NON_CHAT_MODES = {
	'audio_transcription', 'audio_speech', 'image_generation', 'embedding',
	'rerank', 'moderation',
}


# Rows the model table prints at once; `+` prints the next ones, filtering narrows the list.
_MODEL_ROWS = 40


# Credential fields of the `ai --setup` state, and the config key each one is saved to.
_CRED_KEYS = {
	'api_key': 'api_key', 'endpoint': 'oauth2_endpoint', 'client_id': 'oauth2_client_id',
	'client_secret': 'oauth2_client_secret', 'scope': 'oauth2_scope',
}


class _Back(Exception):
	"""A setup prompt got ``b`` (or Esc in a menu): go back one step."""


class _Quit(Exception):
	"""A setup prompt got ``q``: leave without saving."""


def _tty():
	import sys
	return sys.stdin.isatty()


def _ask(label, default=None, password=False, enter=None, help=None):
	"""Prompt once; Enter returns ``default``. ``b`` and ``q`` raise :class:`_Back` / :class:`_Quit`.

	``enter`` says what Enter does (``[Enter = keep …]``, e.g. with a masked secret); ``''`` hides it.
	"""
	from rich.prompt import Prompt
	if help:
		console.print(f"  [dim]{help}[/]")
	if enter is None and default:
		enter = f'keep {default}'
	hint = f" [dim]\\[Enter = {escape(enter)}][/]" if enter else ''
	raw = Prompt.ask(f"  [bold cyan]{label}[/]{hint}", default=default, show_default=False, password=password)
	value = (raw or '').strip()
	if value.lower() in ('b', 'back'):
		raise _Back
	if value.lower() in ('q', 'quit', 'exit'):
		raise _Quit
	return value


def _yes(label, default):
	answer = _ask(f"{label} [dim]({'Y/n' if default else 'y/N'})[/]", default='y' if default else 'n', enter='')
	return answer.lower().startswith('y')


def _choose(title, options, default=0):
	"""Pick one of ``options`` (labels): arrow keys on a terminal, a numbered prompt otherwise."""
	if _tty():
		from secator.rich import InteractiveMenu
		menu = InteractiveMenu(
			f"  [bold]{title}[/]", [{'label': o} for o in options], selected=default,
			description='Esc = back · Ctrl+C = quit')
		picked = menu.show()
		if picked is None:
			raise _Quit if menu.interrupted else _Back  # Ctrl+C quits, Esc goes back
		return picked[0]
	console.print(f"  [bold]{title}[/]")
	for i, option in enumerate(options, 1):
		console.print(f"    [cyan]{i}[/] {option}")
	while True:
		raw = _ask('Choice', default=str(default + 1), enter=options[default])
		if raw.isdigit() and 1 <= int(raw) <= len(options):
			return int(raw) - 1
		match = [i for i, o in enumerate(options) if raw.lower() in o.lower()]
		if len(match) == 1:
			return match[0]
		console.print(f"  [yellow]Type a number from 1 to {len(options)}.[/]")


def _short_error(e, *secrets, limit=300):
	"""The provider's error as one capped line, without a traceback or secrets, escaped for rich markup."""
	detail = None
	try:
		err = e.response.json().get('error')
		detail = err.get('message') if isinstance(err, dict) else err
	except Exception:  # noqa: BLE001 - not an HTTP error with a JSON body
		pass
	msg = ' '.join(f'{e} ({detail})'.split() if detail else str(e).split()) or type(e).__name__
	for secret in secrets:
		if secret:
			msg = msg.replace(secret, mask_secret(secret))
	return escape(msg if len(msg) <= limit else msg[:limit] + '…')


def _explain_error(e, state, *secrets):
	"""A short, actionable message: a rejected key or token says so, with the provider's docs."""
	status = getattr(getattr(e, 'response', None), 'status_code', None)
	if status is None:
		found = re.search(r'\b(401|403)\b', str(e))
		status = int(found.group(1)) if found else None
	if status in (401, 403):
		if state['cred']['method'] == 'oauth2' and not state.get('token'):
			return f"Client ID / secret rejected by the token URL ({status})."
		what = 'OAuth2 token' if state['cred']['method'] == 'oauth2' else 'Key'
		docs = state['gateway'].get('docs')
		return f"{what} rejected by {state['label']} ({status})." + (f" Check it at {escape(docs)}" if docs else '')
	return f"{state['label']} said: {_short_error(e, *secrets)}"


def _is_chat_model(model):
	return _model_info(model).get('mode') not in _NON_CHAT_MODES


def _chat_capable(provider):
	"""Keep a provider unless EVERY model with known metadata is non-chat.

	Lenient on purpose: providers whose models carry no mode metadata (gateways, newer
	vendors) are kept; only pure audio/image/embedding vendors (polly, deepgram, voyage...)
	are dropped from the list."""
	import litellm
	modes = [m for m in (_model_info(n).get('mode') for n in litellm.models_by_provider.get(provider, [])) if m]
	return not modes or any(m not in _NON_CHAT_MODES for m in modes)


def _with_route(route, model_id):
	return model_id if model_id.startswith(f'{route}/') else f'{route}/{model_id}'


def _same_model(model, saved):
	"""Whether ``model`` is the saved model, which may lack its provider prefix (``claude-x``)."""
	return bool(saved) and saved in (model, model.split('/', 1)[-1])


def _provider_catalog(provider):
	"""The models bundled with LiteLLM for ONE provider (its price table)."""
	import litellm
	return sorted({_with_route(provider, m) for m in litellm.models_by_provider.get(provider, [])})


def _list_provider_models(provider, api_key):
	"""Live model ids of a LiteLLM provider, or ``None`` when LiteLLM cannot list them.

	Uses the provider lister behind ``litellm.get_valid_models(check_provider_endpoint=True)``
	directly: ``get_valid_models`` turns every failure, a rejected key included, into an empty
	list, while the wizard must tell the user why. Raises on failure.
	"""
	from litellm.types.utils import LlmProviders
	from litellm.utils import ProviderConfigManager
	try:
		lister = ProviderConfigManager.get_provider_model_info(model=None, provider=LlmProviders(provider))
	except ValueError:
		return None
	if lister is None:
		return None
	try:
		ids = lister.get_models(api_key=api_key or None)
	except NotImplementedError:  # e.g. vertex_ai: has a lister class without a listing
		return None
	return sorted({_with_route(provider, m) for m in ids})


def _newest_first(models):
	"""Alphabetical by family, highest version first within it (``gpt-5`` before ``gpt-4o``)."""
	return sorted(models, key=lambda m: [-int(t) if t.isdigit() else t for t in re.split(r'(\d+)', m.lower())])


def _fmt_price(per_token):
	return f'${per_token * 1e6:,.2f}' if isinstance(per_token, (int, float)) else '—'


def _fmt_ctx(tokens):
	if not isinstance(tokens, int) or tokens <= 0:
		return '—'
	return f'{tokens / 1e6:g}M' if tokens >= 1e6 else f'{tokens // 1000}k' if tokens >= 1000 else str(tokens)


def _fmt_flag(value):
	return {True: '✓', False: '✗'}.get(value, '—')


def _print_models(models, default=None, title='', start=0, rows=_MODEL_ROWS):
	"""Print ``models`` as a numbered table: context, price per 1M tokens, tool / reasoning support.

	Prints one page of ``rows`` from ``start``; numbers continue across pages. Returns how many rows are now shown.
	"""
	from rich.table import Table
	table = Table(box=None, padding=(0, 1), header_style='dim')
	table.add_column('#', justify='right', style='dim')
	table.add_column('Model')
	for col in ('Context', 'In $/1M', 'Out $/1M'):
		table.add_column(col, justify='right')
	table.add_column('Tools', justify='center')
	table.add_column('Reasoning', justify='center')
	end = min(len(models), start + rows)
	for i, m in enumerate(models[start:end], start + 1):
		info = _model_info(m)
		route, _, rest = m.rpartition('/')
		name = f'[dim]{escape(route)}/[/]{escape(rest)}' if route else escape(m)
		if m == default:
			name = f'[bold cyan]{escape(m)}[/] [cyan]● current[/]'
		table.add_row(
			str(i), name, _fmt_ctx(info.get('max_input_tokens')),
			_fmt_price(info.get('input_cost_per_token')), _fmt_price(info.get('output_cost_per_token')),
			_fmt_flag(info.get('supports_function_calling')), _fmt_flag(info.get('supports_reasoning')),
		)
	if not start:
		console.print(f"  [dim]{len(models)} model{'s' if len(models) != 1 else ''}{escape(title)}[/]")
	console.print(table, highlight=False)
	if end < len(models):
		more = len(models) - end
		console.print(f"  [dim]… {more} more: type + to show the next {min(more, _MODEL_ROWS)}, or text to filter.[/]")
	return end


def _pick_model(models, route, default=None, label='Model', shown=None):
	"""Choose a model by number, id or filter text; Enter keeps ``default``. Returns ``(model, shown)``.

	With no ``models`` (nothing could be listed), any typed id is accepted; otherwise an unlisted
	id is used after a confirmation. ``+`` prints the next page of the current list. ``shown`` is the
	rows already on screen (numbers refer to them); without it the first page is printed. The
	returned ``shown`` is the rows on screen once the model is chosen.
	"""
	keep = f"keep {default.split('/', 1)[-1]}" if default else None
	if not models:
		while True:
			raw = _ask(f"{label} id", default=default, enter=keep, help='Type the model id, e.g. my-model.')
			if raw:
				return (raw if raw == default else _with_route(route, raw)), []
	# `listed` is the list being paged (all models or the last filter's matches); its first `end` rows are on screen.
	if shown is None:
		listed, end = models, _print_models(models, default)
	else:
		# Rows from the top of the full list (not a filter's matches): `+` pages on through all models.
		listed, end = (models if shown == models[:len(shown)] else shown), len(shown)
	while True:
		raw = _ask(label, default=default, enter=keep, help='Type a number, an id, or text to filter the list.')
		if not raw:
			listed, end = models, _print_models(models)
			continue
		if raw == default:
			return default, listed[:end]
		if raw == '+':
			if end < len(listed):
				end = _print_models(listed, default, start=end)
			else:
				console.print(f"  [dim]All {len(listed)} rows are shown: type text to filter.[/]")
			continue
		# A number picks a shown row; any other number is filter text (e.g. "405").
		if raw.isdigit() and 1 <= int(raw) <= end:
			return listed[int(raw) - 1], listed[:end]
		low = raw.lower()
		exact = [m for m in models if low in (m.lower(), m.split('/', 1)[-1].lower())]
		if exact:
			return exact[0], listed[:end]
		matches = [m for m in models if low in m.lower()]
		# Filter text picks its only match; a full id (with a "/") must match exactly.
		if len(matches) == 1 and '/' not in raw:
			return matches[0], listed[:end]
		# Not listed (e.g. newer than LiteLLM's bundled list): the typed id can still be used.
		if len(matches) == 1:
			listed, end = matches, _print_models(matches, default, f' matching "{raw}"')
		if len(matches) <= 1:
			if _yes(f'"{escape(raw)}" is not listed. Use it as the model id?', default=False):
				return _with_route(route, raw), listed[:end]
			continue
		listed, end = matches, _print_models(matches, default, f' matching "{raw}"')


def _settings_rows(state):
	"""The settings of ``state`` as (name, value) rows, secrets masked."""
	cred = state['cred']
	rows = [('Provider', state['label'])]
	if state['base']:
		rows.append(('API base', escape(mask_url(state['base']))))
	if cred['method'] == 'oauth2':
		rows += [
			('Auth', 'OAuth2 client credentials'), ('Client ID', escape(cred['client_id'])),
			('Client secret', escape(mask_secret(cred['client_secret']))), ('Token URL', escape(mask_url(cred['endpoint']))),
		]
	else:
		rows.append(('API key', escape(mask_secret(cred['api_key'])) if cred['api_key'] else "[dim]provider's env vars[/]"))
	return rows + [('Model', escape(state['model'] or 'not set')), ('Intent model', escape(state['intent'] or 'not set'))]


def _print_panel(title, rows, style='cyan'):
	from rich.panel import Panel
	from rich.table import Table
	grid = Table.grid(padding=(0, 2))
	grid.add_column(style='dim')
	grid.add_column()
	for name, value in rows:
		grid.add_row(name, value)
	console.print()
	console.print(Panel(grid, title=f'[bold]{title}[/]', title_align='left', border_style=style, expand=False))


def _step_header(state, title):
	num, total = state['step']
	step = f"[bold cyan]Step {num} of {total}[/] [dim]·[/] " if total > 1 else ''
	console.print(f"\n  {step}[bold]{title}[/]  [dim]b = back · q = quit[/]")


def _provider_entries():
	"""Every provider offered: LiteLLM's (on their default base), the registry gateways, a custom base."""
	import litellm
	gateways = load_ai_providers()
	# A registry gateway named like a LiteLLM provider (e.g. openrouter) is listed once, as the gateway.
	names = {g['name'] for g in gateways}
	lite = sorted(p for p in litellm.models_by_provider if p not in names and _chat_capable(p))
	return ([('lite', p, pretty_provider(p)) for p in lite]
	        + [('gateway', g, escape(g.get('label') or g['name'])) for g in gateways]
	        + [('custom', None, 'Custom')])


def _entry_state(entry, base=''):
	"""The provider part of the state for one entry (``base`` only matters for a custom one)."""
	kind, val, label = entry
	if kind == 'lite':
		return {'kind': kind, 'label': label, 'gateway': {}, 'route': val, 'base': '', 'catalog': val}
	if kind == 'gateway':
		# Only a native route has a LiteLLM catalog of its own: a plain `openai/` gateway is not OpenAI.
		route = val.get('litellm_provider') or 'openai'
		return {'kind': kind, 'label': label, 'gateway': val, 'route': route, 'base': val['api_base'],
		        'catalog': val.get('litellm_provider')}
	return {'kind': kind, 'label': label, 'gateway': {}, 'route': 'openai', 'base': base, 'catalog': None}


def _saved_entry(entries, saved):
	"""The provider entry the saved config uses: same route on its default base, or the same base."""
	for entry in entries:
		kind, val, _ = entry
		if (kind == 'lite' and (val, '') == (saved['route'], saved['base'])) or (
				kind == 'gateway' and val['api_base'] == saved['base']):
			return entry
	return entries[-1] if saved['base'] else None


def _blank_cred(method='key'):
	return {'method': method, 'api_key': '', 'endpoint': '', 'client_id': '', 'client_secret': '', 'scope': ''}


def _same_target(state, saved):
	return (state['route'], state['base']) == (saved['route'], saved['base'])


def _step_menu(state, saved):
	"""Re-run: start from the saved setup and pick what to change ("Change model" by default)."""
	_print_panel('Current AI setup', _settings_rows(state))
	actions = [
		('Change model', [_step_model, _step_save]),
		('Change provider / API base', [_step_provider, _step_auth, _step_model, _step_intent, _step_save]),
		('Change credentials', [_step_auth, _step_save]),
		('Change intent model', [_step_intent, _step_save]),
		('Test configuration', [_step_test]),
		('Done', []),
	]
	picked = _choose('What do you want to change?', [a[0] for a in actions])
	steps = actions[picked][1]
	# OAuth2 without a saved token URL: the secret is only sent once the user confirmed one.
	cred = state['cred']
	if cred['method'] == 'oauth2' and not cred['endpoint'] and _step_save in steps and _step_auth not in steps:
		console.print("  [yellow]Your OAuth2 setup has no token URL yet: confirm it first.[/]")
		steps = [_step_auth] + steps
	return steps


def _step_provider(state, saved):
	"""Pick a LiteLLM provider (default base), a gateway from the registry, or a custom base."""
	from rich.columns import Columns
	_step_header(state, 'Provider')
	entries = _provider_entries()

	def show(subset):
		cells = [f"[dim]{i:>3}[/] {label}" for i, (kind, _, label) in subset if kind == 'lite']
		if cells:
			console.print(Columns(cells, column_first=True, padding=(0, 2)))
		for i, (kind, val, label) in subset:
			if kind == 'gateway':
				console.print(f"  [dim]{i:>3}[/] {label} [dim]· gateway · {escape(val['api_base'])}[/]")
			elif kind == 'custom':
				console.print(f"  [dim]{i:>3}[/] {label} [dim]· your own OpenAI-compatible URL[/]")

	current = _saved_entry(entries, saved)
	default = current[2] if current else None
	numbered = list(enumerate(entries, 1))
	show(numbered)
	while True:
		raw = _ask('Provider', default=default, help='Type a number, or text to filter the list.')
		if raw.isdigit() and 1 <= int(raw) <= len(entries):
			entry = entries[int(raw) - 1]
			break
		matches = [(i, e) for i, e in numbered if raw and raw.lower() in e[2].lower()]
		exact = [e for _, e in matches if e[2].lower() == raw.lower()]
		if len(matches) == 1 or exact:
			entry = exact[0] if exact else matches[0][1]
			break
		if matches:
			show(matches)
		else:
			console.print(f'  [yellow]No provider matches "{escape(raw)}".[/]')
	base = ''
	if entry[0] == 'custom':
		while True:
			base, err = _normalize_api_base(_ask(
				'API base URL', default=saved['base'] or None, enter=saved['base'] and f"keep {mask_url(saved['base'])}",
				help='The OpenAI-compatible URL, e.g. https://llm.example.com/v1'))
			if not err:
				break
			console.print(f"  [red]{err}[/]")
	state.update(_entry_state(entry, base))
	state.pop('models', None)
	state.pop('shown', None)
	# Never offer one endpoint's credentials to another one.
	state['cred'] = dict(saved['cred']) if _same_target(state, saved) else _blank_cred()


def _ask_key(state, cred):
	optional = state['kind'] == 'lite'
	keep = mask_secret(cred['api_key']) if cred['api_key'] else None
	help = 'Paste your API key.' + (" Leave empty to use the provider's environment variables." if optional else '')
	if state['gateway'].get('key_hint'):
		help += f" It usually starts with {escape(state['gateway']['key_hint'])}"
	while True:
		raw = _ask('API key', default=keep, password=_tty(), help=help)
		key = cred['api_key'] if keep and raw == keep else raw
		if key or optional:
			# Switching from OAuth2 to a key drops the OAuth2 settings (they would show as the method).
			dropped = {f: '' for f in _CRED_KEYS if f != 'api_key'} if cred['method'] == 'oauth2' else {}
			return {**cred, **dropped, 'method': 'key', 'api_key': key}
		console.print("  [red]This endpoint needs an API key.[/]")


def _ask_oauth2(state, cred):
	client_id = ''
	while not client_id:
		client_id = _ask('Client ID', default=cred['client_id'] or None, help='OAuth2 client credentials for this endpoint.')
	url = cred['endpoint'] or default_oauth2_token_url(state['base'])
	while True:
		endpoint, err = _normalize_api_base(_ask(
			'Token URL', default=url, enter=f'keep {mask_url(url)}',
			help='Where the client ID and secret are exchanged for an access token.'))
		if not err:
			break
		console.print(f"  [red]{err}[/]")
	# The saved secret is only ever sent to the token URL it was saved for (or, for an older setup
	# without one, to the default the user just confirmed in this prompt).
	saved_secret = cred['client_secret'] if endpoint == url else ''
	keep = mask_secret(saved_secret) if saved_secret else None
	secret = ''
	while not secret:
		raw = _ask('Client secret', default=keep, password=_tty())
		secret = saved_secret if keep and raw == keep else raw
	return {**cred, 'method': 'oauth2', 'client_id': client_id, 'client_secret': secret, 'endpoint': endpoint}


def _bearer(state):
	"""What authenticates the calls: the API key, or an OAuth2 access token fetched once."""
	cred = state['cred']
	if cred['method'] != 'oauth2':
		return cred['api_key']
	if not state.get('token'):
		with maybe_status('[bold cyan]Getting an OAuth2 token…[/]', spinner='dots'):
			state['token'] = OAuth2TokenCache._fetch(
				cred['endpoint'], cred['client_id'], cred['client_secret'], cred['scope'])[0]
	return state['token']


def _fetch_models(state):
	"""List the models live, which also checks the credentials. Raises on failure; ``None`` = no listing."""
	token = _bearer(state)
	with maybe_status(f"[bold cyan]Fetching models from {state['label']}…[/]", spinner='dots'):
		if state['kind'] == 'lite':
			return _list_provider_models(state['route'], token)
		return [f"{state['route']}/{i}" for i in fetch_openai_compatible_models(state['base'], token)]


def _set_models(state, live):
	models = [m for m in live if _is_chat_model(m)] if live is not None else None
	if not models and state['catalog']:  # nothing listed, or nothing to chat with in the listing
		models = _provider_catalog(state['catalog']) if state['catalog'] else []
		if models:
			console.print(f"  [dim]Showing LiteLLM's bundled list for {state['label']}.[/]")
	state['models'] = _newest_first(m for m in models or [] if _is_chat_model(m))
	state.pop('shown', None)


def _step_auth(state, saved):
	"""Credentials: an API key, or OAuth2 client credentials for a gateway / custom base."""
	_step_header(state, 'Credentials')
	cred = state['cred']
	method = 'key'
	if state['kind'] != 'lite':
		options = ['API key', 'OAuth2 (client ID + secret)']
		method = ('key', 'oauth2')[_choose('How do you sign in?', options, default=int(cred['method'] == 'oauth2'))]
	while True:
		new = _ask_oauth2(state, cred) if method == 'oauth2' else _ask_key(state, cred)
		state.update(cred=new, token=None)
		try:
			live = _fetch_models(state)
		except Exception as e:  # noqa: BLE001 - explained to the user, who retries or goes on
			console.print(f"  [red]✗ {_explain_error(e, state, new['api_key'], new['client_secret'], state.get('token'))}[/]")
			if _yes('Try again?', default=True):
				# Prefill what was typed, except the rejected secret: Enter keeps the saved one.
				same_url = new['endpoint'] == (cred['endpoint'] or default_oauth2_token_url(state['base']))
				cred = {**new, 'api_key': cred['api_key'], 'client_secret': cred['client_secret'] if same_url else ''}
				continue
			live = None
		else:
			what = 'OAuth2 token' if method == 'oauth2' else 'Key'
			if live and _bearer(state):
				console.print(f"  [green]✓ {what} accepted: {len(live)} model{'s' if len(live) != 1 else ''} available.[/]")
			elif live is None and _bearer(state):
				console.print(f"  [dim]{state['label']} does not list models: the {what.lower()} is checked at the end.[/]")
		_set_models(state, live)
		return


def _ensure_models(state):
	"""List the models with the saved credentials when no earlier step did (a quick re-run)."""
	if 'models' not in state:
		try:
			live = _fetch_models(state)
		except Exception as e:  # noqa: BLE001 - fall back to the bundled list
			cred = state['cred']
			console.print(f"  [yellow]{_explain_error(e, state, cred['api_key'], cred['client_secret'], state.get('token'))}[/]")
			live = None
		_set_models(state, live)


def _step_model(state, saved):
	_step_header(state, 'Model')
	_ensure_models(state)
	# Enter keeps the saved model when the provider did not change, listed or not.
	default = None
	if _same_target(state, saved) and saved['model']:
		default = next((m for m in state['models'] if _same_model(m, saved['model'])), saved['model'])
	state['model'], state['shown'] = _pick_model(state['models'], state['route'], default)


def _step_intent(state, saved):
	_step_header(state, 'Intent model')
	_ensure_models(state)
	# Enter keeps the saved intent model on the same provider, else follows the main model.
	default = state['model']
	if _same_target(state, saved) and saved['intent'] and not _same_model(state['model'], saved['intent']):
		default = next((m for m in state['models'] if _same_model(m, saved['intent'])), saved['intent'])
	# Right after the model step its table is still on screen: its numbers stay valid.
	state['intent'], state['shown'] = _pick_model(
		state['models'], state['route'], default, 'Intent model', shown=state.get('shown'))


def _step_test(state, saved):
	"""The saved setup answers a ping, as `secator ai --test` checks it."""
	console.print()
	check_ai()


def _step_save(state, saved):
	"""Verify what changed, then save it; on failure the saved setup is kept."""
	cred = state['cred']
	oauth2 = cred['method'] == 'oauth2'
	# OAuth2 keeps the saved API key until the user confirms its removal below.
	values = {key: cred[field] for field, key in _CRED_KEYS.items()}
	values.update(api_base=state['base'], api_key=saved['cred']['api_key'] if oauth2 else cred['api_key'])
	auth_changed = cred['method'] != saved['cred']['method'] or any(
		values[k] != (CONFIG.addons.ai[k] or '') for k in ('api_base', *_CRED_KEYS.values()))
	same = _same_target(state, saved)
	model = saved['model'] if same and _same_model(state['model'], saved['model']) else state['model']
	intent = saved['intent'] if same and _same_model(state['intent'], saved['intent']) else state['intent']
	roles = ((model, saved['model']), (intent, saved['intent']))
	checks = list(dict.fromkeys(new for new, old in roles if new and (auth_changed or new != old)))
	if not checks:
		console.print("\n  [green]✓ Nothing changed.[/]")
		return None
	console.print()
	failed, back_to = [], None
	state['token'] = None  # a fresh OAuth2 token: the one from listing may have expired meanwhile
	try:
		token = _bearer(state)
	except Exception as e:  # noqa: BLE001 - explained to the user, who decides
		console.print(f"  [red]✗ {_explain_error(e, state, cred['client_secret'])}[/]")
		failed, back_to = checks, _step_auth
	for m in checks if not failed else []:
		console.print(f"  [dim]Checking {escape(m)}…[/]")
		try:
			ping_model(m, api_base=state['base'], api_key=token)
			console.print(f"  [green]✓ {escape(m)} replied.[/]")
		except Exception as e:  # noqa: BLE001 - explained to the user, who decides
			failed.append(m)
			back_to = back_to or (_step_model if m == model else _step_intent)
			console.print(f"  [red]✗ {escape(m)}: {_explain_error(e, state, token, cred['client_secret'])}[/]")
	if failed:
		console.print("  [yellow]Your saved setup is unchanged.[/]")
		if _yes('Pick something else?', default=True):
			raise _Back(back_to)
		# OAuth2 settings are saved only once they worked: no "Save anyway" for them.
		if (oauth2 and auth_changed) or not _yes('Save anyway?', default=False):
			return None
	values.update(default_model=model, intent_model=intent)
	if oauth2 and os.environ.get('SECATOR_ADDONS_AI_API_KEY'):
		console.print("  [yellow]SECATOR_ADDONS_AI_API_KEY is set and overrides the config: unset it to use OAuth2.[/]")
	if oauth2 and auth_changed and values['api_key']:
		# Declined: nothing is saved. The key would win at runtime while the checks above used OAuth2,
		# and on a new base the old endpoint's key must never be saved with it.
		if not _yes('Remove the saved API key? OAuth2 is only used without one.', default=True):
			console.print("  [yellow]Nothing saved: the saved API key would still be used instead of OAuth2.[/]")
			return None
		values['api_key'] = ''
	for name, value in values.items():
		if value != (CONFIG.addons.ai[name] or ''):
			CONFIG.set(f'addons.ai.{name}', value)
	if not CONFIG.validate():
		console.print("  [red]The config did not validate: nothing saved.[/]")
		return None
	CONFIG.save()
	rows = _settings_rows({**state, 'model': model, 'intent': intent})
	if failed:
		rows.append(('Checked', '[red]✗ failed[/]'))
		_print_panel('Saved without a successful check', rows, style='yellow')
	else:
		rows.append(('Checked', '[green]✓ ' + ', '.join(escape(c) for c in checks) + '[/]'))
		_print_panel('✓ AI setup saved', rows, style='green')
	if '_path' in CONFIG:
		console.print(f"  [dim]Saved to {escape(str(CONFIG._path))}[/]")
	return model


def setup_ai():
	"""Entry point for ``ai --setup``: ``q``, Ctrl+C and EOF leave cleanly, saving nothing."""
	try:
		return _setup_ai_interactive()
	except (_Quit, KeyboardInterrupt, EOFError):
		console.print("\n  [yellow]Setup cancelled: nothing saved.[/]")
		return None


def _saved_setup():
	"""The saved AI setup, as the wizard state it starts from."""
	import litellm
	ai = CONFIG.addons.ai
	model = ai.default_model or ''
	try:
		route = litellm.get_llm_provider(model)[1] if model else ''
	except Exception:  # noqa: BLE001 - unknown model: no saved provider to match
		route = model.split('/')[0] if '/' in model else ''
	saved = {'model': model, 'intent': ai.intent_model or '', 'route': route, 'base': (ai.api_base or '').rstrip('/')}
	# Same precedence as the runtime: a saved API key wins over OAuth2 settings.
	cred = _blank_cred('oauth2' if ai.oauth2_client_id and not ai.api_key else 'key')
	cred.update({field: ai[key] or '' for field, key in _CRED_KEYS.items()})
	entry = _saved_entry(_provider_entries(), saved)
	provider = _entry_state(entry, saved['base']) if entry else _entry_state(('lite', route, pretty_provider(route)))
	# The provider entry's route wins (e.g. a registry `openrouter` route over an older `openai/` id),
	# so new picks get it; the saved model id itself is kept until the user picks another one.
	saved['route'] = provider['route']
	return {**saved, **provider, 'cred': cred}


def _setup_ai_interactive():
	"""Walk the setup steps. A first run goes through every step; a re-run starts from the saved
	setup and asks what to change ("Change model" by default).

	A known provider lists its models live from its own API when LiteLLM can, else from
	LiteLLM's bundled list; a gateway or custom base lists ``<base>/models``. ``b`` at any
	prompt goes back one step. Returns the saved model, or ``None`` when nothing was saved.
	"""
	saved = _saved_setup()
	cred = saved['cred']
	# Anything set (env-var keys included: a model was picked) is a re-run.
	first_run = not (saved['base'] or cred['api_key'] or cred['client_id'] or saved['model'])
	if first_run:
		console.print("\n  [bold cyan]AI setup[/] [dim]· pick a provider, sign in, choose a model.[/]")
		plan = [_step_provider, _step_auth, _step_model, _step_intent, _step_save]
	else:
		plan = [_step_menu]
	state, i = {}, 0
	while True:
		if i == 0:
			state = {**saved, 'cred': dict(cred)}
		state['step'] = (i if plan[0] is _step_menu else i + 1, len(plan) - (plan[0] is _step_menu) - 1)
		try:
			result = plan[i](state, saved)
		except _Back as back:
			# Back one step, or to the step named by the save step (e.g. the model that failed).
			target = back.args[0] if back.args else None
			if target and target not in plan:  # e.g. a rejected OAuth2 secret during a model-only re-run
				plan.insert(1, target)
			i = plan.index(target) if target in plan else max(i - 1, 0)
			continue
		if plan[i] is _step_menu:
			if not result:
				console.print("\n  [green]✓ Nothing changed.[/]")
				return None
			plan = [_step_menu] + result
		elif i == len(plan) - 1:
			return result
		i += 1


def _entry_name(entry):
	kind, val, label = entry
	return val['name'] if kind == 'gateway' else val or label


def print_providers():
	"""`secator ai --providers`: the providers the setup offers, the configured one marked with its credentials."""
	from rich.table import Table
	saved = _saved_setup()
	entries = _provider_entries()
	current = _saved_entry(entries, saved)
	cred = saved['cred']
	table = Table(header_style='dim')
	for col in ('Provider', 'Type', 'API base', 'Credentials'):
		table.add_column(col)
	for entry in entries:
		if entry[0] == 'custom' and entry != current:  # a setup choice, not a provider
			continue
		base = _entry_state(entry, saved['base'])['base']
		name, creds = escape(_entry_name(entry)), ''
		if entry == current:
			name = f'[bold cyan]{name}[/] [cyan]● current[/]'
			creds = escape(mask_secret(cred['api_key'])) if cred['api_key'] else "[dim]provider's env vars[/]"
			if cred['method'] == 'oauth2':
				creds = f"OAuth2 client {escape(cred['client_id'])}"
		kind = {'lite': 'LiteLLM', 'gateway': 'gateway', 'custom': 'custom'}[entry[0]]
		table.add_row(name, kind, escape(mask_url(base)) if base else '[dim]default[/]', creds)
	console.print(table, highlight=False)
	console.print('  [dim]Models of one: secator ai --models <provider> · change the provider: secator ai --setup[/]')


def print_models(provider=''):
	"""`secator ai --models [provider]`: LiteLLM's bundled models of a provider (the configured one by default)."""
	saved = state = _saved_setup()
	if provider:
		entry = next((e for e in _provider_entries() if e[0] != 'custom' and provider.lower() in (
			_entry_name(e).lower(), str(e[2]).lower())), None)
		if entry is None:
			raise ValueError(f'Unknown provider {escape(provider)!r}: see `secator ai --providers`.')
		state = _entry_state(entry)
	elif not (saved['route'] or saved['base']):
		raise ValueError('No AI provider configured: run `secator ai --setup`, or name one with --models <provider>.')
	if not state['catalog']:
		console.print(f"  [yellow]{state['label']} has no bundled model list: `secator ai --setup` lists its models live.[/]")
		return
	models = _newest_first(m for m in _provider_catalog(state['catalog']) if _is_chat_model(m))
	default = next((m for m in models if _same_model(m, saved['model'])), None) if _same_target(state, saved) else None
	_print_models(models, default, f" of {state['label']}", rows=len(models))
