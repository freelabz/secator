"""Named egress profiles and the `secator proxy setup` wizard.

A profile describes one way a run's traffic leaves the machine. A run selects one with
``--proxy <name>``; `configure_proxy()` (in runners/command.py) expands it.

Profile schema (stored under ``http.egress_profiles.<name>`` as a plain dict)::

	upstream: none | url | tor | free | pool | vpn   # where traffic exits
	url:      socks5://host:port                      # when upstream=url
	tor:      {mode: transport|socks}                 # when upstream=tor
	pool:     {source: provider|file|free, rotate: per-connection, path: proxies.txt}
	vpn:      {config: /etc/wireguard/exit.conf}
	enforce:  native | guard | sealed                 # L0 flag / L1 fail-closed / L2 fence
	policy:   transparent | scope                     # when enforce=sealed
	dns:      tunnel | tor | scope | system
	on_unsupported: skip | fail | drop

What resolves today (no privileges): upstream ``url`` / ``tor`` / ``free`` under
``enforce`` ``native``/``guard`` map to the connection-level proxy mechanics. Anything that
needs the netns egress fence (``enforce: sealed``, a ``policy``, or upstream
``none``/``pool``/``vpn``) is stored but refuses at runtime until the sealed egress backend
is available — it never silently sends traffic direct.
"""
from secator.config import CONFIG
from secator.rich import console

# Upstreams/enforcement levels the connection-level path can honour without the fence.
_FENCE_UPSTREAMS = ('none', 'pool', 'vpn')
_TOR_SOCKS = 'socks5://127.0.0.1:9050'

# Presets mirror the `secator proxy setup` design: a named path with sane defaults, simplest
# first. Each entry: label/tagline for the menu, the stored config, and the one input to ask.
PRESETS = {
	'noproxy': {
		'name': 'scoped',
		'label': 'No proxy',
		'tagline': 'Scan straight from this machine; just stay inside your declared scope.',
		'ask': None,
		'cfg': {'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope', 'dns': 'scope',
			'on_unsupported': 'skip'},
	},
	'tor': {
		'name': 'tor',
		'label': 'Tor',
		'tagline': 'Free, hides your IP, slow. Port scans and ping are skipped.',
		'ask': None,
		'cfg': {'upstream': 'tor', 'tor': {'mode': 'socks'}, 'enforce': 'guard', 'dns': 'tunnel',
			'on_unsupported': 'skip'},
	},
	'proxied': {
		'name': 'proxied',
		'label': 'Your own proxy',
		'tagline': 'You have a SOCKS5/HTTP proxy — paste its address; all traffic goes through it.',
		'ask': 'url',
		'cfg': {'upstream': 'url', 'url': 'socks5://127.0.0.1:1080', 'enforce': 'guard',
			'dns': 'tunnel', 'on_unsupported': 'skip'},
	},
	'rotating': {
		'name': 'rotating',
		'label': 'Rotating IPs',
		'tagline': 'A different exit IP per connection. Quality depends on your source.',
		'ask': 'pool',
		'cfg': {'upstream': 'pool', 'pool': {'source': 'provider', 'rotate': 'per-connection'},
			'enforce': 'sealed', 'policy': 'transparent', 'dns': 'tunnel', 'on_unsupported': 'skip'},
	},
}


# ---------#
# Helpers #
# ---------#
def get_profile(name):
	"""Return the profile dict for ``name`` (a plain dict), or None."""
	profiles = CONFIG.http.egress_profiles or {}
	profile = profiles.get(name)
	if profile is None:
		return None
	return profile.toDict() if hasattr(profile, 'toDict') else dict(profile)


def list_profiles():
	"""Return ``{name: profile_dict}`` for every saved egress profile."""
	profiles = CONFIG.http.egress_profiles or {}
	return {name: get_profile(name) for name in profiles}


def save_profile(name, cfg):
	"""Persist a profile to the user config."""
	CONFIG.set(f'http.egress_profiles.{name}', cfg)
	CONFIG.save()


def delete_profile(name):
	"""Remove a saved profile. Returns True if it existed."""
	if get_profile(name) is None:
		return False
	CONFIG.set(f'http.egress_profiles.{name}', None, strategy='remove')
	CONFIG.save()
	return True


def needs_fence(profile):
	"""True if the profile can only be honoured by the sealed egress (netns) fence."""
	return (
		profile.get('enforce') == 'sealed'
		or bool(profile.get('policy'))
		or profile.get('upstream') in _FENCE_UPSTREAMS
	)


def resolve_profile(profile):
	"""Map a profile to the connection-level proxy mechanics used by ``configure_proxy``.

	Returns a dict::

		{'proxy': <value for self.proxy, or None>,
		 'needs_fence': bool,            # requires the netns fence (not available yet)
		 'on_unsupported': 'skip'|'fail'|'drop',
		 'reason': str}                  # why the fence is needed (when needs_fence)

	``proxy`` is a legacy ``--proxy`` value the existing resolver understands: a
	``socks5://``/``http://`` URL, or ``'random'`` for a fetched free proxy.
	"""
	on_unsupported = profile.get('on_unsupported', 'skip')
	if needs_fence(profile):
		reason = {
			'none': 'the scope fence',
			'pool': 'the rotating-pool dispatcher',
			'vpn': 'the WireGuard/VPN tunnel',
		}.get(profile.get('upstream'), 'the sealed egress fence')
		return {'proxy': None, 'needs_fence': True, 'on_unsupported': on_unsupported,
			'reason': reason}
	upstream = profile.get('upstream')
	if upstream == 'url':
		proxy = profile.get('url') or None
	elif upstream == 'tor':
		proxy = _TOR_SOCKS
	elif upstream == 'free':
		proxy = 'random'
	else:
		proxy = None
	return {'proxy': proxy, 'needs_fence': False, 'on_unsupported': on_unsupported, 'reason': ''}


# --------#
# Wizard #
# --------#
def _tty():
	import sys
	return sys.stdin.isatty() and sys.stdout.isatty()


def _choose(title, options, default=0):
	"""Pick one of ``options`` (labels): an arrow-key menu on a TTY, a numbered prompt otherwise.

	Returns the chosen index.
	"""
	if _tty():
		from secator.rich import InteractiveMenu
		menu = InteractiveMenu(f'  [bold]{title}[/]', [{'label': o} for o in options], selected=default)
		picked = menu.show()
		return default if picked is None else picked[0]
	console.print(f'  [bold]{title}[/]')
	for i, option in enumerate(options, 1):
		console.print(f'    [cyan]{i}[/] {option}')
	from rich.prompt import IntPrompt
	while True:
		raw = IntPrompt.ask('  Choice', default=default + 1)
		if 1 <= raw <= len(options):
			return raw - 1
		console.print(f'  [yellow]Type a number from 1 to {len(options)}.[/]')


def run_setup():
	"""Interactive `secator proxy setup`: pick a path, fill sane defaults, save the profile."""
	import copy
	from rich.prompt import Prompt

	console.print('\n[bold]How should scan traffic leave this machine?[/]')
	keys = list(PRESETS.keys()) + ['advanced']
	labels = [f"{PRESETS[k]['label']} — [dim]{PRESETS[k]['tagline']}[/]" for k in PRESETS]
	labels.append('Advanced — [dim]choose upstream, enforcement and DNS yourself.[/]')
	idx = _choose('Pick a path', labels, default=2)
	key = keys[idx]

	if key == 'advanced':
		cfg, default_name = _advanced(), 'custom'
	else:
		preset = PRESETS[key]
		cfg = copy.deepcopy(preset['cfg'])
		default_name = preset['name']
		if preset['ask'] == 'url':
			cfg['url'] = Prompt.ask('  Proxy address', default=cfg.get('url', 'socks5://127.0.0.1:1080'))
		elif preset['ask'] == 'pool':
			src = ['provider', 'file', 'free'][_choose('Where the proxies come from',
				['a provider (token)', 'my list (a file)', 'free (low quality)'], default=0)]
			cfg['pool']['source'] = src
			if src == 'file':
				cfg['pool']['path'] = Prompt.ask('  Path to proxy list', default='proxies.txt')

	name = Prompt.ask('  Name this profile', default=default_name)
	save_profile(name, cfg)
	_report_saved(name, cfg)
	return name, cfg


def _advanced():
	"""Walk the full option set; returns a profile cfg dict."""
	upstream = ['none', 'url', 'tor', 'free', 'pool', 'vpn'][_choose('Go out through', [
		'Nothing — just stay in scope', 'One proxy I provide (SOCKS/HTTP)', 'Tor',
		'A fetched free proxy', 'Rotating pool (many proxies)',
		'WireGuard/VPN (routes raw tools too)'], default=1)]
	cfg = {'upstream': upstream}
	from rich.prompt import Prompt
	if upstream == 'url':
		cfg['url'] = Prompt.ask('  Proxy address', default='socks5://127.0.0.1:1080')
	elif upstream == 'tor':
		cfg['tor'] = {'mode': ['transport', 'socks'][_choose('Tor via',
			['Transparent (needs the fence)', 'SOCKS 9050'], default=1)]}
	elif upstream == 'free':
		pass
	elif upstream == 'pool':
		cfg['pool'] = {'source': ['provider', 'file', 'free'][_choose('Proxies come from',
			['a provider (token)', 'my list (a file)', 'free (low quality)'], default=0)],
			'rotate': 'per-connection'}
	elif upstream == 'vpn':
		cfg['vpn'] = {'config': Prompt.ask('  WireGuard config', default='/etc/wireguard/exit.conf')}

	cfg['enforce'] = ['sealed', 'guard', 'native'][_choose('How strict', [
		'Sealed fence — force everything (needs the fence) [L2]',
		'Fail-closed — proxy where possible, skip otherwise [L1]',
		'Just pass the flag to each tool [L0 — can leak]'], default=0)]
	if cfg['enforce'] == 'sealed':
		cfg['policy'] = ['transparent', 'scope'][_choose('The fence', [
			'Force all traffic through the proxy', 'No proxy — lock traffic to the targets'], default=0)]
	cfg['dns'] = ['tunnel', 'tor', 'scope', 'system'][_choose('DNS lookups', [
		'Through the tunnel/proxy', 'Over Tor', 'In-scope names only',
		'My system resolver (leaks)'], default=0)]
	cfg['on_unsupported'] = ['skip', 'fail', 'drop'][_choose("Tools it can't cover", [
		'Skip & log (recommended in workflows)', 'Fail the run',
		'Run it, drop & record stray packets'], default=0)]
	return cfg


def _report_saved(name, cfg):
	"""Print what was saved, the run command, and the key caveat."""
	flag = '--sealed' if cfg.get('enforce') == 'sealed' else '--proxy'
	console.print(f"\n[green]✓[/] Saved egress profile [bold]{name}[/].")
	console.print(f"  Use it with:  [bold cyan]secator w host-recon <target> {flag} {name}[/]")
	resolved = resolve_profile(cfg)
	if resolved['needs_fence']:
		from secator.egress import detect_backend
		backend = detect_backend()
		if backend['mode']:
			console.print("  [dim]Runs inside the sealed egress fence; traffic the upstream can't "
				"carry (raw scans, ICMP) is dropped + audited, never sent direct.[/]")
		else:
			console.print(
				f"  [yellow]Note:[/] the sealed egress fence is unavailable here ({backend['reason']}); "
				f"this profile refuses to run until that's resolved — it never sends traffic direct.")
	elif cfg.get('upstream') in ('tor', 'url', 'free'):
		console.print(
			"  [dim]Raw port scans (nmap -sS / masscan) and ping can't go through a proxy; "
			"they're skipped, not leaked.[/]")
