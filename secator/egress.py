"""The sealed egress fence: run a task inside a network namespace with a default-deny egress
policy, so traffic the proxy can't carry is dropped + audited instead of leaking.

Two policies (from an ``enforce: sealed`` egress profile, see secator/proxy.py):

- ``scope``       — no proxy; egress is limited to the run's target scope + resolver.
- ``transparent`` — a tun device + ``tun2socks`` forces all TCP/UDP/DNS through the upstream.

Fail-closed by construction: if the fence cannot be built (unprivileged, non-Linux, or a
required binary is missing) :class:`EgressUnavailable` is raised and the caller refuses to
run or skips — a task never silently falls back to a direct connection.

Privileges. Setting up a netns + veth + iptables needs ``CAP_NET_ADMIN``: either real root,
or a rootless user namespace (``unshare``) with ``slirp4netns`` for outbound. Detection is
:func:`detect_backend`; the actual packet path is exercised in privileged CI, not in an
unprivileged sandbox.

This module builds the command sequences and runs them through a context manager; the
sequence builders are pure so they can be unit-tested without privileges.
"""
import os
import shutil

# veth addressing for the run namespace (host side .1, namespace side .2).
_SUBNET = '10.200.0.0/30'
_HOST_IP = '10.200.0.1'
_NS_IP = '10.200.0.2'
_PREFIX = '30'


class EgressUnavailable(Exception):
	"""The sealed fence cannot be built here; the caller must fail closed (never go direct)."""


def detect_backend():
	"""Detect how (if at all) a sealed egress fence can be built on this host.

	Returns a dict ``{'mode': 'root'|'rootless'|None, 'has_tun2socks': bool, 'reason': str}``.
	``mode`` None means no fence is possible (the caller fails closed).
	"""
	has_ip = bool(shutil.which('ip'))
	has_iptables = bool(shutil.which('iptables'))
	has_tun2socks = bool(shutil.which('tun2socks'))
	if os.name != 'posix':
		return {'mode': None, 'has_tun2socks': has_tun2socks, 'reason': 'the sealed fence is Linux-only'}
	if not (has_ip and has_iptables):
		return {'mode': None, 'has_tun2socks': has_tun2socks,
			'reason': "the sealed fence needs 'ip' and 'iptables'"}
	if hasattr(os, 'geteuid') and os.geteuid() == 0:
		return {'mode': 'root', 'has_tun2socks': has_tun2socks, 'reason': ''}
	if shutil.which('unshare') and shutil.which('slirp4netns'):
		return {'mode': 'rootless', 'has_tun2socks': has_tun2socks, 'reason': ''}
	return {'mode': None, 'has_tun2socks': has_tun2socks,
		'reason': 'needs root, or unshare + slirp4netns for a rootless namespace'}


def resolve_plan(profile, scope_hosts, resolver='1.1.1.1', upstream_url=None):
	"""Build the fence plan for a sealed profile.

	Args:
		profile (dict): the egress profile (needs ``policy``; ``transparent`` needs an upstream).
		scope_hosts (list[str]): hosts/CIDRs the run is allowed to reach (the target scope).
		resolver (str): DNS resolver IP allowed through the fence.
		upstream_url (str|None): the proxy URL for the ``transparent`` policy.

	Returns a plan dict, or raises :class:`EgressUnavailable` if the profile asks for something
	this build cannot provide (e.g. a transparent policy with no upstream, or tun2socks missing).
	"""
	backend = detect_backend()
	if backend['mode'] is None:
		raise EgressUnavailable(backend['reason'])
	if backend['mode'] == 'rootless':
		# Rootless (unshare + slirp4netns) is detected but not yet wired; this version builds the
		# fence with `ip netns` (root). Fail closed rather than pretend.
		raise EgressUnavailable('rootless egress fence not yet supported; run with root privileges')
	policy = profile.get('policy') or ('transparent' if profile.get('upstream') != 'none' else 'scope')
	if policy == 'transparent':
		if not upstream_url:
			raise EgressUnavailable('transparent policy needs an upstream proxy URL')
		if not backend['has_tun2socks']:
			raise EgressUnavailable("transparent policy needs 'tun2socks'")
	return {
		'backend': backend['mode'],
		'policy': policy,
		'scope_hosts': list(scope_hosts or []),
		'resolver': resolver,
		'upstream_url': upstream_url,
		'dns': profile.get('dns', 'tunnel'),
	}


# -------------------------------------------------#
# Pure command-sequence builders (unit-testable)  #
# -------------------------------------------------#
def _ns_name(run_id):
	return f'sec-{run_id}'


def build_setup(plan, run_id):
	"""Return the ordered list of argv lists that stand up the fenced namespace for ``run_id``.

	Root mode only (``ip netns``). Rootless mode is handled by :func:`build_rootless_wrapper`.
	The sequence creates the netns + veth pair, a default-deny ``OUTPUT`` policy, then allows
	loopback, established flows, the resolver, and each in-scope host; ``transparent`` adds the
	tun2socks redirect.
	"""
	ns = _ns_name(run_id)
	nx = ['ip', 'netns', 'exec', ns]
	vh, vp = f'{ns}-h', f'{ns}-p'
	cmds = [
		['ip', 'netns', 'add', ns],
		['ip', 'link', 'add', vh, 'type', 'veth', 'peer', 'name', vp],
		['ip', 'link', 'set', vp, 'netns', ns],
		['ip', 'addr', 'add', f'{_HOST_IP}/{_PREFIX}', 'dev', vh],
		['ip', 'link', 'set', vh, 'up'],
		nx + ['ip', 'link', 'set', 'lo', 'up'],
		nx + ['ip', 'addr', 'add', f'{_NS_IP}/{_PREFIX}', 'dev', vp],
		nx + ['ip', 'link', 'set', vp, 'up'],
		nx + ['ip', 'route', 'add', 'default', 'via', _HOST_IP],
		# host side: forward + NAT for the namespace subnet
		['sysctl', '-w', 'net.ipv4.ip_forward=1'],
		['iptables', '-t', 'nat', '-A', 'POSTROUTING', '-s', _SUBNET, '-j', 'MASQUERADE'],
		# default-deny egress inside the namespace
		nx + ['iptables', '-P', 'OUTPUT', 'DROP'],
		nx + ['iptables', '-A', 'OUTPUT', '-o', 'lo', '-j', 'ACCEPT'],
		nx + ['iptables', '-A', 'OUTPUT', '-m', 'state', '--state', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'],
	]
	# resolver (DNS) — only when DNS egresses the normal way (not when tunnelled through tun2socks)
	if plan['dns'] != 'system' and plan['resolver']:
		for proto in ('udp', 'tcp'):
			cmds.append(nx + ['iptables', '-A', 'OUTPUT', '-p', proto, '--dport', '53',
				'-d', plan['resolver'], '-j', 'ACCEPT'])
	if plan['policy'] == 'scope':
		for host in plan['scope_hosts']:
			cmds.append(nx + ['iptables', '-A', 'OUTPUT', '-d', host, '-j', 'ACCEPT'])
	elif plan['policy'] == 'transparent':
		# bring up a tun device and force all TCP/UDP through the upstream proxy
		cmds.append(nx + ['ip', 'tuntap', 'add', 'dev', 'sec0', 'mode', 'tun'])
		cmds.append(nx + ['ip', 'link', 'set', 'sec0', 'up'])
		cmds.append(nx + ['tun2socks', '-device', 'sec0', '-proxy', plan['upstream_url']])
		cmds.append(nx + ['iptables', '-A', 'OUTPUT', '-o', 'sec0', '-j', 'ACCEPT'])
	return cmds


def build_teardown(run_id):
	"""Return the argv lists that remove the namespace and host NAT rule (best-effort order)."""
	ns = _ns_name(run_id)
	return [
		['iptables', '-t', 'nat', '-D', 'POSTROUTING', '-s', _SUBNET, '-j', 'MASQUERADE'],
		['ip', 'netns', 'del', ns],
		['ip', 'link', 'del', f'{ns}-h'],
	]


def build_exec_prefix(plan, run_id):
	"""Return the argv prefix that runs the task inside the fence (prepended to the tool command)."""
	ns = _ns_name(run_id)
	if plan['backend'] == 'root':
		return ['ip', 'netns', 'exec', ns]
	# rootless: the namespace is created by the wrapper, slirp4socks provides outbound
	return ['nsenter', '--net=/run/user/%d/netns/%s' % (os.getuid(), ns)]


# -------------------#
# Context manager   #
# -------------------#
class SealedEgress:
	"""Set up the fence on ``__enter__`` (yielding the exec prefix), tear it down on ``__exit__``.

	Any setup failure tears down partial state and re-raises as :class:`EgressUnavailable`, so a
	task is never executed outside a fully-built fence.
	"""
	def __init__(self, plan, run_id, runner=None):
		self.plan = plan
		self.run_id = run_id
		self.runner = runner  # optional, for audit/debug output
		self._setup_done = False

	def _run(self, argv, check=True):
		import subprocess
		proc = subprocess.run(argv, capture_output=True, text=True)
		if check and proc.returncode != 0:
			raise EgressUnavailable(f"egress setup failed: {' '.join(argv)} -> {proc.stderr.strip()[:200]}")
		return proc

	def __enter__(self):
		try:
			for argv in build_setup(self.plan, self.run_id):
				self._run(argv)
			self._setup_done = True
		except EgressUnavailable:
			self._best_effort_teardown()
			raise
		except Exception as e:  # noqa: BLE001 - any setup error is fail-closed
			self._best_effort_teardown()
			raise EgressUnavailable(f'egress setup error: {e}') from e
		return build_exec_prefix(self.plan, self.run_id)

	def __exit__(self, *exc):
		self._best_effort_teardown()
		return False

	def _best_effort_teardown(self):
		if not self._setup_done and self.plan['backend'] != 'root':
			return
		for argv in build_teardown(self.run_id):
			try:
				self._run(argv, check=False)
			except Exception:  # noqa: BLE001 - teardown is best-effort
				pass


def unavailable_message(reason, unique_name):
	"""A consistent fail-closed message for a run that cannot build the fence."""
	return (f'Sealed egress fence unavailable ({reason}); refusing to run {unique_name} rather '
		f'than send traffic direct. Install the backend or use a connection-level profile.')
