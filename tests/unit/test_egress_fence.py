"""Sealed egress fence: capability detection, plan resolution, command-sequence builders, and
`configure_proxy` wiring. The privileged packet path (actually running ip/iptables/tun2socks)
is exercised in privileged CI, not here; these tests cover the pure plumbing and fail-closed
behaviour with the backend simulated.
"""
import unittest
from unittest.mock import patch

from secator import egress as E
from secator import proxy as P
from secator.config import CONFIG
from secator.output_types import Error, Info
from secator.runners.command import Command


ROOT_T2S = {'mode': 'root', 'has_tun2socks': True, 'reason': ''}
ROOT_NO_T2S = {'mode': 'root', 'has_tun2socks': False, 'reason': ''}
NO_BACKEND = {'mode': None, 'has_tun2socks': False, 'reason': 'needs root'}


class TestDetectBackend(unittest.TestCase):
	def test_shape(self):
		b = E.detect_backend()
		self.assertIn('mode', b)
		self.assertIn(b['mode'], (None, 'root', 'rootless'))
		self.assertIn('has_tun2socks', b)


class TestResolvePlan(unittest.TestCase):
	def test_unavailable_backend_raises(self):
		with patch.object(E, 'detect_backend', return_value=NO_BACKEND):
			with self.assertRaises(E.EgressUnavailable):
				E.resolve_plan({'upstream': 'none', 'policy': 'scope'}, ['example.com'])

	def test_scope_plan_root(self):
		with patch.object(E, 'detect_backend', return_value=ROOT_T2S):
			plan = E.resolve_plan({'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope'},
				['example.com'], resolver='9.9.9.9')
			self.assertEqual(plan['policy'], 'scope')
			self.assertEqual(plan['scope_hosts'], ['example.com'])
			self.assertEqual(plan['resolver'], '9.9.9.9')

	def test_transparent_needs_upstream(self):
		with patch.object(E, 'detect_backend', return_value=ROOT_T2S):
			with self.assertRaises(E.EgressUnavailable):
				E.resolve_plan({'upstream': 'pool', 'enforce': 'sealed', 'policy': 'transparent'}, [])

	def test_transparent_needs_tun2socks(self):
		with patch.object(E, 'detect_backend', return_value=ROOT_NO_T2S):
			with self.assertRaises(E.EgressUnavailable):
				E.resolve_plan({'upstream': 'url', 'enforce': 'sealed', 'policy': 'transparent'},
					[], upstream_url='socks5://127.0.0.1:1080')

	def test_rootless_not_supported_yet(self):
		with patch.object(E, 'detect_backend', return_value={'mode': 'rootless', 'has_tun2socks': True, 'reason': ''}):
			with self.assertRaises(E.EgressUnavailable):
				E.resolve_plan({'upstream': 'none', 'policy': 'scope'}, [])


class TestCommandBuilders(unittest.TestCase):
	def _scope_plan(self):
		return {'backend': 'root', 'policy': 'scope', 'scope_hosts': ['10.0.0.0/24', 'example.com'],
			'resolver': '1.1.1.1', 'upstream_url': None, 'dns': 'scope'}

	def _transparent_plan(self):
		return {'backend': 'root', 'policy': 'transparent', 'scope_hosts': [], 'resolver': '1.1.1.1',
			'upstream_url': 'socks5://127.0.0.1:1080', 'dns': 'tunnel'}

	def test_scope_setup_default_deny_and_allows(self):
		cmds = E.build_setup(self._scope_plan(), 'abc123')
		joined = [' '.join(c) for c in cmds]
		self.assertTrue(any('netns add sec-abc123' in c for c in joined))
		self.assertTrue(any('iptables -P OUTPUT DROP' in c for c in joined))
		# every in-scope host is explicitly allowed
		self.assertTrue(any(c.endswith('-d 10.0.0.0/24 -j ACCEPT') for c in joined))
		self.assertTrue(any(c.endswith('-d example.com -j ACCEPT') for c in joined))
		# resolver allowed
		self.assertTrue(any('--dport 53 -d 1.1.1.1 -j ACCEPT' in c for c in joined))
		# no tun2socks in a scope fence
		self.assertFalse(any('tun2socks' in c for c in joined))

	def test_transparent_setup_forces_through_upstream(self):
		cmds = E.build_setup(self._transparent_plan(), 'xy')
		joined = [' '.join(c) for c in cmds]
		self.assertTrue(any('iptables -P OUTPUT DROP' in c for c in joined))
		self.assertTrue(any('tun2socks -device sec0 -proxy socks5://127.0.0.1:1080' in c for c in joined))
		self.assertTrue(any(c.endswith('-o sec0 -j ACCEPT') for c in joined))

	def test_exec_prefix_and_teardown(self):
		self.assertEqual(E.build_exec_prefix({'backend': 'root'}, 'abc123'),
			['ip', 'netns', 'exec', 'sec-abc123'])
		joined = [' '.join(c) for c in E.build_teardown('abc123')]
		self.assertTrue(any('netns del sec-abc123' in c for c in joined))


class FakeTask:
	def __init__(self, proxy, caller=None, inputs=None):
		self.proxy = proxy
		self.caller = caller
		self.inputs = inputs or []
		self.proxy_socks5 = self.proxy_http = self.proxychains = False
		self.cmd = 'httpx'
		self.unique_name = 'httpx_1'
		self.opt_key_map = {'proxy': 'proxy'}
		self.meta_opts = {'proxy': {}}
		self.run_opts = {}
		self.results = []
		self.skipped = False

	def add_result(self, r):
		self.results.append(r)

	def _print(self, *a, **k):
		pass

	def of(self, cls):
		return [r for r in self.results if isinstance(r, cls)]


class TestConfigureProxyFenceWiring(unittest.TestCase):
	def setUp(self):
		self._save = patch.object(CONFIG, 'save', lambda *a, **k: None)
		self._save.start()
		CONFIG.http.egress_profiles = {}

	def tearDown(self):
		CONFIG.http.egress_profiles = {}
		self._save.stop()

	def test_sealed_scope_profile_builds_plan_when_available(self):
		P.save_profile('scoped', {'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='scoped', inputs=['example.com'])
		with patch.object(E, 'detect_backend', return_value=ROOT_T2S):
			Command.configure_proxy(task)
		self.assertTrue(getattr(task, '_egress_plan', None))
		self.assertEqual(task._egress_plan['policy'], 'scope')
		self.assertFalse(task.skipped)
		self.assertFalse(task.of(Error))

	def test_unavailable_backend_refused_standalone(self):
		P.save_profile('scoped', {'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='scoped', caller=None)
		with patch.object(E, 'detect_backend', return_value=NO_BACKEND):
			Command.configure_proxy(task)
		self.assertFalse(getattr(task, '_egress_plan', None))
		self.assertTrue(task.of(Error))

	def test_unavailable_backend_skipped_in_workflow(self):
		P.save_profile('scoped', {'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='scoped', caller='wf')
		with patch.object(E, 'detect_backend', return_value=NO_BACKEND):
			Command.configure_proxy(task)
		self.assertTrue(task.skipped)
		self.assertTrue(task.of(Info))
		self.assertFalse(task.of(Error))


if __name__ == '__main__':
	unittest.main()
