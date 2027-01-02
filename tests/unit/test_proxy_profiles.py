"""Egress profiles: schema resolution, CRUD, and `configure_proxy` expansion.

Config is isolated in-memory: `CONFIG.save` is stubbed to a no-op and the profiles dict is
reset per test, so nothing touches the user's ~/.secator config.
"""
import unittest
from unittest.mock import patch

from secator.config import CONFIG
from secator.output_types import Error, Info
from secator.runners.command import Command
from secator import proxy as P


class FakeTask:
	"""Minimal stand-in exposing just the attributes configure_proxy touches."""
	def __init__(self, proxy, caller=None, proxy_socks5=False, proxy_http=False, proxychains=False,
			supports_proxy=True):
		self.proxy = proxy
		self.caller = caller
		self.proxy_socks5 = proxy_socks5
		self.proxy_http = proxy_http
		self.proxychains = proxychains
		self.cmd = 'httpx'
		self.unique_name = 'httpx_1'
		self.opt_key_map = {'proxy': 'proxy'} if supports_proxy else {}
		self.meta_opts = {'proxy': {}} if supports_proxy else {}
		self.run_opts = {}
		self.results = []
		self.skipped = False

	def add_result(self, result):
		self.results.append(result)

	def _print(self, *args, **kwargs):
		pass

	def errors_of(self, cls):
		return [r for r in self.results if isinstance(r, cls)]


class TestEgressProfileResolution(unittest.TestCase):
	def test_url_tor_free_map_to_proxy(self):
		self.assertEqual(P.resolve_profile({'upstream': 'url', 'url': 'socks5://1.2.3.4:1080',
			'enforce': 'guard'})['proxy'], 'socks5://1.2.3.4:1080')
		self.assertEqual(P.resolve_profile({'upstream': 'tor', 'enforce': 'guard'})['proxy'],
			'socks5://127.0.0.1:9050')
		self.assertEqual(P.resolve_profile({'upstream': 'free', 'enforce': 'guard'})['proxy'], 'random')

	def test_fence_upstreams_and_sealed_need_fence(self):
		for profile in (
			{'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope'},
			{'upstream': 'pool', 'enforce': 'sealed'},
			{'upstream': 'vpn', 'enforce': 'guard'},
			{'upstream': 'url', 'url': 'socks5://x', 'enforce': 'sealed'},
		):
			self.assertTrue(P.resolve_profile(profile)['needs_fence'], profile)

	def test_connection_level_profiles_do_not_need_fence(self):
		self.assertFalse(P.resolve_profile({'upstream': 'url', 'url': 'socks5://x',
			'enforce': 'guard'})['needs_fence'])


class TestEgressProfileCRUD(unittest.TestCase):
	def setUp(self):
		self._save = patch.object(CONFIG, 'save', lambda *a, **k: None)
		self._save.start()
		CONFIG.http.egress_profiles = {}

	def tearDown(self):
		CONFIG.http.egress_profiles = {}
		self._save.stop()

	def test_save_get_list_delete(self):
		P.save_profile('mine', {'upstream': 'url', 'url': 'socks5://127.0.0.1:1080',
			'enforce': 'guard', 'dns': 'tunnel', 'on_unsupported': 'skip'})
		got = P.get_profile('mine')
		self.assertEqual(got['url'], 'socks5://127.0.0.1:1080')
		self.assertIn('mine', P.list_profiles())
		self.assertTrue(P.delete_profile('mine'))
		self.assertIsNone(P.get_profile('mine'))
		self.assertFalse(P.delete_profile('mine'))


class TestConfigureProxyExpansion(unittest.TestCase):
	def setUp(self):
		self._save = patch.object(CONFIG, 'save', lambda *a, **k: None)
		self._save.start()
		CONFIG.http.egress_profiles = {}

	def tearDown(self):
		CONFIG.http.egress_profiles = {}
		self._save.stop()

	def test_url_profile_resolves_to_proxy_url(self):
		P.save_profile('p', {'upstream': 'url', 'url': 'socks5://10.0.0.1:1080', 'enforce': 'guard',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='p', proxy_socks5=True)
		Command.configure_proxy(task)
		self.assertEqual(task.run_opts.get('proxy'), 'socks5://10.0.0.1:1080')
		self.assertFalse(task.skipped)

	def test_fence_profile_skipped_in_workflow(self):
		P.save_profile('sealed', {'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='sealed', caller='some-workflow')
		Command.configure_proxy(task)
		self.assertTrue(task.skipped)
		self.assertTrue(task.errors_of(Info))
		self.assertFalse(task.errors_of(Error))

	def test_fence_profile_refused_standalone(self):
		P.save_profile('sealed', {'upstream': 'none', 'enforce': 'sealed', 'policy': 'scope',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='sealed', caller=None)
		Command.configure_proxy(task)
		self.assertFalse(task.skipped)
		self.assertTrue(task.errors_of(Error))

	def test_fence_profile_fail_refuses_even_in_workflow(self):
		P.save_profile('sealed', {'upstream': 'pool', 'enforce': 'sealed', 'on_unsupported': 'fail'})
		task = FakeTask(proxy='sealed', caller='some-workflow')
		Command.configure_proxy(task)
		self.assertFalse(task.skipped)
		self.assertTrue(task.errors_of(Error))

	def test_unsupported_route_skipped_in_workflow(self):
		# A socks5 profile but the task has no proxy support at all -> skip (not warn) in a workflow.
		P.save_profile('p', {'upstream': 'url', 'url': 'socks5://10.0.0.1:1080', 'enforce': 'guard',
			'on_unsupported': 'skip'})
		task = FakeTask(proxy='p', caller='some-workflow', supports_proxy=False)
		Command.configure_proxy(task)
		self.assertTrue(task.skipped)


if __name__ == '__main__':
	unittest.main()
