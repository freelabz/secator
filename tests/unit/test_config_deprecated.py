"""Removed and renamed config keys: a config file or env var that still sets one keeps loading, with a notice."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import secator.config as config_mod
from secator.config import Config, DEPRECATED_ENV_VARS, DEPRECATED_KEYS, RENAMED_KEYS


def _printed(mock_print):
	return ' '.join(str(c.args[0]) for c in mock_print.call_args_list if c.args)


class TestDeprecatedKeys(unittest.TestCase):

	def setUp(self):
		patcher = mock.patch.object(config_mod, '_DEPRECATED_WARNED', set())
		patcher.start()
		self.addCleanup(patcher.stop)

	def test_removed_from_schema(self):
		config = Config.parse(print_errors=False)
		for key in DEPRECATED_KEYS:
			*parents, leaf = key.split('.')
			node = config
			for part in parents:
				node = node[part]
			self.assertNotIn(leaf, node, key)

	def test_yaml_with_deprecated_keys_still_loads(self):
		data = {
			'runners': {'threads': 7, 'skip_exploit_search': True},
			'addons': {
				'gcs': {'enabled': True, 'bucket_name': 'b'},
				'worker': {'enabled': True},
				'ai': {'enabled': True, 'max_tokens': 1, 'max_results': 2, 'default_model': 'm'},
			},
			'dirs': {'performance': '/tmp/perf'},
		}
		with mock.patch.object(config_mod.console, 'print') as mock_print:
			config = Config.parse(data=data)
		self.assertIsNotNone(config)
		self.assertEqual(config.runners.threads, 7)
		self.assertEqual(config.addons.gcs.bucket_name, 'b')
		self.assertEqual(config.addons.ai.default_model, 'm')
		self.assertNotIn('enabled', config.addons.gcs)
		self.assertNotIn('worker', config._partial.addons)
		printed = _printed(mock_print)
		keys = (
			'runners.skip_exploit_search', 'addons.gcs.enabled', 'addons.worker',
			'addons.ai.enabled', 'addons.ai.max_tokens', 'addons.ai.max_results', 'dirs.performance')
		for key in keys:
			self.assertIn(f'Config key "{key}"', printed)

	def test_yaml_file_saved_without_deprecated_keys(self):
		with tempfile.TemporaryDirectory() as tmp:
			path = Path(tmp) / 'config.yml'
			path.write_text(yaml.dump({'cli': {'record': True, 'date_format': '%d/%m/%Y'}}))
			with mock.patch.object(config_mod.console, 'print'):
				config = Config.parse(path=path)
			self.assertIsNotNone(config)
			self.assertEqual(config.cli.date_format, '%d/%m/%Y')
			config.save()
			saved = yaml.safe_load(path.read_text())
		self.assertEqual(saved['cli'], {'date_format': '%d/%m/%Y'})

	def test_warned_once(self):
		with mock.patch.object(config_mod.console, 'print') as mock_print:
			Config.parse(data={'addons': {'api': {'enabled': True}}})
			Config.parse(data={'addons': {'api': {'enabled': True}}})
		self.assertEqual(_printed(mock_print).count('Config key "addons.api.enabled"'), 1)

	def test_env_var(self):
		self.assertEqual(DEPRECATED_ENV_VARS['SECATOR_ADDONS_GCS_ENABLED'], 'addons.gcs.enabled')
		self.assertEqual(DEPRECATED_ENV_VARS['SECATOR_ADDONS_WORKER_ENABLED'], 'addons.worker')
		with mock.patch.dict(os.environ, {'SECATOR_ADDONS_GCS_ENABLED': 'true'}):
			with mock.patch.object(config_mod.console, 'print') as mock_print:
				config = Config.parse()
		self.assertIsNotNone(config)
		printed = _printed(mock_print)
		self.assertIn('Config key "addons.gcs.enabled" (SECATOR_ADDONS_GCS_ENABLED) is deprecated and ignored', printed)
		self.assertNotIn('unknown config key', printed)


class TestRenamedKeys(unittest.TestCase):
	"""drivers.defaults, profiles.defaults and providers.defaults moved to drivers, profiles and providers."""

	def setUp(self):
		patcher = mock.patch.object(config_mod, '_DEPRECATED_WARNED', set())
		patcher.start()
		self.addCleanup(patcher.stop)
		patcher = mock.patch('secator.config.Config._validate_profile_names', return_value=True)
		patcher.start()
		self.addCleanup(patcher.stop)

	def test_removed_from_schema(self):
		config = Config.parse(print_errors=False)
		self.assertEqual(config.drivers, [])
		self.assertEqual(config.profiles, [])
		self.assertEqual(config.providers.toDict(), {'cve': 'circl', 'exploit': 'exploitdb'})
		for key in RENAMED_KEYS:
			self.assertNotIn('defaults', config[key.split('.')[0]], key)

	def test_yaml_old_keys_migrate(self):
		data = {
			'drivers': {'defaults': ['mongodb']},
			'profiles': {'defaults': ['aggressive']},
			'providers': {'defaults': {'cve': 'vulners', 'exploit': 'exploitdb'}},
		}
		with mock.patch.object(config_mod.console, 'print') as mock_print:
			config = Config.parse(data=data)
		self.assertIsNotNone(config)
		self.assertEqual(config.drivers, ['mongodb'])
		self.assertEqual(config.profiles, ['aggressive'])
		self.assertEqual(config.providers.cve, 'vulners')
		printed = _printed(mock_print)
		for old, new in RENAMED_KEYS.items():
			self.assertIn(f'Config key "{old}" is deprecated, use "{new}" instead', printed)

	def test_yaml_empty_old_sections(self):
		data = {'drivers': {}, 'profiles': {}, 'providers': {}}
		config = Config.parse(data=data)
		self.assertIsNotNone(config)
		self.assertEqual(config.drivers, [])
		self.assertEqual(config.profiles, [])
		self.assertEqual(config.providers.toDict(), {'cve': 'circl', 'exploit': 'exploitdb'})

	def test_yaml_new_keys(self):
		data = {'drivers': ['mongodb'], 'profiles': ['aggressive'], 'providers': {'cve': 'vulners', 'exploit': 'exploitdb'}}
		with mock.patch.object(config_mod.console, 'print') as mock_print:
			config = Config.parse(data=data)
		self.assertIsNotNone(config)
		self.assertEqual(config.drivers, ['mongodb'])
		self.assertEqual(config.profiles, ['aggressive'])
		self.assertEqual(config.providers.cve, 'vulners')
		self.assertNotIn('deprecated', _printed(mock_print))

	def test_yaml_file_saved_with_new_keys(self):
		with tempfile.TemporaryDirectory() as tmp:
			path = Path(tmp) / 'config.yml'
			path.write_text(yaml.dump({'drivers': {'defaults': ['mongodb']}}))
			with mock.patch.object(config_mod.console, 'print'):
				config = Config.parse(path=path)
				config.set('drivers', 'json', strategy='append')
			config.save()
			saved = yaml.safe_load(path.read_text())
		self.assertEqual(saved['drivers'], ['mongodb', 'json'])

	def test_warned_once(self):
		with mock.patch.object(config_mod.console, 'print') as mock_print:
			Config.parse(data={'drivers': {'defaults': ['json']}})
			Config.parse(data={'drivers': {'defaults': ['json']}})
		self.assertEqual(_printed(mock_print).count('Config key "drivers.defaults"'), 1)

	def test_env_old_vars_migrate(self):
		env = {
			'SECATOR_DRIVERS_DEFAULTS': 'sqlite',
			'SECATOR_PROFILES_DEFAULTS': 'passive,polite',
			'SECATOR_PROVIDERS_DEFAULTS_CVE': 'vulners',
		}
		with mock.patch.dict(os.environ, env):
			with mock.patch.object(config_mod.console, 'print') as mock_print:
				config = Config.parse()
		self.assertIsNotNone(config)
		self.assertEqual(config.drivers, ['sqlite'])
		self.assertEqual(config.profiles, ['passive', 'polite'])
		self.assertEqual(config.providers.toDict(), {'cve': 'vulners', 'exploit': 'exploitdb'})
		printed = _printed(mock_print)
		self.assertIn('"SECATOR_DRIVERS_DEFAULTS" is deprecated, use "SECATOR_DRIVERS" instead', printed)
		self.assertIn('"SECATOR_PROFILES_DEFAULTS" is deprecated, use "SECATOR_PROFILES" instead', printed)
		self.assertIn('"SECATOR_PROVIDERS_DEFAULTS_CVE" is deprecated, use "SECATOR_PROVIDERS_CVE" instead', printed)
		self.assertNotIn('unknown config key', printed)

	def test_env_new_vars(self):
		env = {'SECATOR_DRIVERS': 'sqlite', 'SECATOR_PROFILES': 'passive', 'SECATOR_PROVIDERS_CVE': 'vulners'}
		with mock.patch.dict(os.environ, env):
			with mock.patch.object(config_mod.console, 'print') as mock_print:
				config = Config.parse()
		self.assertEqual(config.drivers, ['sqlite'])
		self.assertEqual(config.profiles, ['passive'])
		self.assertEqual(config.providers.cve, 'vulners')
		self.assertNotIn('deprecated', _printed(mock_print))

	def test_env_new_var_wins_over_old(self):
		env = {'SECATOR_DRIVERS_DEFAULTS': 'sqlite', 'SECATOR_DRIVERS': 'json'}
		with mock.patch.dict(os.environ, env):
			with mock.patch.object(config_mod.console, 'print'):
				config = Config.parse()
		self.assertEqual(config.drivers, ['json'])

	def test_set_get_unset_old_keys(self):
		with mock.patch.object(config_mod.console, 'print'):
			config = Config.parse(print_errors=False)
			config.set('drivers.defaults', 'mongodb', strategy='append')
			config.set('providers.defaults.cve', 'vulners')
			self.assertEqual(config.get('drivers.defaults', print=False), ['mongodb'])
			config.unset('drivers.defaults', value='mongodb')
		self.assertEqual(config.drivers, [])
		self.assertEqual(config.providers.cve, 'vulners')


if __name__ == '__main__':
	unittest.main()
