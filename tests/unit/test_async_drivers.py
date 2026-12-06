"""Async findings queue (runners.async_drivers): the external-sink on_item drivers (gcs,
discord, any non-persistence driver) run on a background drain thread, while the store drivers
that back the read-model stay synchronous, so `results` / `findings` are recorded inline and a
failing sink is surfaced as an Error. With the flag off (default) everything runs inline.
"""
import threading
import unittest
from unittest.mock import patch

from secator.config import CONFIG
from secator.decorators import task
from secator.runners import PythonRunner
from secator.runners._base import is_async_sink_hook
from secator.output_types import Url


def _mk_hook(driver, recorder, fail=False):
	"""A fake on_item hook attributed to `driver` (get_hook_driver keys off __module__). Records
	(driver, item-type, thread-name) each call so the test can see what ran where."""
	def hook(self, item):
		recorder.append((driver, item._type, threading.current_thread().name))
		# Only a finding can fail the sink — a real sink early-returns for non-findings (the input
		# Target, Info, ...), and a hook that raised on those would abort the run during __init__.
		if fail and item._type == 'url':
			raise RuntimeError('boom')
		return item
	hook.__module__ = f'secator.hooks.{driver}'
	hook.__name__ = f'{driver}_on_item'
	return hook


def _urls(rec, driver):
	"""Thread names the given driver's hook ran on, for url findings only (the input Target also
	passes through on_item, so count the findings the probe actually yields)."""
	return [t for d, _type, t in rec if d == driver and _type == 'url']


@task()
class asyncprobe(PythonRunner):
	input_types = None
	output_types = [Url]

	def yielder(self):
		yield Url(url='https://a.example.com/1')
		yield Url(url='https://b.example.com/2')


class TestClassification(unittest.TestCase):
	def test_persistence_drivers_sync_external_sinks_async(self):
		rec = []
		for driver in ('json', 'mongodb', 'sqlite', 'api'):
			self.assertFalse(is_async_sink_hook(_mk_hook(driver, rec)), f'{driver} must stay sync')
		for driver in ('gcs', 'discord'):
			self.assertTrue(is_async_sink_hook(_mk_hook(driver, rec)), f'{driver} must be async-eligible')

	def test_non_driver_hook_is_sync(self):
		def plain(self, item):  # __module__ is this test module, not secator.hooks.*
			return item
		self.assertFalse(is_async_sink_hook(plain))


class TestAsyncDrain(unittest.TestCase):
	def test_sink_deferred_to_drain_thread_findings_recorded(self):
		rec = []
		sync_hook = _mk_hook('json', rec)       # persistence driver -> inline
		async_hook = _mk_hook('discord', rec)   # external sink -> background
		with patch.object(CONFIG.runners, 'async_drivers', True):
			results = asyncprobe(inputs=['x'], hooks={'on_item': [sync_hook, async_hook]}).run()

		# Both hooks ran once per yielded url finding.
		sync_threads = _urls(rec, 'json')
		sink_threads = _urls(rec, 'discord')
		self.assertEqual(len(sync_threads), 2)
		self.assertEqual(len(sink_threads), 2)

		# Findings are recorded (read-model current) even though the sink ran off-thread.
		self.assertEqual(len([r for r in results if r._type == 'url']), 2)

		# The sync (store) hook ran on the runner's thread; the sink ran on the findings-queue thread.
		self.assertTrue(all('findings-queue' not in t for t in sync_threads))
		self.assertTrue(all('findings-queue' in t for t in sink_threads))

	def test_failing_sink_surfaces_error_without_losing_findings(self):
		rec = []
		async_fail = _mk_hook('discord', rec, fail=True)
		with patch.object(CONFIG.runners, 'async_drivers', True):
			runner = asyncprobe(inputs=['x'], hooks={'on_item': [async_fail]})
			runner.run()

		# The drain collects each sink failure and the runner records it at join time (like a
		# thread error), so it lands in the store-backed read-model (runner.results), not the eager
		# run() list which was already yielded before _finalize.
		errors = [r for r in runner.results if r._type == 'error']
		self.assertTrue(
			any('Async driver hook failed' in (getattr(r, 'message', '') or '') for r in errors),
			f'expected an async-sink error, got {[getattr(r, "message", "") for r in errors]}')
		# The findings themselves are still recorded (the store hook ran synchronously).
		self.assertEqual(len([r for r in runner.results if r._type == 'url']), 2)


class TestFlagOff(unittest.TestCase):
	def test_sink_runs_inline_when_flag_off(self):
		rec = []
		sink = _mk_hook('discord', rec)
		# Default: async_drivers is False -> the sink runs inline on the runner's own thread.
		self.assertFalse(CONFIG.runners.async_drivers)
		results = asyncprobe(inputs=['x'], hooks={'on_item': [sink]}).run()
		sink_threads = _urls(rec, 'discord')
		self.assertEqual(len(sink_threads), 2)
		self.assertTrue(all('findings-queue' not in t for t in sink_threads))
		self.assertEqual(len([r for r in results if r._type == 'url']), 2)


if __name__ == '__main__':
	unittest.main()
