"""The item pipeline of a run: the scan, the item hooks and the output run on separate threads."""
import pickle
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import orjson

from secator.decorators import task
from secator.definitions import HOST
from secator.hooks import json as json_driver
from secator.output_types import Info, Url
from secator.runners import PythonRunner

N_ITEMS = 50
RUN_OPTS = dict(
	print_item=False, print_line=False, print_start=False, print_end=False, quiet=True, sync=True, exporters=[])


@task()
class pipeline_probe(PythonRunner):
	input_types = [HOST]
	output_types = [Url]
	n = N_ITEMS

	def yielder(self):
		for i in range(self.n):
			yield Url(url=f'http://h{i}.example.test/', status_code=200)


@task()
class pipeline_until_stopped(PythonRunner):
	"""Yields until stopped."""
	input_types = [HOST]
	output_types = [Url]

	def yielder(self):
		i = 0
		while not self.revoked:
			i += 1
			yield Url(url=f'http://h{i}.example.test/', status_code=200)
			time.sleep(0.01)


@task()
class pipeline_never_checks(PythonRunner):
	"""Yields forever without checking `revoked`, like a scan driven by an outside loop."""
	input_types = [HOST]
	output_types = [Url]
	closed = threading.Event()

	def yielder(self):
		i = 0
		try:
			while True:
				i += 1
				yield Url(url=f'http://n{i}.example.test/', status_code=200)
				time.sleep(0.01)
		finally:
			self.closed.set()


@task()
class pipeline_asker(PythonRunner):
	"""Asks a question from its scan thread."""
	input_types = [HOST]
	output_types = [Url]

	def yielder(self):
		self.answered_on = self.ask(threading.current_thread)
		yield Url(url='http://asked.example.test/', status_code=200)


def _stored_uuids(runner):
	path = Path(runner.reports_folder) / 'results.ndjson'
	if not path.exists():
		return set()
	return {orjson.loads(line)['_uuid'] for line in path.read_text().splitlines() if line.strip()}


class TestItemPipeline(unittest.TestCase):

	def test_yielded_items_are_stored(self):
		"""An item is yielded once its persist drivers wrote it: if you saw it, it is stored."""
		runner = pipeline_probe(['example.test'], **RUN_OPTS)
		seen = []
		for item in runner:
			if isinstance(item, Url):
				self.assertIn(item._uuid, _stored_uuids(runner))
				seen.append(item._uuid)
		self.assertEqual(len(seen), N_ITEMS)
		self.assertEqual(len(set(seen)), N_ITEMS, 'each item is yielded once')

	def test_persist_drivers_write_in_bulk(self):
		"""The json driver gets batches through on_items, not one call per item."""
		with mock.patch.object(json_driver, 'append_ndjson', wraps=json_driver.append_ndjson) as append:
			runner = pipeline_probe(['example.test'], **RUN_OPTS)
			items = [item for item in runner if isinstance(item, Url)]
		self.assertEqual(len(items), N_ITEMS)
		self.assertEqual(len(_stored_uuids(runner) & {item._uuid for item in items}), N_ITEMS)
		self.assertLess(append.call_count, N_ITEMS)

	def test_items_added_by_hooks_are_yielded(self):
		"""An item a hook adds goes through the pipeline and is yielded like a scanned one."""
		def note(self, item):
			if isinstance(item, Url) and item.url.startswith('http://h0.'):
				self.add_result(Info(message='first url seen'))
			return item
		runner = pipeline_probe(['example.test'], hooks={'on_item': [note]}, **RUN_OPTS)
		infos = [item for item in runner if isinstance(item, Info) and item.message == 'first url seen']
		self.assertEqual(len(infos), 1)

	def test_pre_hook_returning_none_drops_the_item(self):
		def drop_odd(self, item):
			if isinstance(item, Url) and int(item.url.split('.')[0][len('http://h'):]) % 2:
				return None
			return item
		runner = pipeline_probe(['example.test'], hooks={'on_item': [drop_odd]}, **RUN_OPTS)
		list(runner)
		urls = [item for item in runner.results if isinstance(item, Url)]
		self.assertEqual(len(urls), N_ITEMS // 2)

	def test_pre_hook_replacement_is_kept_when_added_inline(self):
		"""Outside a run, add_result keeps the object a pre hook returns, as the pipeline does."""
		def replace(self, item):
			return Info(message='replaced') if isinstance(item, Info) else item
		runner = pipeline_probe(['example.test'], hooks={'on_item': [replace]}, **RUN_OPTS)
		list(runner)
		runner.add_result(Info(message='original'), print=False)
		self.assertEqual(runner.results_buffer[-1].message, 'replaced')

	def test_ask_runs_on_the_consuming_thread(self):
		"""A prompt from the scan thread runs on the thread iterating the runner."""
		runner = pipeline_asker(['example.test'], **RUN_OPTS)
		items = [item for item in runner if isinstance(item, Url)]
		self.assertEqual(len(items), 1)
		self.assertIs(runner.answered_on, threading.current_thread())

	def test_stop_from_another_thread(self):
		runner = pipeline_until_stopped(['example.test'], **RUN_OPTS)
		threading.Timer(0.3, runner.stop).start()
		items = [item for item in runner if isinstance(item, Url)]
		self.assertTrue(items)
		self.assertTrue(runner.revoked)
		self.assertTrue(runner.done)
		stored = _stored_uuids(runner)
		self.assertTrue(all(item._uuid in stored for item in items))

	def test_stop_ends_a_python_yielder_at_its_next_item(self):
		"""A Python scan has no process to kill: a stop closes its yielder at the next item."""
		pipeline_never_checks.closed.clear()
		runner = pipeline_never_checks(['example.test'], **RUN_OPTS)
		threading.Timer(0.3, runner.stop).start()
		started = time.time()
		list(runner)
		self.assertLess(time.time() - started, 5)
		self.assertTrue(pipeline_never_checks.closed.is_set())
		self.assertTrue(runner.revoked)

	def test_runner_pickles_while_running(self):
		"""A runner pickled mid-run (e.g. into a task signature) carries no live pipeline."""
		runner = pipeline_probe(['example.test'], **RUN_OPTS)
		for item in runner:
			if isinstance(item, Url):
				clone = pickle.loads(pickle.dumps(runner))
				self.assertIsNone(clone._pipeline)
				break

	def test_add_result_after_the_run_is_inline(self):
		runner = pipeline_probe(['example.test'], **RUN_OPTS)
		list(runner)
		runner.add_result(Info(message='late'), print=False)
		self.assertTrue(any(isinstance(i, Info) and i.message == 'late' for i in runner.results))


if __name__ == '__main__':
	unittest.main()
