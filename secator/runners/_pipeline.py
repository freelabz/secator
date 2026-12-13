"""Run a runner's scan, its item hooks and its output on separate threads.

``Runner.__iter__`` starts a ``Pipeline`` of two threads and reads its output:

The scanner thread iterates ``runner.yielder()`` and queues each raw item. Queues are unbounded, so
the scan never waits on a driver.

The pipeline thread takes what is queued in batches: it admits each item and runs its ``pre`` hooks,
stores the batch through the ``persist`` drivers, hands the items over, then runs their ``post``
hooks. The item hooks and ``on_interval`` run on this thread.

The calling thread prints and yields each item once it is stored. It also answers the scan's prompts
(``ask``) and receives signals, which reach the scan through ``Runner.stop``.

While the pipeline runs, ``Runner.add_result`` called from any thread queues the item too.
"""
import threading
import weakref
from queue import Empty, Queue
from time import time

DONE = object()   # end of a queue
POLL = 0.5        # seconds a thread waits on a queue before checking again
BATCH = 500       # most entries processed (and persisted) at once
STOP_GRACE = 10   # seconds a stopped scan has to end before it is killed

_local = threading.local()


def owner():
	"""The pipeline whose scanner thread is the current thread, or None."""
	return getattr(_local, 'pipeline', None)


def ask(fn):
	"""Run ``fn`` on the thread that owns the terminal and return its result.

	From a scanner thread, ``fn`` goes to the thread reading that pipeline's output, and from there
	up to the outermost runner: a prompt then never interleaves with printed items, and Ctrl-C lands
	inside it. Anywhere else, ``fn`` runs right away.
	"""
	pipeline = owner()
	if pipeline is None:
		return fn()
	request = _Ask(fn)
	pipeline.outbox.put(request)
	return request.wait()


class _Ask:
	"""A call the scanner thread waits on while the calling thread runs it."""

	def __init__(self, fn):
		self.fn = fn
		self._answered = threading.Event()
		self._result = None
		self._error = None

	def answer(self):
		try:
			self._result = ask(self.fn)
		except BaseException as e:
			self._error = e
			raise
		finally:
			self._answered.set()

	def cancel(self):
		self._error = InterruptedError('The run stopped before the prompt was answered.')
		self._answered.set()

	def wait(self):
		self._answered.wait()
		if self._error is not None:
			raise self._error
		return self._result


class Pipeline:
	"""The scanner and pipeline threads of one run, and the two queues between them and the caller."""

	def __init__(self, runner):
		self.runner = runner
		self.inbox = Queue()
		self.outbox = Queue()
		self.children = weakref.WeakSet()  # runners started on this pipeline's scanner thread
		self.error = None                  # what ended the scan or the pipeline thread
		self.lock = threading.Lock()       # also guards the runner's output, written by both threads
		self._stopping = False             # the scanner's items are no longer taken
		self._closed = False               # no item is taken any more
		self._finished = False             # the caller read the end of the output
		name = runner.unique_name
		self._scanner = threading.Thread(target=self._scan, name=f'{name}-scanner', daemon=True)
		self._worker = threading.Thread(target=self._work, name=f'{name}-pipeline', daemon=True)

	def __reduce__(self):
		# A live pipeline never leaves its process: a runner pickled while it runs carries None.
		return type(None), ()

	@property
	def finished(self):
		"""Both threads ended and the caller read all the output."""
		return self._finished and not self._scanner.is_alive()

	def stopping_children(self):
		"""The runners started on the scanner thread, for a stop to reach them."""
		with self.lock:
			return list(self.children)

	def start(self):
		parent = owner()
		if parent is not None:
			with parent.lock:
				parent.children.add(self.runner)
			# A runner started by a stopped one (the next task of a workflow) does not run.
			self.runner.revoked = self.runner.revoked or parent.runner.revoked
		self._worker.start()
		self._scanner.start()

	def put(self, entry):
		"""Queue an entry for the pipeline thread. False once the pipeline no longer takes it."""
		with self.lock:
			if self._closed or (self._stopping and entry[0] == 'raw'):
				return False
			self.inbox.put(entry)
			return True

	def close(self):
		"""Stop taking the scanner's items: the pipeline thread finishes what is queued, then ends."""
		with self.lock:
			self._stopping = True
			if not self._closed:
				self.inbox.put(DONE)

	def flush(self, timeout):
		"""Wait up to ``timeout`` seconds until every entry queued so far is processed."""
		if threading.current_thread() is self._worker:
			return
		processed = threading.Event()
		if self.put(('flush', processed)):
			processed.wait(timeout)
		else:
			self._worker.join(timeout)

	def wait_scanner(self, timeout):
		self._scanner.join(timeout)

	def results(self, timeout=None):
		"""Yield the processed entries until the pipeline ends, answering the scan's prompts.

		With a ``timeout`` (seconds), give up waiting then, and cancel prompts instead of answering them.
		"""
		deadline = None if timeout is None else time() + timeout
		while not self._finished:
			if deadline is not None and time() > deadline:
				return
			try:
				entry = self.outbox.get(timeout=POLL)
			except Empty:
				continue
			if entry is DONE:
				self._finished = True
			elif isinstance(entry, _Ask):
				entry.answer() if deadline is None else entry.cancel()
			else:
				yield entry

	def _scan(self):
		_local.pipeline = self
		runner = self.runner
		try:
			if runner.revoked:
				return
			scan = runner.yielder()
			try:
				for item in scan:
					if isinstance(item, str):  # the scan reads its output (e.g. to parse errors): write it now
						runner._add_output(item)
					self.put(('raw', item))
					if runner.revoked and runner.stops_at_next_item:
						break
			finally:
				scan.close()  # a scan left early ends here, on its own thread (GeneratorExit at its yield)
		except BaseException as e:
			self.error = e
		finally:
			self.close()

	def _work(self):
		runner = self.runner
		try:
			done = False
			while True:
				entries = self._take(wait=not done)
				if done and not entries:
					# Nothing left: stop taking items (add_result then processes them inline), and
					# process what was queued in between.
					with self.lock:
						self._closed = True
					entries = self._take(wait=False)
					if not entries:
						break
				done = done or any(entry is DONE for entry in entries)
				entries = [entry for entry in entries if entry is not DONE]
				if entries:
					runner._process_batch(entries, self.outbox.put)
				runner.run_hooks('on_interval', sub='item')
		except BaseException as e:
			self.error = self.error or e
		finally:
			with self.lock:
				self._closed = True
			self.outbox.put(DONE)

	def _take(self, wait):
		"""The entries queued now, at most ``BATCH``; with ``wait``, the first one waited for up to ``POLL``."""
		entries = []
		if wait:
			try:
				entries.append(self.inbox.get(timeout=POLL))
			except Empty:
				return entries
		while len(entries) < BATCH:
			try:
				entries.append(self.inbox.get_nowait())
			except Empty:
				break
		return entries
