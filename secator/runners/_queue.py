import threading
from queue import Queue

from secator.output_types import Error


class FindingsQueue:
	"""Background drain for a runner's external (non-store) on_item driver hooks.

	When ``runners.async_drivers`` is on, a runner enqueues ``(item, hooks)`` for each finding
	instead of running its external-sink hooks (e.g. gcs uploads, discord webhooks) inline on the
	item path. A single daemon worker drains the queue FIFO and runs those hooks, so a slow sink
	never throttles finding throughput.

	Only non-backend drivers are enqueued — the local store drivers that back ``results`` /
	``findings`` (json/mongodb/sqlite) and the api store always stay synchronous — so the read-model
	never depends on this drain and stays current. The overlay the design note described is
	therefore unnecessary: nothing read back from the store is deferred.

	Guarantees:

	- **FIFO, single consumer** — per-finding order is preserved (important for any sink that keys
	  on arrival order).
	- **Bounded, never lossy** — a full queue blocks the producer (backpressure) rather than
	  dropping a finding.
	- **No cross-thread runner mutation** — a sink hook that raises is isolated; the Error is
	  collected and returned to the runner, which records it on its own thread at join time. The
	  drain never calls back into ``add_result``.

	Sink hooks therefore run off the runner's thread: the bundled gcs (upload) and discord (webhook)
	item hooks only read the item and POST, which is safe. A custom external driver enabled for
	async must likewise avoid mutating shared runner state from its on_item hook.
	"""
	def __init__(self, runner, maxsize=1000):
		self._runner = runner
		self._q = Queue(maxsize=maxsize)
		self._errors = []
		self._errors_lock = threading.Lock()
		self._thread = None
		self._started = False

	def put(self, item, hooks):
		"""Enqueue an item and the external hooks to run on it. (Re)starts the drain worker on
		first use after each drain. Blocks while the queue is full (backpressure), never drops."""
		if not self._started:
			# A fresh Thread per start: a Thread can only be started once, so this stays usable
			# if the runner enqueues again after a drain_and_join.
			self._thread = threading.Thread(
				target=self._drain, name=f'findings-queue-{self._runner.unique_name}', daemon=True)
			self._started = True
			self._thread.start()
		self._q.put((item, hooks))

	def _drain(self):
		while True:
			task = self._q.get()
			try:
				if task is None:  # stop sentinel
					return
				item, hooks = task
				for hook in hooks:
					try:
						hook(self._runner, item)
					except Exception as e:  # noqa: BLE001 - a sink failure is isolated, surfaced on join
						err = Error.from_exception(e, message='Async driver hook failed')
						with self._errors_lock:
							self._errors.append(err)
			finally:
				self._q.task_done()

	def drain_and_join(self, timeout=30):
		"""Block until every queued item is processed, stop the worker, and return the collected
		sink Errors for the runner to record on its own thread. Idempotent / safe if never started."""
		if self._started:
			self._q.join()        # all real items processed
			self._q.put(None)     # stop sentinel
			self._thread.join(timeout=timeout)
			self._started = False
			self._thread = None
		with self._errors_lock:
			errs = list(self._errors)
			self._errors.clear()
		return errs
