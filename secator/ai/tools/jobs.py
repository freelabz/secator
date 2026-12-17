"""Background jobs: calls admitted like any other, then run in a thread while the agent goes on."""
import threading
import time
from collections import Counter
from dataclasses import dataclass, field, replace

from secator.ai.tools.base import BaseTool, ToolError, _function, _param, lookup, result_context
from secator.config import CONFIG
from secator.output_types import FINDING_TYPES, Ai, Error, OutputType

RUNNING, DONE, FAILED, CANCELLED, LOST = "running", "done", "failed", "cancelled", "lost"
_JOIN_TIMEOUT = 10   # seconds a cancel gives its jobs to unwind
_FINDINGS = {t.get_name() for t in FINDING_TYPES} - {"ai"}
_FINDING_CLASSES = {cls.get_name(): cls for cls in FINDING_TYPES if cls is not Ai}
WAKE = (
	"<background_wake>\nBackground jobs ended while you waited:\n{lines}\nRead them with check_background_jobs, "
	"report what each found and what to do next, then stop. Start new work only if the user's request still needs "
	"it.\n</background_wake>")


@dataclass
class Job:
	"""One background call and what it produced so far."""
	id: str
	call: object
	status: str = RUNNING
	started: float = field(default_factory=time.monotonic)
	ended: float = 0
	items: list = field(default_factory=list)
	drained: int = 0          # items passed on to the run's stream
	read: int = 0             # items the model read
	recorded: str = ""        # status of the last record stored
	seen: bool = False        # the model read it after it ended: it leaves the status block
	announced: bool = False   # the model got a turn for its end (a wake, or the user's next message)
	thread: threading.Thread = None

	@property
	def running(self):
		return self.status == RUNNING

	def line(self):
		"""One line of the status block."""
		elapsed = int((self.ended or time.monotonic()) - self.started)
		unread = len(self.items) - self.read
		return (f"{self.id} [{self.status}, {elapsed}s] {lookup(self.call.name).label(self.call)} - "
		        f"{self.call.description}" + (f" ({unread} unread item(s))" if unread else ""))

	def record(self, context, content=""):
		"""The ``background_job`` item of the job as it stands."""
		return Ai(content=content or f"Background job {self.line()}", ai_type="background_job", _context=context,
		          extra_data={"job_id": self.id, "status": self.status, "tool": self.call.name,
		                      "description": self.call.description})

	def end(self):
		"""What a wake says about the job's end: its facts, and how many findings of each type it produced."""
		types = [item.get("_type") if isinstance(item, dict) else getattr(item, "_type", "") for item in self.items]
		errors = [item for item in self.items if isinstance(item, Error)]
		facts = {"job_id": self.id, "tool": self.call.name, "name": lookup(self.call.name).label(self.call),
		         "status": self.status, "elapsed": int(self.ended - self.started),
		         "counts": dict(Counter(t for t in types if t in _FINDINGS))}
		if self.status == FAILED and errors:
			facts["error"] = errors[-1].message[-300:]
		return facts


class Jobs:
	"""The background jobs of one run."""

	def __init__(self):
		self.limit = CONFIG.addons.ai.background_max_jobs
		self.debounce = CONFIG.addons.ai.background_wake_debounce
		self.jobs = {}
		self.lost = ""        # note about the jobs of an earlier run that never ended, until the model answers it
		self.lock = threading.Lock()   # the calls of a batch submit and read from their own threads

	def running(self):
		return [job for job in self.jobs.values() if job.running]

	def _unannounced(self):
		return [job for job in self.jobs.values() if not job.running and not job.seen and not job.announced]

	def pending(self):
		"""Whether a run with nobody to answer has jobs to wait for or to report."""
		return bool(self.running() or self._unannounced())

	def submit(self, call, ctx):
		"""Start an admitted call as a job; yields its first record, which is the call's result."""
		with self.lock:
			if len(self.running()) >= self.limit:
				raise ToolError(
					f"Too many background jobs running ({len(self.running())}/{self.limit}). Cancel one you no longer "
					"need with cancel_background_job, or start this call once a job has ended.")
			lookup(call.name).reserve(call, ctx)   # here, not in the job: the job runs out of the batch
			job_id = f"bg-{len(self.jobs) + 1}"
			job = Job(job_id, call, recorded=RUNNING)
			# Quiet, and out of any batch: the job outlives the turn that started it. Set before the job is
			# published, so a cancel that finds the job finds its thread.
			job.thread = threading.Thread(
				target=self._work, args=(job, replace(ctx, silent=True, in_batch=False)), name=f"secator-ai-{job.id}",
				daemon=True)
			self.jobs[job_id] = job
		started = job.record(result_context(call, ctx), (
			f"Started background job {job.id}: {lookup(call.name).label(call)}. It runs while you go on; read its "
			f"results with check_background_jobs(job_ids=['{job.id}'])."))
		job.thread.start()
		yield started

	def _work(self, job, ctx):
		from secator.ai.tools.pipeline import _items
		if not job.running:  # cancelled before it started
			return
		tool = lookup(job.call.name)
		try:
			# Read to its end even once cancelled: a stopped child still ends, and stores, its final state.
			for item in _items(tool.run, tool, job.call, ctx):
				job.items.append(item)
		finally:
			failed = job.call.failed or any(isinstance(item, Error) for item in job.items)
			if job.running:
				job.status = FAILED if failed else DONE
			job.ended = job.ended or time.monotonic()

	def cancel(self, job_ids, ctx):
		"""Stop running jobs and wait (bounded) for their threads to end."""
		from secator.ai.tools.runners import stop_children
		jobs = [job for job in map(self.jobs.get, job_ids) if job is not None and job.running]
		for job in jobs:
			job.status, job.ended = CANCELLED, time.monotonic()
		deadline = time.monotonic() + _JOIN_TIMEOUT
		# Again until the thread ends: a child the call starts just now is not yet there to stop.
		while time.monotonic() < deadline and any(job.thread.is_alive() for job in jobs):
			for job in jobs:
				stop_children(ctx, job.call.id)
				job.thread.join(0.2)

	def cancelled(self, call):
		"""Whether the job running this call was cancelled."""
		return any(job.call is call and job.status == CANCELLED for job in list(self.jobs.values()))

	def read(self, job, ctx):
		"""What the model has not read of a job; a job read after it ended leaves the status block."""
		from secator.ai.tools.pipeline import _reads
		with self.lock:
			ended = not job.running  # before the items: a job ends after its last item
			new = job.items[job.read:]
			job.read += len(new)
			job.seen = job.seen or ended
		return [item for item in new if _reads(item, ctx)]

	def drain(self, ctx):
		"""Pass on what the jobs produced since the last drain, a record of each job whose status changed, and the
		new permission requests of subagents."""
		from secator.ai.tools.pipeline import _keep, as_dicts
		from secator.ai.tools.subagent import subagent_requests
		seen = len(ctx.results)
		for job in list(self.jobs.values()):
			new = job.items[job.drained:]
			job.drained += len(new)
			for item in new:
				if _keep(job.call, item, ctx):
					yield item
			if job.recorded != job.status:
				job.recorded = job.status
				yield job.record(result_context(job.call, ctx))
		for subagent_id, request in subagent_requests(ctx):
			if not request.shown:
				request.shown = True
				yield Ai(content=f"Permission request from subagent {subagent_id}: {request.prompt.question}",
				         ai_type="note", _context=dict(ctx.context), extra_data={
					         "subagent_id": subagent_id, "request_id": request.id,
					         "command": request.prompt.command or request.prompt.value})
		as_dicts(ctx.results, seen)

	def ready(self):
		"""Whether the jobs that ended unannounced are due for a wake: ``debounce`` seconds after the first of them
		ended, so that jobs ending close together make one turn, or at once when no job still runs."""
		ended = self._unannounced()
		return bool(ended) and (
			not self.running() or time.monotonic() - min(job.ended for job in ended) >= self.debounce)

	def wait(self, pause, wake=lambda: False):
		"""Wait until ended jobs are due for a wake, unless ``wake()`` says so first (a message to read).

		Returns whether ended jobs are due for a wake.
		"""
		while self.running() and not self.ready() and not wake():
			pause(1)
		return self.ready()

	def announce(self):
		"""The facts of the jobs that ended unannounced; the model is told about them now."""
		ended = self._unannounced()
		for job in ended:
			job.announced = True
		return [job.end() for job in ended]

	def close(self, ctx):
		"""The run ends: its running jobs are cancelled, and what they produced is stored."""
		self.cancel([job.id for job in self.running()], ctx)
		for item in self.drain(ctx):
			ctx.emit(item)

	def lose(self, docs, ctx):
		"""Record as lost the jobs an earlier run started and never saw end; the model is told until it answers."""
		if not docs:
			return
		lines = []
		for doc in docs:
			extra, context = doc.get("extra_data") or {}, doc.get("_context") or {}
			ctx.emit(Ai(content=f"Background job {extra.get('job_id')} lost: the run that started it ended first",
			            ai_type="background_job", extra_data={**extra, "status": LOST}, _context={
				            key: context[key] for key in ("tool_call_id", "tool_call_name") if key in context}))
			lines.append(f"- {extra.get('job_id')} {extra.get('tool')} - {extra.get('description')} "
			             f"(tool_call_id {context.get('tool_call_id')})")
		self.lost = (
			"<lost_background_jobs>\nThe run that started these background jobs ended before they did; this run "
			"does not track them:\n" + "\n".join(lines) + "\nWhat they produced is stored: read it with "
			"query_workspace and {\"_context.tool_call_id\": \"<id>\"}. A job dispatched to a worker may still run: "
			"check with list_runners or get_runner before you run it again.\n</lost_background_jobs>")

	def status(self, requests=()):
		"""The block the model gets at the start of each turn about the jobs it has not read to their end, and the
		permission ``requests`` of its subagents that wait for an answer."""
		jobs = [job for job in self.jobs.values() if not job.seen]
		ended = [job.id for job in jobs if not job.running]
		if not jobs:
			return self.lost
		block = "<background_jobs>\n" + "\n".join(job.line() for job in jobs) + "\n"
		for subagent_id, request in requests:
			prompt = request.prompt
			shown = f" ({prompt.command})" if prompt.command and prompt.command != prompt.question else ""
			block += f"PERMISSION REQUEST {request.id} from {subagent_id}, waiting: {prompt.question}{shown}\n"
		if requests:
			block += ("Answer each with message_subagent(subagent_id, request_id, decision='allow' or 'deny'): an allow "
			          "asks the user.\n")
		if ended:
			block += (f"ENDED since you last read them: {', '.join(ended)}. Read them with check_background_jobs "
			          "now, then tell the user in your message what each one found, with your analysis. Never let a "
			          "job end unreported.\n")
		block += ("Do not comment on jobs still running. Read results with check_background_jobs; stop a job you no "
		          "longer need with cancel_background_job.\n</background_jobs>")
		return "\n\n".join(filter(None, (self.lost, block)))


def wake(ends):
	"""The display lines and the model text of a wake for the ``ends`` of jobs (``Job.end``)."""
	shown, told = [], []
	for end in ends:
		elapsed = f"{end['elapsed'] // 60}m{end['elapsed'] % 60:02d}s" if end["elapsed"] >= 60 else f"{end['elapsed']}s"
		findings = ", ".join(f"{n} {t}" for t, n in end["counts"].items()) or "no findings"
		shown.append(f"{end['job_id']} {end['name']} {end['status']} ({sum(end['counts'].values())} findings, {elapsed})")
		told.append(f"- {end['job_id']} {end['tool']} ({end['name']}): {end['status']} after {elapsed}, {findings}"
		            + (f", last error: {end['error']}" if "error" in end else ""))
	return "\n".join(shown), WAKE.format(lines="\n".join(told))


def findings_summary(job, findings, context):
	"""What a job found, short: its counts by type and one line per finding (name, severity, where), not every
	field: query_workspace reads them."""
	from secator.ai.tools.findings import identity_fields
	rows = []
	for item in findings:
		cls = _FINDING_CLASSES[item["_type"]]
		keys = ("name", "severity", "matched_at", *identity_fields(cls))
		rows.append({"_type": item["_type"], "_uuid": item.get("_uuid", ""), **{
			key: item[key] for key in dict.fromkeys(keys) if key in cls.__dataclass_fields__ and item.get(key) not in (
				None, "", [], {})}})
	return {"_type": "job_findings", "job_id": job.id, "counts": dict(Counter(row["_type"] for row in rows)),
	        "findings": rows, "hint": (
		        'A summary: read every field with query_workspace(query={"_uuid": {"$in": ["<_uuid>", ...]}}). '
		        "A row without _uuid is not stored yet."), "_context": context}


def _registry(ctx):
	if ctx.jobs is None:
		raise ToolError("Background jobs are not available in this run.")
	return ctx.jobs


class CheckBackgroundJobs(BaseTool):
	name = "check_background_jobs"
	auto_allow = untrusted = True
	schema = _function("check_background_jobs", (
		"Check your background jobs (calls made with background=true, and subagents). Returns each job's status and "
		"what it produced SINCE YOUR LAST CHECK (partial results while it runs; a subagent's handback once it "
		"ended); its findings as a summary (counts, name, severity, _uuid) to read in full with query_workspace. "
		"It never waits: the status of your jobs is shown at the start of each turn. "
		"Example: check_background_jobs(job_ids=['bg-1'])."
	), {"job_ids": _param("array", "Job ids to check (e.g. ['bg-1']). Omit to check every job.", items={
		"type": "string"})}, [])

	def empty_result(self, call):
		return "No background jobs."

	def run(self, call, ctx):
		jobs = _registry(ctx)
		ids = call.get("job_ids") or list(jobs.jobs)
		ids = [ids] if isinstance(ids, str) else ids
		unknown = [i for i in ids if i not in jobs.jobs]
		if unknown:
			yield Error(message=f"Unknown background job(s): {unknown}. Jobs live as long as the run that started "
			                    "them; what they stored can be read with query_workspace.")
		context = {**result_context(call, ctx), "ai_query_result": True}
		for job in (jobs.jobs[i] for i in ids if i in jobs.jobs):
			items = jobs.read(job, ctx)
			yield job.record(context)
			findings = []
			for item in items:
				item = item.toDict() if isinstance(item, OutputType) else dict(item)
				if item.get("_type") in _FINDING_CLASSES:
					findings.append(item)
				else:
					yield {**item, "_context": {**(item.get("_context") or {}), **context}}
			if findings:
				yield findings_summary(job, findings, context)


class CancelBackgroundJob(BaseTool):
	name = "cancel_background_job"
	auto_allow = True
	schema = _function("cancel_background_job", (
		"Cancel a running background job (e.g. a server you no longer need, or a scan that is no longer useful). "
		"What it already produced stays stored. Example: cancel_background_job(job_id='bg-2')."
	), {"job_id": _param("string", "The job id to cancel (e.g. 'bg-2').")}, ["job_id"])

	def run(self, call, ctx):
		jobs, job_id = _registry(ctx), call.get("job_id", "")
		if job_id not in jobs.jobs:
			raise ToolError(f"Unknown background job {job_id!r}.")
		jobs.cancel([job_id], ctx)
		job = jobs.jobs[job_id]
		job.seen = True  # the model ended it: nothing left to report
		yield job.record({**result_context(call, ctx), "ai_query_result": True})
