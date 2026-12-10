# tests/unit/test_ai_runner_live.py
"""A runner's live status (get_runner) and stopping one (stop_runner)."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.interactivity import Answer, Cli, Frontend, Prompt
	from secator.ai.tools.base import ActionContext, Call
	from secator.ai.tools.pipeline import dispatch
	from secator.output_types import Error, Warning
	from secator.query import QueryEngine


if ADDONS_ENABLED['ai']:
	class _Answering(Frontend):
		"""A front end somebody answers: every prompt gets ``answer`` and is recorded."""
		interactive = True

		def __init__(self, answer="deny"):
			self.answer, self.asked = answer, []

		def ask(self, prompt):
			yield from ()
			self.asked.append(prompt)
			return Answer(self.answer)


def _runner(rtype="task", name="httpx", sync=True, celery_ids=None, **ctx):
	return SimpleNamespace(
		config=SimpleNamespace(type=rtype, name=name), context=dict(ctx), sync=sync, done=False,
		celery_ids_map={i: {} for i in (celery_ids or [])}, stop_process=MagicMock(),
		stop_celery_tasks=MagicMock())


def _engine(backend):
	engine = QueryEngine("ws")
	engine.backend = backend
	return engine


def _results(tool, ctx, **args):
	"""Run one call; returns (the rows the model reads, the errors and warnings)."""
	out = list(dispatch(Call(tool, args, id="t"), ctx))
	return [o for o in out if isinstance(o, dict)], [o for o in out if isinstance(o, (Error, Warning))]


def _doc(status="RUNNING", **ctx):
	return {"name": "httpx", "status": status, "done": status != "RUNNING", "progress": 40,
	        "targets": ["http://a", "http://b", "http://c", "http://d", "http://e", "http://f"],
	        "start_time": time.time() - 30, "end_time": None, "last_updated_db": time.time() - 2,
	        "config": {"type": "task", "name": "httpx", "description": "Probe"}, "context": {"workspace_id": "ws", **ctx},
	        "output": "\n".join(f"line {i}" for i in range(1, 301))}


def _finding(_type, uuid, **kw):
	return {"_type": _type, "_uuid": uuid, "_context": {"workspace_id": "ws", "task_id": "tid-1",
	        "task_chunk_id": "chunk-1"}, "_timestamp": time.time(), **kw}


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestGetRunnerPerBackend(unittest.TestCase):
	"""get_runner returns the same live view on every query backend."""

	FINDINGS = [_finding("url", "u1", url="http://a"), _finding("url", "u2", url="http://b"),
	            _finding("error", "e1", message="x" * 500)]

	def _check(self, engine, ids=("chunk-1", "tid-1")):
		for rid in ids:
			ctx = ActionContext(targets=[], model="m", context={"workspace_id": "ws"})
			ctx._query_engine = engine
			dicts, errors = _results("get_runner", ctx, runner_id=rid)
			self.assertEqual(errors, [], rid)
			view = dicts[0]
			self.assertEqual(view["_type"], "runner_status")
			self.assertEqual((view["status"], view["runner_type"], view["progress"]), ("RUNNING", "task", 40))
			self.assertEqual(view["targets_count"], 6)
			self.assertEqual(len(view["targets"]), 5)
			self.assertGreaterEqual(view["elapsed"], 29)
			self.assertEqual(view["findings"], {"url": 2, "error": 1})
			self.assertTrue(view["errors"][0].endswith("...") and len(view["errors"][0]) < 250)
			self.assertEqual(view["query"], {"_context.task_id": "tid-1"})
			self.assertTrue(view["_context"]["ai_query_result"])
			self.assertEqual(view["_context"]["tool_call_id"], "t")
			self.assertNotIn("output", view)
			# the stored output, grepped
			dicts, errors = _results("get_runner", ctx, runner_id=rid, output_grep=r"^line 29[89]$")
			self.assertEqual(errors, [], rid)
			self.assertEqual(dicts[0]["output"], "[2 of 300 lines match]\n298:line 298\n299:line 299")

	def test_json(self):
		from secator.query.json import JsonBackend
		root = Path(tempfile.mkdtemp())
		run_dir = root / "ws" / "tasks" / "1"
		run_dir.mkdir(parents=True)
		(run_dir / "report.json").write_text(json.dumps(
			{"info": _doc(task_chunk_id="chunk-1", task_id="tid-1"), "results": {}}))
		(run_dir / "results.ndjson").write_text("\n".join(json.dumps(f) for f in self.FINDINGS) + "\n")
		self._check(_engine(JsonBackend("ws", config={"reports_dir": str(root)}, context={})))

	def _sqlite_engine(self):
		from secator.hooks.sqlite import get_sqlite_conn
		from secator.query.sqlite import SqliteBackend
		db = Path(tempfile.mkdtemp()) / "secator.db"
		conn = get_sqlite_conn(db)
		conn.execute("INSERT INTO tasks (id, workspace_id, data) VALUES (?, ?, ?)",
		             ("chunk-1", "ws", json.dumps(_doc(task_chunk_id="chunk-1", task_id="tid-1"))))
		for f in self.FINDINGS:
			conn.execute("INSERT INTO findings (uuid, type, workspace_id, is_false_positive, _tagged, data) "
			             "VALUES (?, ?, ?, 0, 0, ?)", (f["_uuid"], f["_type"], "ws", json.dumps(f)))
		conn.commit()
		return _engine(SqliteBackend("ws", config={"db_path": str(db)}))

	def test_sqlite(self):
		self._check(self._sqlite_engine())

	def test_sqlite_list_runners_id_resolves(self):
		# sqlite list_runners rows carry no _id, only _id_str ("tasks/chunk-1"), which the
		# list_runners tool shows as `_id`: get_runner and stop_runner must resolve it.
		from secator.ai.runner_history import filter_runners
		engine = self._sqlite_engine()
		listed = filter_runners(engine.list_runners(workspace_id="ws", runner_type="task"))
		self.assertEqual(listed[0]["_id"], "tasks/chunk-1")
		self._check(engine, ids=("tasks/chunk-1",))
		ctx = ActionContext(targets=[], model="m", context={"workspace_id": "ws"})
		ctx._query_engine = engine
		with patch("secator.celery.revoke_task") as revoke:
			dicts, errors = _results("stop_runner", ctx, runner_id="tasks/chunk-1", reason="r")
		# Found: it reaches the ownership gate (not started by this run, so a non-interactive
		# run denies it) instead of "not found".
		self.assertEqual(dicts, [])
		self.assertEqual(len(errors), 1)
		self.assertIn("did not approve stopping task httpx", errors[0].message)
		revoke.assert_not_called()

	def _mocked(self, cls):
		"""mongodb/api: get_runner keys on the doc id only; the context id resolves via list_runners."""
		doc = {**_doc(task_chunk_id="chunk-1", task_id="tid-1"), "_id": "chunk-1"}
		backend = cls("ws")

		def search(q, *a, **k):
			return [f for f in self.FINDINGS if f["_context"]["task_id"] == q.get("_context.task_id")]
		with patch.object(cls, "get_runner", side_effect=lambda rid, runner_type: doc if rid == "chunk-1" else None):
			with patch.object(cls, "list_runners", return_value=[doc]), patch.object(cls, "search", side_effect=search):
				self._check(_engine(backend))

	def test_mongodb(self):
		from secator.query.mongodb import MongoDBBackend
		self._mocked(MongoDBBackend)

	def test_api(self):
		from secator.query.api import ApiBackend
		self._mocked(ApiBackend)

	def test_workflow_children_and_unknown(self):
		wf = {"_id": "wf-1", "name": "recon", "status": "RUNNING", "context": {"workflow_id": "wf-1", "workspace_id": "ws"}}
		kids = [{"_id": "k1", "name": "httpx", "status": "SUCCESS", "progress": 100,
		         "context": {"workflow_id": "wf-1", "task_id": "k1"}},
		        {"_id": "k2", "name": "nuclei", "status": "RUNNING", "progress": 10,
		         "context": {"workflow_id": "wf-1", "task_id": "k2"}},
		        {"_id": "k3", "name": "other", "status": "RUNNING", "context": {"workflow_id": "wf-2"}}]
		engine = MagicMock()
		engine.get_runner.side_effect = lambda rid, t: wf if (rid, t) == ("wf-1", "workflow") else None
		engine.list_runners.side_effect = lambda workspace_id=None, runner_type=None, has_parent=None: \
			kids if runner_type == "task" and has_parent else []
		engine.search.return_value = []
		ctx = ActionContext(targets=[], model="m", context={"workspace_id": "ws"})
		ctx._query_engine = engine
		dicts, _ = _results("get_runner", ctx, runner_id="wf-1")
		self.assertEqual(dicts[0]["children_done"], "1/2")
		self.assertEqual([c["name"] for c in dicts[0]["children"]], ["httpx", "nuclei"])
		self.assertEqual(dicts[0]["query"], {"_context.workflow_id": "wf-1"})
		_, errors = _results("get_runner", ctx, runner_id="nope")
		self.assertIn("not found", errors[0].message)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestGrepOutput(unittest.TestCase):
	"""What get_runner returns of a stored output: the matching lines, numbered, bounded."""

	def test_matches_are_numbered_and_capped(self):
		from secator.ai.tools.runner_admin import _MAX_MATCHES, _grep_output
		text = "\n".join(f"line {i}" for i in range(1, 1001))
		self.assertEqual(_grep_output(text, "^line 1.5$"), "[10 of 1,000 lines match]\n" + "\n".join(
			f"1{i}5:line 1{i}5" for i in range(10)))
		out = _grep_output(text, "line").split("\n")
		self.assertEqual(out[0], f"[1,000 of 1,000 lines match, first {_MAX_MATCHES} shown]")
		self.assertEqual(len(out), _MAX_MATCHES + 1)
		self.assertEqual(_grep_output(text, "nothing"), "[0 of 1,000 lines match]")

	def test_char_cap(self):
		from secator.ai.tools.runner_admin import _grep_output
		from secator.ai.tools.shell import _MAX_OUTPUT_CHARS
		out = _grep_output("\n".join("x" * 500 for _ in range(100)), "x")
		self.assertLessEqual(len(out), _MAX_OUTPUT_CHARS + 60)
		self.assertTrue(out.startswith("[100 of 100 lines match, first 50 shown]"))

	def test_cleans_and_scrubs_what_it_returns(self):
		from secator.ai.tools.runner_admin import _grep_output
		with patch.dict("os.environ", {"SOME_API_KEY": "sk-zzzz12345678"}):
			out = _grep_output("\x1b[31mred\x1b[0m key=sk-zzzz12345678", "red")
		self.assertNotIn("sk-zzzz12345678", out)
		self.assertNotIn("\x1b", out)

	def test_bad_regex_is_a_tool_error(self):
		from secator.ai.tools.base import ToolError
		from secator.ai.tools.runner_admin import _grep_output
		with self.assertRaises(ToolError):
			_grep_output("a", "(")

	def test_a_regex_that_never_ends_is_stopped(self):
		from secator.ai.tools.base import ToolError
		from secator.ai.tools.runner_admin import _grep_output
		start = time.monotonic()
		with patch("secator.ai.tools.runner_admin._GREP_SECONDS", 0.2), self.assertRaises(ToolError):
			_grep_output("a" * 40 + "!", "(a|aa)+$")
		self.assertLess(time.monotonic() - start, 5)

	def test_says_when_the_middle_of_the_output_was_not_stored(self):
		from secator.ai.tools.runner_admin import _grep_output
		self.assertEqual(_grep_output("x 1\n...(5,000 bytes omitted)...\nx 2", "^x"),
		                 "[2 of 3 lines match | the middle of this output was not stored]\n1:x 1\n3:x 2")

	def test_an_empty_regex_matches_every_line(self):
		engine = MagicMock()
		engine.get_runner.side_effect = lambda rid, t: {"_id": "r1", "name": "x", "context": {"task_id": "r1"},
		                                                "output": "a\nb"} if t == "task" else None
		engine.search.return_value = []
		ctx = ActionContext(targets=[], model="m", context={})
		ctx._query_engine = engine
		dicts, _ = _results("get_runner", ctx, runner_id="r1", output_grep="")
		self.assertEqual(dicts[0]["output"], "[2 of 2 lines match]\n1:a\n2:b")

	def test_a_runner_without_output_says_so(self):
		engine = MagicMock()
		engine.get_runner.side_effect = lambda rid, t: {"_id": "r1", "name": "x", "context": {"task_id": "r1"}} \
			if t == "task" else None
		engine.search.return_value = []
		ctx = ActionContext(targets=[], model="m", context={})
		ctx._query_engine = engine
		dicts, _ = _results("get_runner", ctx, runner_id="r1", output_grep="x")
		self.assertEqual(dicts[0]["output"], "(this runner has no stored output)")


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestStopRunner(unittest.TestCase):

	def setUp(self):
		self.engine = MagicMock()
		self.docs = {}
		self.engine.get_runner.side_effect = lambda rid, t: self.docs.get((rid, t))
		self.engine.list_runners.return_value = []
		self.ctx = ActionContext(targets=["a"], model="m", results=[], session_id="sess-1",
		                         context={"workspace_id": "ws", "task_id": "ai-task", "celery_id": "ai-celery"})
		self.ctx._query_engine = self.engine

	def _stop(self, rid, backend=None):
		self.ctx.backend = backend
		return _results("stop_runner", self.ctx, runner_id=rid, reason="useless")

	def _doc(self, rid, rtype="task", status="RUNNING", **ctx):
		doc = {"_id": rid, "name": "httpx", "status": status, "context": {f"{rtype}_id": rid, "workspace_id": "ws", **ctx}}
		self.docs[(rid, rtype)] = doc
		return doc

	def test_an_in_process_child_is_revoked_where_it_looks(self):
		"""An in-process ai child polls the revoked tasks of the process: a stop reaches it at its next step."""
		from celery.worker import state
		from secator.ai.tools.runners import stop_runner
		from secator.tasks.ai import is_revoked
		runner = _runner(name="ai", celery_ids=["eager-1"])
		try:
			self.assertEqual(stop_runner(runner), "revoked its in-process tasks")
			self.assertTrue(runner.revoked and is_revoked("eager-1"))
		finally:
			state.revoked.discard("eager-1")

	def test_an_in_process_command_task_is_not_reported_stopped(self):
		"""Nothing reads the revoked mark in an in-process command task: it runs on, so it is not stopped."""
		from secator.ai.tools.runners import stop_runner
		runner = _runner(celery_ids=["eager-1"])
		self.assertEqual(stop_runner(runner), "")
		self.assertFalse(getattr(runner, "revoked", False))

	def test_own_in_process_runner_stops_without_asking(self):
		# A task the ai task spawned is recorded and stored under its own task_id.
		runner = _runner(task_id="tid-1")
		runner.process = object()  # a command process is running
		self.ctx.record_runner(runner, "tid-1")
		self._doc("tid-1")
		backend = _Answering()
		dicts, errors = self._stop("tid-1", backend)
		self.assertEqual(errors, [])
		self.assertEqual(backend.asked, [])
		self.assertTrue(dicts[0]["stopped"])
		self.assertIn("killed its running command", dicts[0]["message"])
		runner.stop_process.assert_called()

	def test_own_runner_with_nothing_to_stop_says_so(self):
		runner = _runner(task_id="tid-1")  # sync, no process right now
		self.ctx.record_runner(runner, "tid-1")
		self._doc("tid-1")
		dicts, _ = self._stop("tid-1", _Answering())
		self.assertFalse(dicts[0]["stopped"])
		self.assertIn("Could not stop", dicts[0]["message"])
		self.assertIn("runs synchronously in this turn and cannot be stopped from here yet", dicts[0]["message"])
		self.assertEqual(dicts[0]["refused_reason"],
		                 "it runs synchronously in this turn and cannot be stopped from here yet")
		runner.stop_process.assert_not_called()

	def test_own_async_runner_with_nothing_to_stop_says_so(self):
		runner = _runner(sync=False, task_id="tid-1")  # no Celery task yet
		self.ctx.record_runner(runner, "tid-1")
		self._doc("tid-1")
		dicts, _ = self._stop("tid-1", _Answering())
		self.assertFalse(dicts[0]["stopped"])
		self.assertIn("no command or Celery task to stop right now", dicts[0]["refused_reason"])

	def test_own_dispatched_runner_revokes_its_celery_tasks(self):
		runner = _runner(sync=False, celery_ids=["cel-1", "cel-2"], task_id="tid-1")
		self.ctx.record_runner(runner, "tid-1")
		self._doc("tid-1")
		self.docs[("tid-1", "task")]["status"] = "RUNNING"
		dicts, _ = self._stop("tid-1", _Answering())
		runner.stop_celery_tasks.assert_called_once()
		self.assertEqual(dicts[0]["revoked_celery_ids"], ["cel-1", "cel-2"])
		self.assertIn("still reads RUNNING", dicts[0]["message"])  # what the store says after the stop

	def _foreign(self, **ctx):
		self._doc("scan-9", "scan", celery_ids=["cel-9", "ai-celery"], **ctx)
		self.docs[("scan-9", "scan")]["name"] = "big-scan"

	@patch("secator.celery.revoke_task")
	def test_foreign_runner_asks_and_deny_keeps_it(self, revoke):
		self._foreign()
		backend = _Answering("deny")
		dicts, warnings = self._stop("scan-9", backend)
		self.assertEqual([(p.kind, p.ptype, p.value) for p in backend.asked], [("permission", "stop_runner", "scan-9")])
		self.assertEqual(dicts, [])
		self.assertIn("did not approve", warnings[0].message)
		revoke.assert_not_called()

	@patch("secator.celery.revoke_task")
	def test_foreign_runner_approved_revokes_its_tasks_only(self, revoke):
		self._foreign(celery_id="cel-top")
		backend = _Answering("allow")
		dicts, _ = self._stop("scan-9", backend)
		# Its dispatched tasks + its own task id (top-level runner); never the ai task's own id.
		self.assertEqual([c.args for c in revoke.call_args_list], [("cel-9", "big-scan"), ("cel-top", "big-scan")])
		self.assertTrue(dicts[0]["stopped"])
		self.assertEqual(dicts[0]["revoked_celery_ids"], ["cel-9", "cel-top"])

	@patch("secator.celery.revoke_task")
	def test_child_runner_inherited_celery_id_is_not_revoked(self, revoke):
		self._foreign(celery_id="parent-celery")
		self.docs[("scan-9", "scan")]["has_parent"] = True
		backend = _Answering("allow")
		self._stop("scan-9", backend)
		self.assertEqual([c.args[0] for c in revoke.call_args_list], ["cel-9"])

	@patch("secator.celery.revoke_task")
	def test_foreign_runner_non_interactive_is_denied(self, revoke):
		self._foreign()
		_, warnings = self._stop("scan-9", Frontend())
		self.assertIn("did not approve", warnings[0].message)
		revoke.assert_not_called()

	@patch("secator.celery.revoke_task")
	def test_subagent_runner_is_owned(self, revoke):
		self.ctx.subagent_sessions.add("sub-1")
		self._foreign(session_id="sub-1")
		backend = _Answering()
		dicts, _ = self._stop("scan-9", backend)
		self.assertEqual(backend.asked, [])
		self.assertTrue(dicts[0]["stopped"])

	@patch("secator.celery.revoke_task")
	def test_runner_of_another_runs_subagent_asks(self, revoke):
		"""Same conversation, but a subagent this ai task did not spawn: not ours."""
		self._foreign(session_id="sub-old", parent_session_id="sess-1")
		backend = _Answering("deny")
		self._stop("scan-9", backend)
		self.assertEqual(len(backend.asked), 1)
		revoke.assert_not_called()

	def test_other_workspace_runner_is_not_found(self):
		self._doc("scan-9", "scan")
		self.docs[("scan-9", "scan")]["context"]["workspace_id"] = "other-ws"
		_, errors = self._stop("scan-9", _Answering())
		self.assertIn("not found", errors[0].message)
		del self.docs[("scan-9", "scan")]["context"]["workspace_id"]  # no owner: not ours either
		_, errors = self._stop("scan-9", _Answering())
		self.assertIn("not found", errors[0].message)

	def test_unknown_runner(self):
		_, errors = self._stop("nope", _Answering())
		self.assertIn("not found", errors[0].message)

	def test_finished_runner_is_a_no_op(self):
		self._doc("tid-5", status="SUCCESS")
		backend = _Answering()
		dicts, _ = self._stop("tid-5", backend)
		self.assertFalse(dicts[0]["stopped"])
		self.assertIn("already finished", dicts[0]["message"])
		self.assertEqual(backend.asked, [])

	def test_cannot_stop_itself_or_its_parent(self):
		_, errors = self._stop("ai-task", _Answering())
		self.assertIn("this AI run itself", errors[0].message)
		# Reached by another id: its doc names the ai task's id.
		self._doc("doc-7")
		self.docs[("doc-7", "task")]["context"]["task_id"] = "ai-task"
		_, errors = self._stop("doc-7", _Answering())
		self.assertIn("this AI run itself", errors[0].message)
		# A runner whose own Celery task is the ai task's (top-level doc of the run).
		self._doc("doc-8", celery_id="ai-celery")
		_, errors = self._stop("doc-8", _Answering())
		self.assertIn("this AI run itself", errors[0].message)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestStopRunnerCliPrompt(unittest.TestCase):
	"""The local terminal asks a plain yes/no for stopping a runner this run did not start."""

	def _ask(self, choice):
		asking = Cli().ask(Prompt(
			"permission", "Stop scan big-scan?", ["allow", "deny"], ptype="stop_runner", value="scan-9"))
		with patch("secator.rich.InteractiveMenu") as menu, self.assertRaises(StopIteration) as answered:
			menu.return_value.show.return_value = choice
			next(asking)
		self.assertEqual(menu.call_args.args[0], "Stop scan big-scan?")
		return answered.exception.value

	def test_choices(self):
		self.assertEqual(self._ask((0, None)), Answer("allow"))
		self.assertEqual(self._ask((1, None)), Answer("deny"))
		self.assertEqual(self._ask(None), Answer("deny"))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestRunnerRulesPrompt(unittest.TestCase):

	def test_rules_per_mode(self):
		from secator.ai.prompts import get_system_prompt
		scan = get_system_prompt("scan")
		self.assertIn("A RUNNING runner's findings are stored as it finds them", scan)
		self.assertIn("get_runner(runner_id=<id>)", scan)
		self.assertIn('query_workspace(query={"_context.scan_id": "<run_id>"})', scan)
		self.assertIn("These results are PARTIAL until the runner is done", scan)
		self.assertIn('"_timestamp": {"$gt"', scan)
		self.assertIn("stop_runner(runner_id=<id>, reason=...)", scan)
		chat = get_system_prompt("chat")  # read-only: reads partial results, cannot stop runners
		self.assertIn("get_runner(", chat)
		self.assertNotIn("stop_runner", chat)
		monitor = get_system_prompt("monitor")
		self.assertNotIn("get_runner", monitor)
		self.assertNotIn("stop_runner", monitor)

	def test_tools_exposed_per_mode(self):
		from secator.ai.prompts import MODES, tool_matches_mode
		for mode in ("scan", "exploit", "research", "contribute", "chat"):
			self.assertTrue(tool_matches_mode("get_runner", MODES[mode]["tools"]), mode)
		for mode in ("scan", "exploit", "research", "contribute"):
			self.assertTrue(tool_matches_mode("stop_runner", MODES[mode]["tools"]), mode)
		self.assertFalse(tool_matches_mode("stop_runner", MODES["chat"]["tools"]))


class _FakeApi:
	"""The api driver's store, in memory: runners are created, updated and read back as sent."""

	WS = "a" * 24

	def __init__(self):
		self.runners = {}

	def __call__(self, method, endpoint, data=None):
		path = endpoint.split("?")[0].strip("/")
		if path.startswith("workspace"):
			return {"_id": self.WS, "id": self.WS, "name": "ws"}
		if path == "runners" and method == "POST":
			rid = f"{len(self.runners) + 1:024x}"
			self.runners[rid] = {**json.loads(json.dumps(data, default=str)), "_id": rid}
			return {"id": rid}
		if path.startswith("runner/"):
			rid = path.split("/")[1]
			if method == "PUT":
				self.runners[rid] = {**json.loads(json.dumps(data, default=str)), "_id": rid}
			return self.runners.get(rid) if method == "GET" else {"id": rid}
		if path == "runners/any":
			return list(self.runners.values())
		if path == "findings/_search":
			return {"items": [], "total": 0}
		return {"id": "f" * 24}


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestShellOutputOnApi(unittest.TestCase):
	"""The api driver keeps a command's output on its runner record too, and get_runner re-reads it."""

	def test_run_shell_then_get_runner(self):
		api = _FakeApi()
		with patch("secator.hooks.api._make_request", side_effect=api), \
			patch("secator.query.api.ApiBackend._make_request", side_effect=lambda method, endpoint, data=None: api(
				method, endpoint, data), autospec=False):
			ctx = ActionContext(targets=["t.com"], model="m", dangerous=True,
			                    context={"drivers": ["api"], "workspace_id": _FakeApi.WS})
			out = list(dispatch(Call("run_shell", {"command": "seq 1 500", "description": "Count"}, id="sh"), ctx))
			runner_id = next(o for o in out if getattr(o, "ai_type", "") == "shell_output").extra_data["runner_id"]
			self.assertIn(runner_id, api.runners)
			dicts, errors = _results("get_runner", ctx, runner_id=runner_id, output_grep="^49[89]$")
		self.assertEqual(errors, [])
		self.assertEqual(dicts[0]["output"], "[2 of 500 lines match]\n498:498\n499:499")


if __name__ == '__main__':
	unittest.main()
