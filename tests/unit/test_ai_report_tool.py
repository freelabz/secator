"""The `report` tool: offered only with a report store, asks before creating or changing another chat's report,
and the api driver's store talks to the remote report endpoints."""
import json
import types
import unittest
from unittest import mock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.interactivity import Answer, Frontend
else:  # the class below is still defined when the ai addon is absent (its tests are skipped)
	Frontend = object

_FINDINGS = [
	{"_id": "f1", "_uuid": "u1", "_type": "vulnerability", "name": "sqli"},
	{"_id": "f2", "_uuid": "u2", "_type": "port", "port": 443},
	{"_id": "f3", "_uuid": "u3", "_type": "vulnerability", "name": "dup", "_context": {"workspace_duplicate": True}},
	{"_id": "f4", "_uuid": "u4", "_type": "certificate"},
]


class _Answers(Frontend):
	interactive = True

	def __init__(self, answer):
		self.answer, self.asked = answer, []

	def ask(self, prompt):
		yield from ()
		self.asked.append(prompt)
		return Answer(self.answer)


class _Engine:
	"""The query engine: the findings above, and the api backend's HTTP client."""

	def __init__(self):
		self.backend = mock.Mock()
		self.queries = []

	def search(self, query, limit=0, **kwargs):
		self.queries.append(query)
		uuids = (query.get("_uuid") or {}).get("$in")
		return [f for f in _FINDINGS if (f["_uuid"] in uuids if uuids else f["_type"] == query.get("_type"))]


def _execute(args, ctx, *more):
	from secator.ai.tools.pipeline import execute
	calls = [types.SimpleNamespace(id=f"tc{i}", function=types.SimpleNamespace(name="report", arguments=json.dumps(a)))
	         for i, a in enumerate((args, *more))]
	items, steps = [], execute(calls, ctx)
	while True:
		try:
			items.append(next(steps))
		except StopIteration:
			return items


def _cards(items):
	return [i for i in items if getattr(i, "ai_type", "") == "report"]


@unittest.skipUnless(ADDONS_ENABLED['ai'], "ai addon not installed")
class TestReportTool(unittest.TestCase):

	def setUp(self):
		from secator.ai.actions import ActionContext
		self.engine = _Engine()
		self.reports = {}
		self.engine.backend._make_request.side_effect = self._api
		self.ctx = ActionContext(
			targets=[], model="m", backend=_Answers("allow"), session_id="chat1", tools={"report"},
			context={"workspace_id": "ws1", "drivers": ["api"]}, _query_engine=self.engine)

	def _api(self, method, endpoint, data=None):
		"""The remote report endpoints, in memory."""
		if method == "POST" and endpoint == "reports":
			report_id = f"r{len(self.reports) + 1}"
			self.reports[report_id] = {**data, "_id": report_id, "context": {"workspace_id": data.pop("workspace_id")}}
			return {"created": True, "_id": report_id}
		if method == "POST" and endpoint.startswith("reports/_search"):
			return {"total": 1, "items": [r for r in self.reports.values() if r["context"]["workspace_id"] == data[
				"context.workspace_id"]]}
		report = self.reports.get(endpoint.split("/")[1], {})
		if method == "PUT":
			report.update(data)
		return report

	def test_offered_only_with_a_report_store(self):
		from secator.ai.tools import build_tool_schemas

		def offered(drivers, mode="chat"):
			schemas = build_tool_schemas(mode, backend=Frontend(), context={"drivers": drivers})
			return "report" in [s["function"]["name"] for s in schemas]
		self.assertTrue(offered(["api"]))
		self.assertTrue(offered(["api"], "scan"))
		self.assertFalse(offered([]))
		self.assertFalse(offered(["mongodb"]))
		self.assertFalse(offered(["api"], "monitor"))

	def test_create_asks_then_embeds_the_vulnerabilities(self):
		items = _execute({"operation": "create", "name": "Q4", "executive_summary": "Two issues."}, self.ctx)
		self.assertEqual([p.ptype for p in self.ctx.backend.asked], ["report"])
		report = self.reports["r1"]
		self.assertEqual([f["_uuid"] for f in report["vulnerabilities"]], ["u1"])   # the duplicate left out
		self.assertEqual((report["executiveSummary"], report["ai_session_id"]), ("Two issues.", "chat1"))
		self.assertEqual(report["context"]["workspace_id"], "ws1")
		card = _cards(items)[0]
		self.assertEqual(card.extra_data["action"], "created")
		self.assertEqual(card.extra_data["report"]["_id"], "r1")
		self.assertEqual(card.extra_data["report"]["counts"], {"vulnerabilities": 1})
		self.assertEqual(card.extra_data["finding_uuids"], ["u1"])

	def test_denied_create_writes_nothing(self):
		self.ctx.backend = _Answers("deny")
		items = _execute({"operation": "create", "name": "Q4"}, self.ctx)
		self.assertEqual(self.reports, {})
		self.assertFalse(_cards(items))

	def test_changes_to_a_report_of_this_chat_are_not_asked(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		self.ctx.backend.asked.clear()
		items = _execute({"operation": "add_findings", "report_id": "r1", "finding_uuids": ["u2", "u4"]}, self.ctx)
		self.assertEqual(self.ctx.backend.asked, [])
		self.assertEqual([f["_uuid"] for f in self.reports["r1"]["ports"]], ["u2"])   # a certificate has no section
		self.assertEqual(_cards(items)[0].extra_data["report"]["counts"], {"vulnerabilities": 1, "ports": 1})
		items = _execute({"operation": "remove_findings", "report_id": "r1", "finding_uuids": ["u1", "nope"]}, self.ctx)
		self.assertEqual(self.reports["r1"]["vulnerabilities"], [])
		self.assertEqual(_cards(items)[0].extra_data["finding_uuids"], ["u1"])

	def test_changes_to_another_report_are_asked(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		self.reports["r1"]["ai_session_id"] = "other"
		self.ctx.backend = _Answers("deny")
		_execute({"operation": "update", "report_id": "r1", "name": "Renamed"}, self.ctx)
		self.assertEqual(len(self.ctx.backend.asked), 1)
		self.assertEqual(self.reports["r1"]["name"], "Q4")
		self.ctx.backend = _Answers("allow")
		_execute({"operation": "update", "report_id": "r1", "name": "Renamed"}, self.ctx)
		self.assertEqual(self.reports["r1"]["name"], "Renamed")

	def test_report_of_another_workspace_is_not_found(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		self.reports["r1"]["context"]["workspace_id"] = "ws2"
		items = _execute({"operation": "update", "report_id": "r1", "name": "x"}, self.ctx)
		self.assertTrue(any("Report not found" in str(getattr(i, "message", "")) for i in items))
		self.assertEqual(self.reports["r1"]["name"], "Q4")

	def test_list_returns_summaries_to_the_model(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1", "u2"]}, self.ctx)
		_execute({"operation": "list"}, self.ctx)
		rows = [i for i in self.ctx.results if isinstance(i, dict) and i.get("_type") == "report" and "counts" in i]
		self.assertEqual([(r["_id"], r["name"], r["counts"]) for r in rows],
		                 [("r1", "Q4", {"vulnerabilities": 1, "ports": 1})])

	def test_model_reads_the_report_id_of_a_change(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		done = [i for i in self.ctx.results if isinstance(i, dict) and i.get("_type") == "report"]
		self.assertEqual((done[0]["action"], done[0]["report"]["_id"]), ("created", "r1"))

	def test_nothing_to_change_fails_before_asking(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		self.reports["r1"]["ai_session_id"] = "other"
		self.ctx.backend = _Answers("allow")
		items = _execute({"operation": "remove_findings", "report_id": "r1", "finding_uuids": ["nope"]}, self.ctx)
		self.assertEqual(self.ctx.backend.asked, [])
		self.assertTrue(any("Nothing to change" in str(getattr(i, "message", "")) for i in items))

	def test_report_of_a_subagent_is_not_asked(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		self.reports["r1"]["ai_session_id"] = "sub1"
		self.ctx.subagent_sessions.add("sub1")
		self.ctx.backend.asked.clear()
		_execute({"operation": "update", "report_id": "r1", "name": "Renamed"}, self.ctx)
		self.assertEqual((self.ctx.backend.asked, self.reports["r1"]["name"]), ([], "Renamed"))

	def test_report_id_stays_in_its_path_segment(self):
		from secator.ai.tools.reports import ApiReportStore
		ApiReportStore(self.ctx).get("../reports/_search?x=1")
		self.assertEqual(self.engine.backend._make_request.call_args[0][:2], ("GET", "report/..%2Freports%2F_search%3Fx%3D1"))

	def test_changes_of_one_batch_all_land(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		_execute({"operation": "add_findings", "report_id": "r1", "finding_uuids": ["u2"]},
		         self.ctx, {"operation": "remove_findings", "report_id": "r1", "finding_uuids": ["u1"]})
		self.assertEqual(([f["_uuid"] for f in self.reports["r1"]["ports"]], self.reports["r1"]["vulnerabilities"]),
		                 (["u2"], []))

	def test_a_capped_search_says_so_even_after_duplicates_are_dropped(self):
		with mock.patch("secator.ai.tools.reports._MAX_FINDINGS", 2):
			# create: two vulnerabilities read (one a workspace duplicate), so one embedded, and the cap is said
			_execute({"operation": "create", "name": "Q4"}, self.ctx)
			_execute({"operation": "create", "name": "Q5", "finding_uuids": ["u1"]}, self.ctx)
			_execute({"operation": "add_findings", "report_id": "r2", "finding_uuids": ["u2", "u3"]}, self.ctx)
		done = [i for i in self.ctx.results if isinstance(i, dict) and i.get("_type") == "report"]
		self.assertEqual([d["report"]["counts"] for d in done], [{"vulnerabilities": 1}] * 2 + [
			{"vulnerabilities": 1, "ports": 1}])
		self.assertEqual(["note" in d for d in done], [True, False, True])

	def test_a_capped_search_with_nothing_new_says_so(self):
		_execute({"operation": "create", "name": "Q4", "finding_uuids": ["u1"]}, self.ctx)
		with mock.patch("secator.ai.tools.reports._MAX_FINDINGS", 2):
			items = _execute({"operation": "add_findings", "report_id": "r1", "finding_uuids": ["u1", "u3"]}, self.ctx)
		self.assertTrue(any("The first 2 matching findings" in str(getattr(i, "message", "")) for i in items))
		with mock.patch("secator.ai.tools.reports._MAX_FINDINGS", 1):   # create: the one finding read is a duplicate
			items = _execute({"operation": "create", "name": "Q5", "finding_uuids": ["u3"]}, self.ctx)
		self.assertTrue(any("The first 1 matching findings" in str(getattr(i, "message", "")) for i in items))
		self.assertEqual(list(self.reports), ["r1"])
