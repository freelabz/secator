"""The report tool: list the workspace reports, create one, add or remove findings, update its text."""
from urllib.parse import quote

from secator.ai.tools.base import BaseTool, ToolError, ToolStore, _function, _param, result_context
from secator.config import CONFIG
from secator.output_types import Ai, Info

_ACTIONS = ("list", "create", "add_findings", "remove_findings", "update")
_DONE = {"create": "created", "add_findings": "added", "remove_findings": "removed", "update": "updated"}
_FIELDS = {"name": "name", "executive_summary": "executiveSummary", "language": "language"}   # argument -> report key
_MAX_FINDINGS = 500
_MAX_LISTED = 50


class ReportStore(ToolStore):
	"""Where the ``report`` tool keeps reports, as documents.

	A report holds its findings as full documents, in one list per finding type (``SECTIONS``), next to
	its own fields (``name``, ``type``, ``language``, ``executiveSummary``, ``ai_session_id``). The store
	scopes every method to the run's workspace (``self.ctx.context``), never to an argument.
	"""
	tool = "report"
	SECTIONS = {"vulnerability": "vulnerabilities", "subdomain": "subdomains", "domain": "domains",
	            "target": "hosts", "port": "ports", "url": "urls", "technology": "technologies", "tag": "tags"}

	def list(self, limit):
		"""Reports of the workspace, newest first."""
		raise NotImplementedError

	def get(self, report_id):
		"""The report of the workspace with that id, or None."""
		raise NotImplementedError

	def create(self, report):
		"""Store a new report; returns it as stored (with its ``_id``)."""
		raise NotImplementedError

	def save(self, report_id, changes):
		"""Set ``changes`` (top-level keys) on a report."""
		raise NotImplementedError


class ApiReportStore(ReportStore):
	"""Reports of the api driver's remote backend, with the user's configured credential."""
	backend = "api"

	def _request(self, method, endpoint, data=None):
		return self.ctx.get_query_engine().backend._make_request(method, endpoint, data)

	def list(self, limit):
		query = {"context.workspace_id": self.ctx.context.get("workspace_id")}
		result = self._request("POST", f"{CONFIG.addons.api.report_search_endpoint}?limit={limit}", query) or {}
		return result.get("items", []) if isinstance(result, dict) else result

	def _endpoint(self, report_id):
		return CONFIG.addons.api.report_endpoint.format(report_id=quote(str(report_id), safe=""))

	def get(self, report_id):
		from requests import HTTPError
		try:
			report = self._request("GET", self._endpoint(report_id))
		except HTTPError as e:
			if e.response is not None and e.response.status_code == 404:
				return None
			raise
		if not isinstance(report, dict) or (report.get("context") or {}).get("workspace_id") != self.ctx.context.get(
				"workspace_id"):
			return None
		return report

	def create(self, report):
		result = self._request("POST", CONFIG.addons.api.report_create_endpoint, {
			**report, "workspace_id": self.ctx.context.get("workspace_id")}) or {}
		return {**report, **result}

	def save(self, report_id, changes):
		self._request("PUT", self._endpoint(report_id), changes)


def _summary(report):
	"""What the model and the report card read of a report."""
	counts = {section: len(report.get(section) or []) for section in ReportStore.SECTIONS.values()}
	return {"_id": str(report.get("_id", "")), "name": report.get("name", ""), "type": report.get("type", ""),
	        "language": report.get("language", ""), "counts": {k: v for k, v in counts.items() if v},
	        "url": report.get("url", "")}


class Report(BaseTool):
	name = "report"
	auto_allow = needs_store = True
	ends_segment = True   # a call reads the report its write replaces: the next call of the batch reads it after
	schema = _function("report", (
		"Manage the security REPORTS of this workspace (`operation`): `list` them; `create` one from findings (by default "
		"every vulnerability, false positives and duplicates left out); `add_findings` / `remove_findings` by "
		"`_uuid` (from query_workspace); `update` its name, executive summary or language. Creating a report, or "
		"changing one this conversation did not create, asks the user first. Write the executive summary "
		"yourself from the findings you read."
	), {
		"operation": _param("string", "What to do.", enum=list(_ACTIONS)),
		"report_id": _param("string", "The report's `_id` (from `list` or `create`), for every action but list/create."),
		"name": _param("string", "Report title (create, update)."),
		"executive_summary": _param("string", "Overall risk, key findings, top remediation priorities (create, update)."),
		"report_type": _param("string", "Kind of engagement, e.g. external_pentest, web_application (create)."),
		"language": _param("string", "Language of the report, e.g. en, fr (create, update)."),
		"finding_uuids": _param("array", "Findings by `_uuid` (create, add_findings, remove_findings).",
		                        items={"type": "string"}),
	}, ["operation"])

	def empty_result(self, call):
		return "No report in this workspace yet."

	def display(self, call):
		return f"report {call.get('operation', '')} {call.get('report_id') or call.get('name') or ''}".strip()

	def preflight(self, call, ctx):
		"""Check the call and work out its write, then ask the user when it creates a report or changes another one."""
		from secator.ai.tools.permissions import ask
		action = call.get("operation")
		if action not in _ACTIONS:
			raise ToolError(f"report: `operation` must be one of {', '.join(_ACTIONS)}.")
		store = self.store(ctx)
		call.state = {"store": store}
		if action == "list":
			return None
		uuids = [str(u).strip() for u in call.get("finding_uuids") or [] if str(u).strip()]
		fields = {key: str(call[arg]).strip() for arg, key in _FIELDS.items() if str(call.get(arg) or "").strip()}
		report = None
		if action == "create":
			if not fields.get("name"):
				raise ToolError("report create needs a `name`.")
		else:
			report = store.get(str(call.get("report_id") or "").strip())
			if report is None:
				raise ToolError("Report not found in this workspace: use a `report_id` from report(operation='list').")
		changes, touched, capped = self._changes(action, report, fields, uuids, ctx)
		if not changes:
			raise ToolError("Nothing to change: no matching finding, or no new `name`, `executive_summary` or "
			                "`language`.", "warning")
		call.state.update(report=report, changes=changes, touched=touched, capped=capped)
		sessions = {ctx.session_id, *ctx.subagent_sessions} - {""}
		if ctx.dangerous or (report is not None and report.get("ai_session_id") in sessions):
			return None
		what = (f"Create report {fields['name']!r} with {len(touched)} finding(s)?" if action == "create" else
		        f"{action.replace('_', ' ').capitalize()} on report {report.get('name')!r}, not created in this chat?")
		denial = yield from ask(ctx, what, "report", call.get("report_id") or fields["name"],
		                        f"Report not changed: the user did not approve ({action}).", command=self.display(call))
		if denial:
			raise ToolError(denial, "warning")
		return None

	def run(self, call, ctx):
		state, action = call.state, call["operation"]
		store = state["store"]
		context = {**result_context(call, ctx), "ai_query_result": True}   # the model reads it, it is not stored
		if action == "list":
			for report in store.list(_MAX_LISTED):
				yield {"_type": "report", **_summary(report), "_context": context}
			return
		if ctx.dry_run:
			yield Info(message=f"[DRY RUN] Would {action} report {call.get('report_id') or call.get('name')}")
			return
		changes, report = state["changes"], state["report"]
		if action == "create":
			report = store.create({"type": str(call.get("report_type") or "external_pentest"), "language": "en",
			                       **changes, "ai_session_id": ctx.session_id})
		else:
			store.save(report["_id"], changes)
			report = {**report, **changes}
		summary = _summary(report)
		done = {"action": _DONE[action], "report": summary, "finding_uuids": state["touched"]}
		if state["capped"]:
			done["note"] = f"Read the first {_MAX_FINDINGS} matching findings only: add the others with add_findings."
		yield Ai(content=f"Report {summary['name']!r} {_DONE[action]} ({sum(summary['counts'].values())} finding(s)) "
		                 f"{summary['url']}".strip(), ai_type="report", extra_data=done)
		yield {"_type": "report", **done, "_context": context}

	def _changes(self, action, report, fields, uuids, ctx):
		"""The keys the call sets on the report, the uuids of the findings it adds or removes, whether it hit the cap."""
		if action in ("create", "add_findings"):
			if action == "add_findings" and not uuids:
				raise ToolError("report add_findings needs `finding_uuids`.")
			report = report or {}
			held = {f.get("_uuid") for section in ReportStore.SECTIONS.values() for f in report.get(section) or []}
			found, capped = self._findings(ctx, uuids)
			findings = [f for f in found if f.get("_uuid") not in held]
			if capped and not findings:
				raise ToolError(f"The first {_MAX_FINDINGS} matching findings are duplicates or already in the report: "
				                f"pass the `finding_uuids` of others.")
			if action == "create" and not findings:
				raise ToolError("No matching finding in this workspace: check the `finding_uuids` from query_workspace.")
			sections = {}
			for finding in findings:
				section = ReportStore.SECTIONS[finding["_type"]]
				sections.setdefault(section, list(report.get(section) or [])).append(finding)
			return ({**fields, **sections} if action == "create" else sections), [f["_uuid"] for f in findings], capped
		if action == "remove_findings":
			held = {section: report.get(section) or [] for section in ReportStore.SECTIONS.values()}
			kept = {section: [f for f in found if f.get("_uuid") not in uuids] for section, found in held.items()}
			changes = {section: kept[section] for section in held if len(kept[section]) != len(held[section])}
			return changes, [f["_uuid"] for section in changes for f in held[section] if f.get("_uuid") in uuids], False
		return {k: v for k, v in fields.items() if report.get(k) != v}, [], False

	@staticmethod
	def _findings(ctx, uuids):
		"""The findings a report takes (these uuids, or every vulnerability; workspace duplicates left out), and
		whether the search hit the cap."""
		query = {"_uuid": {"$in": uuids}} if uuids else {"_type": "vulnerability"}
		docs = ctx.get_query_engine().search(query, limit=_MAX_FINDINGS)
		return [d for d in docs if d.get("_type") in ReportStore.SECTIONS
		        and not (d.get("_context") or {}).get("workspace_duplicate")], len(docs) >= _MAX_FINDINGS
