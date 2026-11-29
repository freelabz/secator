"""AI tool that creates a report on the api driver's remote backend.

* ``create_report`` — build a report (name, type, language, AI-written summary) from the
workspace findings and store it on the remote backend.

The report store lives on the remote backend of the ``api`` driver, so this tool exists only
when that driver is active (``requires_driver``): the local stores (json / sqlite / mongodb)
have no report store, and the tool is never offered to the model on them.
"""
from typing import Dict, Generator

from secator.ai.actions import ActionContext, _get_result_context
from secator.ai.tools.base import BaseTool
from secator.ai.utils import _decrypt_dict
from secator.output_types import Ai, Error, Info, Warning

# Report types the remote report builder knows (anything else is shown as a custom type).
_REPORT_TYPES = ["external_pentest", "internal_pentest", "web_application", "red_team", "vulnerability_assessment"]

# Most findings embedded in one report.
_MAX_REPORT_FINDINGS = 500

# Tool argument -> report field.
_TEXT_FIELDS = {
	"name": "name", "company_name": "companyName", "description": "description", "executive_summary": "executiveSummary",
}


class CreateReport(BaseTool):
	name = "create_report"
	action = "create_report"
	requires_driver = "api"
	# The guardrail layer allows the CALL; the handler asks the user before writing (a
	# non-interactive run denies it, unless the permission engine is bypassed).
	auto_allow = True
	schema = {
		"type": "function",
		"function": {
			"name": "create_report",
			"description": (
				"Create a security REPORT for this workspace on the remote backend, from its stored findings. "
				"Call it when the user asks for a report (e.g. 'write a pentest report for this workspace'), or "
				"offer it at the end of an engagement. The user is asked to approve before it is created. "
				"First read the findings with query_workspace, then write the `executive_summary` yourself from "
				"them. By default every non-false-positive vulnerability of the workspace is included; pass "
				"`finding_uuids` to include an exact set of findings instead (vulnerabilities, targets, domains, subdomains, "
				"ports, urls, technologies, tags). Returns the report id "
				"and a link to it: give the link to the user."
			),
			"parameters": {
				"type": "object",
				"properties": {
					"name": {"type": "string", "description": "Report title, e.g. 'Acme external pentest - Q4'."},
					"report_type": {
						"type": "string",
						"enum": _REPORT_TYPES,
						"description": "Kind of engagement the report covers. Default: external_pentest."
					},
					"language": {
						"type": "string",
						"enum": ["en", "fr"],
						"description": "Language of the report's fixed wording. Default: en."
					},
					"company_name": {"type": "string", "description": "The audited client / organization, if known."},
					"description": {"type": "string", "description": "Optional short scope description."},
					"executive_summary": {
						"type": "string",
						"description": (
							"Executive summary in plain-text paragraphs: overall risk, the most important "
							"findings and the top remediation priorities. Base it only on the workspace findings."
						)
					},
					"finding_uuids": {
						"type": "array",
						"items": {"type": "string"},
						"description": (
							"Optional `_uuid`s (from query_workspace results) of the exact findings to include. "
							"Omit to include every non-false-positive vulnerability."
						)
					}
				},
				"required": ["name", "executive_summary"]
			}
		}
	}

	def run(self, action: Dict, ctx: ActionContext) -> Generator:
		"""Ask the user, then create the report on the remote backend and return its id + link."""
		from secator.ai.actions import _ask_and_check
		from secator.ai.interactivity import RemoteBackend
		context = _get_result_context(action, ctx)
		fields = {key: str(action.get(arg) or "").strip() for arg, key in _TEXT_FIELDS.items()}
		uuids = action.get("finding_uuids")
		if uuids is None:
			uuids = []
		elif isinstance(uuids, str):
			uuids = [uuids]
		if not isinstance(uuids, list):
			yield Error(message="create_report `finding_uuids` must be a list of `_uuid` strings.", _context=context)
			return
		uuids = [str(u).strip() for u in uuids if str(u).strip()]
		if ctx.encryptor:
			fields = _decrypt_dict(fields, ctx.encryptor)
		if not fields["name"] or not fields["executiveSummary"]:
			yield Error(message="create_report requires a report `name` and an `executive_summary`.", _context=context)
			return
		engine = ctx.get_query_engine()
		if getattr(engine.backend, "name", "") != "api":
			yield Error(message=(
				"create_report needs the api driver: reports are stored on its remote backend. "
				"Run with `--driver api` to create one."), _context=context)
			return
		report_type = action.get("report_type") if action.get("report_type") in _REPORT_TYPES else "external_pentest"
		language = action.get("language") if action.get("language") in ("en", "fr") else "en"
		query = {"_uuid": {"$in": uuids}} if uuids else {"_type": "vulnerability", "_duplicate": {"$ne": True}}
		try:
			matched = engine.count(query)
		except Exception as e:
			yield Error(message=f"create_report could not read the workspace findings: {e}", _context=context)
			return
		if not matched:
			yield Error(message=(
				"create_report found no matching finding in this workspace (false positives are excluded): "
				"check the `finding_uuids` from query_workspace results."), _context=context)
			return

		if ctx.dry_run:
			yield Info(message=f"[DRY RUN] Would create report '{fields['name']}' from {matched} finding(s)",
			           _context=context)
			return

		if not ctx.dangerous:
			summary = fields["executiveSummary"]
			denial = yield from _ask_and_check(
				ctx, isinstance(ctx.backend, RemoteBackend),
				question=f"Create report '{fields['name']}' ({report_type}, {language}) from {matched} finding(s)?",
				permission_type="create_report",
				value=fields["name"],
				deny_message=f"Report not created: the user did not approve creating '{fields['name']}'.",
				command=f"Summary: {summary[:300] + '...' if len(summary) > 300 else summary or '(none)'}")
			if denial:
				yield Warning(message=denial, _context=context)
				return

		report = {k: v for k, v in fields.items() if v}
		report.update(type=report_type, language=language)
		try:
			created = engine.backend.create_report(report, query, limit=_MAX_REPORT_FINDINGS)
		except Exception as e:
			yield Error(message=f"create_report failed: {e}", _context=context)
			return
		total = sum(created["counts"].values())
		message = f"Report '{fields['name']}' created with {total} finding(s)"
		if created["truncated"]:
			message += f" (capped at {_MAX_REPORT_FINDINGS}: pass finding_uuids to choose them)"
		if created["skipped"]:
			message += f" ({created['skipped']} finding(s) of a type a report does not hold were left out)"
		message += f": {created['url']}" if created["url"] else f" (id {created['_id']})"
		yield Ai(
			content=message,
			ai_type="create_report",
			extra_data={"report_id": created["_id"], "url": created["url"], "findings": created["counts"]},
			_context=context,
		)
		yield {
			"_type": "report_created", "report_id": created["_id"], "url": created["url"], "name": fields["name"],
			"findings": created["counts"], "truncated": created["truncated"], "skipped": created["skipped"],
			"message": message,
			"_context": {**context, "ai_query_result": True},
		}
