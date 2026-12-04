"""Tools that act on the conversation itself: the plan, the mode, the end of the turn."""
import uuid

from secator.ai.prompts import normalize_mode
from secator.ai.tools.base import BaseTool, ToolError, _function
from secator.output_types import Ai, Info

_PLAN_STATUSES = ("pending", "in_progress", "done", "skipped")
_MAX_PLAN_ITEMS = 30
_MAX_PLAN_TEXT = 300
_MODE_RANK = {"chat": 0, "scan": 1, "exploit": 2}


class UpdatePlan(BaseTool):
	name = "update_plan"
	auto_allow = True
	schema = _function("update_plan", (
		"Maintain a short, user-visible to-do list for a multi-step task. Call it to lay out your "
		"plan, and AGAIN each time a step's state changes (mark one in_progress, then done). Pass the "
		"WHOLE list every time — it replaces the current plan. Keep exactly one step in_progress. Use "
		"it for genuinely multi-step work (recon -> enumerate -> exploit), not for a single action."
	), {
		"items": {
			"type": "array",
			"description": "The full ordered to-do list (replaces the previous one).",
			"items": {
				"type": "object",
				"properties": {
					"text": {"type": "string", "description": "Short description of the step."},
					"status": {"type": "string", "enum": list(_PLAN_STATUSES), "description": "Step state (default pending)."}
				},
				"required": ["text"]
			}
		}
	}, ["items"])

	def run(self, call, ctx):
		items = call.get("items")
		if not isinstance(items, list) or not items:
			raise ToolError("update_plan requires a non-empty `items` list of {text, status}.")
		plan = []
		for raw in items[:_MAX_PLAN_ITEMS]:
			raw = {"text": raw} if isinstance(raw, str) else raw
			text = str(raw.get("text") or "").strip() if isinstance(raw, dict) else ""
			if text:
				status = str(raw.get("status") or "pending").strip().lower()
				plan.append({"text": text[:_MAX_PLAN_TEXT], "status": status if status in _PLAN_STATUSES else "pending"})
		if not plan:
			raise ToolError("update_plan: no valid items (each needs a non-empty `text`).")
		done = sum(1 for step in plan if step["status"] in ("done", "skipped"))
		current = next((step["text"] for step in plan if step["status"] == "in_progress"), "")
		yield Ai(content=current or f"{done}/{len(plan)} steps done", ai_type="plan",
		         extra_data={"items": plan, "done": done, "total": len(plan)})


class ChangeMode(BaseTool):
	name = "change_mode"
	auto_allow = True
	ends_segment = True
	schema = _function("change_mode", (
		"Switch your OWN operating mode when the task needs capabilities your current mode lacks. "
		"If you are in read-only chat and the user asks you to scan, do recon, attack, or exploit, "
		"call change_mode(mode='scan') and then carry out the request — do NOT ask the user to "
		"switch modes, change it yourself. 'scan' unlocks tasks/workflows/shell + finding writes; "
		"'exploit' is for focused exploitation of a known vulnerability. "
		"Example (good): change_mode(mode='scan', reason='user asked to run reconnaissance')."
	), {
		"mode": {
			"type": "string",
			"enum": ["scan", "exploit"],
			"description": "The mode to switch to: 'scan' (recon/scanning/active testing) or 'exploit'."
		},
		"reason": {"type": "string", "description": "Short reason for the switch (optional)."}
	}, ["mode"])

	def run(self, call, ctx):
		requested = normalize_mode(call.get("mode") or "")
		current = normalize_mode(ctx.mode or "")
		if not ctx.mode_is_auto and ctx.mode == "chat":
			raise ToolError("Cannot change mode: this session is pinned to read-only chat. "
			                "Ask the user to switch the mode to 'auto' or an action mode.")
		if requested not in ("scan", "exploit"):
			raise ToolError(f"Invalid change_mode target '{requested}'. Choose 'scan' or 'exploit'.")
		rank, current_rank = _MODE_RANK[requested], _MODE_RANK.get(current, -1)
		if rank < current_rank:
			raise ToolError(f"Cannot change mode from '{current}' to '{requested}': change_mode "
			                "only escalates (e.g. scan -> exploit), it cannot de-escalate.")
		if rank == current_rank:
			yield Info(message=f"Already in '{current}' mode — no change needed; continue with the task.")
			return
		yield Ai(content=requested, ai_type="mode_changed")


class Stop(BaseTool):
	name = "stop"
	auto_allow = True
	injected = True
	ends_turn = ends_segment = True
	schema = _function("stop", (
		"End your turn. Call when the user's request has been fulfilled, or when you hit a blocker "
		"you cannot resolve without user input. Offer concrete next steps via `choices` (renders as "
		"clickable buttons) only when each is executable as-is; omit `choices` when the task is "
		"simply complete or when asking an open question (e.g. which target) — ask it in `reason`."
	), {
		"reason": {
			"type": "string",
			"description": "Why you are stopping (summary of accomplishments or description of blocker)."
		},
		"choices": {
			"type": "array",
			"items": {"type": "string"},
			"minItems": 2,
			"description": "Optional list of 2 or more concrete actions you can execute as-is, or known options to "
			               "pick from. Never a choice that asks the user to provide input (e.g. 'Provide a target'). "
			               "With only one next step, propose it in `reason` and omit `choices`."
		},
		"multiple": {
			"type": "boolean",
			"description": "Set true when the choices are NOT mutually exclusive and the user could pick SEVERAL "
			               "(multi-select) — common for independent next actions, e.g. ['Port scan', 'Directory "
			               "brute-force', 'Vulnerability scan'] the user may want to run together. Omit or false "
			               "only for a genuine pick-exactly-one question (e.g. 'Which target?')."
		}
	}, ["reason"])

	def run(self, call, ctx):
		choices = call.get("choices") or []
		multiple = bool(call.get("multiple", False))
		# The shape of every prompt doc: a front end that waits for an answer makes it pending.
		yield Ai(content=call.get("reason", "completed"), ai_type="stopped", choices=choices, multiple=multiple,
		         extra_data={"permission_type": "", "value": "", "choices": choices, "multiple": multiple,
		                     "prompt_uuid": str(uuid.uuid4())})


# The stop offered when nobody can pick a next step: no `choices`.
STOP_TOOL_SCHEMA_SIMPLE = _function("stop", (
	"Stop the current session. Call when the request has been fulfilled or when you encounter a blocker "
	"that cannot be resolved without user input."
), {"reason": Stop.schema["function"]["parameters"]["properties"]["reason"]}, ["reason"])
