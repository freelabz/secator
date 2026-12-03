"""What external tools import: the context they run in, and how they run a task."""
from secator.ai.tools.base import ActionContext, Call, result_context  # noqa: F401
from secator.output_types import Warning


def run_task_from_tool(ctx, name, targets=None, opts=None, description=None, runner_type="task"):
	"""Run a task or workflow from a tool, through the same permission check as a call the model makes."""
	from secator.ai.tools import TOOLS_BY_NAME
	from secator.ai.tools.permissions import authorize
	from secator.ai.tools.pipeline import dispatch
	if f"run_{runner_type}" not in TOOLS_BY_NAME:
		yield Warning(message=f"Unknown action: {runner_type}")
		return
	call = Call(f"run_{runner_type}", {
		"name": name, "targets": list(targets or []), "opts": dict(opts or {}),
		"description": description or f"Run {name}"})
	denial = None if ctx.dangerous else (yield from authorize(call, ctx))
	if denial:
		yield Warning(message=f"{runner_type} {name!r} denied: {denial}", _context=result_context(call, ctx))
		return
	yield from dispatch(call, ctx)
