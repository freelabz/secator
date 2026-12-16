"""Tools of the ai task: the built-in ones, registered in the order the model sees them."""
from secator.ai.mode import build_tool_schemas, resolve_extra_tools  # noqa: F401
from secator.ai.tools.base import (  # noqa: F401
	BaseTool, Call, ToolError, TOOLS, TOOLS_BY_NAME, TOOLS_BY_ACTION, TOOL_SCHEMAS, _add, register_ai_tool)
from secator.ai.tools.runners import DescribeWorkflow, RunTask, RunWorkflow
from secator.ai.tools.subagent import MessageSubagent, RunSubagent
from secator.ai.tools.shell import RunShell
from secator.ai.tools.runner_admin import ListRunners, GetRunner, StopRunner
from secator.ai.tools.findings import QueryWorkspace, AddFinding, UpdateFinding, AddNote
from secator.ai.tools.verdicts import (
	MarkVulnExploited, MarkVulnExploitInProgress, MarkVulnFalsePositive, MarkVulnFixed, MarkVulnExploitFailed)
from secator.ai.tools.web import FetchUrl
from secator.ai.tools.search import WebSearch
from secator.ai.tools.session import UpdatePlan, ChangeMode, Stop, STOP_TOOL_SCHEMA_SIMPLE  # noqa: F401
from secator.ai.tools.jobs import CheckBackgroundJobs, CancelBackgroundJob

for _tool in (
		RunTask, RunSubagent, MessageSubagent, RunWorkflow, DescribeWorkflow, RunShell, QueryWorkspace, AddFinding,
		MarkVulnExploited,
		MarkVulnFalsePositive, MarkVulnFixed, MarkVulnExploitFailed, MarkVulnExploitInProgress, UpdateFinding, AddNote,
		FetchUrl, UpdatePlan, WebSearch, ListRunners, GetRunner, StopRunner, ChangeMode, CheckBackgroundJobs,
		CancelBackgroundJob, Stop):
	_add(_tool())

STOP_TOOL_SCHEMA = Stop.schema
