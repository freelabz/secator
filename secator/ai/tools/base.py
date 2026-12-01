"""Tool contract of the ai task: the call, the tool, the context tools run in, the registry."""
import fnmatch
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from secator.ai.encryption import NullEncryptor
from secator.ai.history import TOOL_ACK_RESULT
from secator.output_types import Ai

_TARGETS_SCHEMA = {
	"type": "array",
	"items": {"type": "string"},
	"description": "List of targets (hosts, URLs, IPs)."
}

_DESCRIPTION_SCHEMA = {
	"type": "string",
	"description": "A short plain-English statement of your INTENT — WHY you are running this, in 4-10 words. "
	               "Do NOT paste the command, and do NOT just repeat the task name; describe the PURPOSE. "
	               "BAD (never do this): 'nmap', 'httpx', 'curl -sk http://...'. "
	               "GOOD: 'Scan for open services and versions', 'Probe which HTTP methods are allowed', "
	               "'Fire the reflected-XSS payload at level 1'. Shown to the user in place of the bare task name."
}


def _param(kind, description, **more):
	return {"type": kind, "description": description, **more}


def _function(name, description, properties, required, **parameters):
	"""A tool schema in the function-calling format."""
	return {"type": "function", "function": {"name": name, "description": description, "parameters": {
		"type": "object", "properties": properties, "required": required, **parameters}}}


# (LLM usage key, runner context key, type) of the totals the ai task keeps on its context.
USAGE_COUNTERS = (
	("tokens", "ai_tokens", int),
	("prompt_tokens", "ai_prompt_tokens", int),
	("completion_tokens", "ai_completion_tokens", int),
	("cost", "ai_cost", float),
)
# Keys that describe one run: a child must not inherit its parent's identity or accounting.
_PER_RUN_CONTEXT_KEYS = ("task_id", "workflow_id", "scan_id", "task_chunk_id", "ai_subagent_count",
                         "ai_subagent_turn_count") + tuple(key for _, key, _ in USAGE_COUNTERS)


class ToolError(Exception):
	"""A tool failure, reported to the model as that call's result."""

	def __init__(self, message, level="error"):
		super().__init__(message)
		self.level = level


class Denial(str):
	"""Why a call was refused; ``unanswered`` when only an approval nobody could give was missing."""

	def __new__(cls, text, unanswered=False):
		denial = super().__new__(cls, text)
		denial.unanswered = unanswered
		return denial


class Call(dict):
	"""One tool call: its decrypted, coerced arguments, and its identity."""

	def __init__(self, name, args=None, id="", raw=None):
		super().__init__(args or {})
		self.name, self.id, self.raw = name, id, raw
		self.state = None     # what preflight leaves for run
		self.verdict = None   # the permission engine's verdict on this call
		self.failed = False   # the tool reports a failure that is not an Error item
		self.done = False     # preflight produced the whole result: nothing left to run
		self.kept = []        # the items the model reads as this call's result

	@property
	def description(self):
		"""The intent the model gave, or the argument that best names the call."""
		if not self:
			return "stopped" if self.name == "stop" else self.name
		return (self.get("description") or self.get("name", "") or self.get("query") or self.get("command")
		        or self.get("mode") or "unknown")

	def as_action(self, tool):
		"""The call as the ``action`` dict external tools are written against."""
		return {"action": tool.action, "description": self.description, **self,
		        "tool_call_id": self.id, "tool_call_name": self.name}


class BaseTool:
	"""One tool of the ai task. Subclasses set the attributes and write ``run``."""

	name: str = ""
	schema: dict = {}
	action: str = ""            # permission rule type; the tool name when empty
	auto_allow: bool = False    # the permission engine has no rule of its own for this tool
	injected: bool = False      # offered by the front end, not by the mode (`stop`)
	external: bool = False      # registered from outside core
	untrusted: bool = False     # fence the model-facing result as data
	keep_uuid: bool = False     # keep `_uuid` in the model-facing result
	runner_type: Optional[str] = None  # the call runs a child runner of this type
	stored: bool = False        # its results are workspace findings the model can read again by runner id
	ends_turn: bool = False     # `stop`: its doc is the end of the turn, no tool result follows
	ends_segment: bool = False  # changes the agent's state: the calls after it are admitted once it ran
	own_asks: bool = False      # its preflight puts the pending asks to the user in one prompt
	truncation_hint: str = ""   # how to get the rest of a result cut to the token budget
	timeout: int = 0            # seconds a call may run before it is answered as timed out; 0: no limit

	def permission(self, call):
		"""What the permission engine checks for this call."""
		return {**call, "action": self.action}

	def urls(self, call):
		"""URLs the call fetches: deny rules and the scope apply to them."""
		return ()

	def empty_result(self, call):
		"""Model-facing result of a call that produced no item."""
		return TOOL_ACK_RESULT

	def display(self, call):
		"""What a permission prompt or a denial shows for this call."""
		return ""

	def label(self, call):
		"""Short name of the call in a progress display."""
		return self.action

	def preflight(self, call, ctx):
		"""Checks and asks before the batch runs, as a function or a generator of items.

		Returns a ``Denial``, True when the call needs no run, or None; what ``run`` needs goes in ``call.state``.
		"""
		return None

	def run(self, call, ctx):
		"""Generator of the call's items; raises ``ToolError`` on failure."""
		raise NotImplementedError(f"AI tool {self.name!r} defines no handler")

	def handle(self, action, ctx):
		"""Run the tool on an action dict (the entry point external code calls)."""
		from secator.ai.tools.pipeline import dispatch
		args = {k: v for k, v in action.items() if k not in ("action", "tool_call_id", "tool_call_name")}
		builtin = TOOLS_BY_NAME.get(self.name) is self and not self.external
		return dispatch(Call(self.name, args, id=action.get("tool_call_id") or ""), ctx,
		                tool=self if builtin else ExternalTool(self))


class ExternalTool(BaseTool):
	"""An external tool behind the plugin API it was written against: its name, schema, action and ``run``."""
	external = auto_allow = True

	def __init__(self, tool):
		self.tool, self.name, self.schema, self.action = tool, tool.name, tool.schema, tool.action or tool.name

	def run(self, call, ctx):
		action = call.as_action(self)
		if call.id:  # the call's card: an external tool only yields its results
			shown = {k: v for k, v in action.items() if k not in ("action", "tool_call_id", "tool_call_name")}
			if shown["description"] == "unknown":
				del shown["description"]
			yield Ai(content=", ".join(f"{k}={v}" for k, v in shown.items() if k != "description"),
			         ai_type=self.name, extra_data=shown, _context=result_context(call, ctx))
		yield from self.tool.run(action, ctx)


def _nobody():
	from secator.ai.interactivity import Frontend
	return Frontend()


@dataclass
class ActionContext:
	"""What a tool call runs in: the run's options, its store and permission engine, and what it spawned."""
	targets: List[str]
	model: str
	api_key: str = ""
	api_base: str = ""
	fallback_model: str = ""
	encryptor: Any = field(default_factory=NullEncryptor)
	dry_run: bool = False
	verbose: bool = False
	context: Dict = field(default_factory=dict)
	results: List[Dict] = field(default_factory=list)
	max_workers: int = 3
	budget: Any = None        # the run's budget: a subagent gets its iteration limit
	subagent: bool = False
	mode: str = ""
	mode_is_auto: bool = True
	silent: bool = False
	sync: bool = True
	backend: Any = field(default_factory=_nobody, repr=False)   # the front end: who is asked, who is shown
	aborted: Callable = field(default=lambda: False, repr=False)   # whether the run was revoked
	session_id: str = ""
	isolated: bool = False    # shell commands run in a per-run container
	in_batch: bool = False    # the call runs next to others: the subagent cap of one turn applies
	in_scope: List = field(default_factory=list)
	out_of_scope: List = field(default_factory=list)
	dangerous: bool = False   # the operator bypasses the permission engine and the scope of children
	permission_engine: Any = field(default=None, repr=False)
	run_item_update_hooks: Optional[Callable] = field(default=None, repr=False)
	tools: set = field(default_factory=set)   # names offered to the model for this turn: no other tool runs
	result_budget: int = 0        # token budget of one model-facing result; 0 means the default
	spawned_runners: Dict = field(default_factory=dict, repr=False)   # runner id -> runner this run started
	subagent_sessions: set = field(default_factory=set, repr=False)   # session ids of its subagents
	unapproved_streak: int = 0    # subagent: denials in a row that nobody could approve
	blocked: Dict = field(default_factory=lambda: {"unapproved": {}, "denied": {}}, repr=False)
	_query_engine: Any = field(default=None, repr=False)

	def __post_init__(self):
		if self.permission_engine is None:  # a context built by hand is checked like any run, with the default rules
			from secator.ai.guardrails import PermissionEngine
			from secator.config import CONFIG
			self.permission_engine = PermissionEngine(CONFIG.addons.ai.permissions, targets=self.targets, workspace="")

	def record_runner(self, runner, *ids):
		"""Remember a runner this run started, under each of its ids."""
		self.spawned_runners.update({str(i): runner for i in ids if i})

	def get_query_engine(self):
		"""The run's query engine, created once."""
		if self._query_engine is None:
			from secator.query import QueryEngine
			self._query_engine = QueryEngine(self.context.get("workspace_id", ""), context=dict(self.context))
		return self._query_engine


def clip(text, max_chars):
	"""``text`` cut to about ``max_chars``, keeping its head and its tail."""
	if len(text) <= max_chars:
		return text
	half = max_chars // 2
	return f"{text[:half]}\n…(truncated {len(text) - max_chars} chars)…\n{text[-(max_chars - half):]}"


def result_context(call, ctx):
	"""Context of the items a call produces, and of the child runner it starts."""
	context = {k: v for k, v in ctx.context.items() if k not in _PER_RUN_CONTEXT_KEYS}
	if ctx.session_id and not context.get("session_id"):
		context["session_id"] = ctx.session_id
	if call.id:
		context.update(tool_call_id=call.id, tool_call_name=call.name)
	return context


# --- registry ---------------------------------------------------------------------------------------------

TOOLS = []
TOOLS_BY_NAME = {}
TOOLS_BY_ACTION = {}
TOOL_SCHEMAS = {}   # the tools a mode can offer: everything but the injected `stop`
_RESERVED_NAMES = ("tool_result", "token_usage", "mode_changed", "turn_completed", "error")
_warned = set()


def _warn_once(key, message):
	if key in _warned:
		return
	_warned.add(key)
	from secator.output_types import Warning
	from secator.rich import console
	console.print(Warning(message=message))


def _add(tool):
	tool.action = tool.action or tool.name
	TOOLS.append(tool)
	TOOLS_BY_NAME[tool.name] = TOOLS_BY_ACTION[tool.action] = tool
	if not tool.injected:
		TOOL_SCHEMAS[tool.name] = tool.schema


def _spec_error(tool):
	"""Why an external tool cannot be registered, or None."""
	from secator.output_types.ai import AI_TYPES
	if not isinstance(tool, BaseTool):
		return "not a BaseTool subclass/instance"
	name = tool.name
	if not isinstance(name, str) or not name.strip():
		return "missing a non-empty string `name`"
	if name in TOOLS_BY_NAME:
		return f"name {name!r} clashes with an existing tool"
	if name in AI_TYPES or name in _RESERVED_NAMES:
		return f"name {name!r} clashes with a reserved ai item type"
	if not isinstance(tool.schema, dict) or not tool.schema:
		return f"{name!r}: `schema` must be a non-empty dict"
	if type(tool).run is BaseTool.run:
		return f"{name!r}: defines no handler (override run(action, ctx))"
	return None


def register_ai_tool(tool):
	"""Register an external tool (class or instance); returns it, or None with a warning when it is invalid."""
	from secator.output_types import Warning
	from secator.rich import console
	tool = tool() if isinstance(tool, type) else tool
	error = _spec_error(tool)
	if error:
		console.print(Warning(message=f"Skipping external AI tool: {error}."))
		return None
	if (tool.action or tool.name) in TOOLS_BY_ACTION:
		console.print(Warning(
			message=f"Skipping external AI tool {tool.name!r}: action {tool.action!r} already registered."))
		return None
	# An external tool gets no permission rule of its own: what it runs through run_task_from_tool is checked.
	tool.external = tool.auto_allow = True
	_add(tool)
	_warned.clear()
	return tool


def _names(value):
	"""An ``extra_tools`` value (list or comma-separated string) as a list of names and globs."""
	value = value.split(",") if isinstance(value, str) else value or []
	return [str(v).strip() for v in value if v and str(v).strip()]


def resolve_extra_tools(extra_tools=None):
	"""Tool names added on top of the mode: config and run option; a glob only matches external tools."""
	from secator.config import CONFIG
	names, unknown = [], []
	for entry in dict.fromkeys(_names(CONFIG.addons.ai.extra_tools) + _names(extra_tools)):
		if entry in TOOLS_BY_NAME:
			matched = [entry]
		elif any(c in entry for c in "*?["):
			matched = [n for n, t in TOOLS_BY_NAME.items() if t.external and fnmatch.fnmatchcase(n, entry)]
			if not matched:
				external = sorted(n for n, t in TOOLS_BY_NAME.items() if t.external)
				_warn_once(("glob", entry), (
					f"extra_tools pattern {entry!r} matches no loaded external AI tool; it adds nothing. "
					f"Loaded external tools: {external or 'none'}. Globs match external tools only (templates "
					f"dir / SECATOR_AI_TOOLS_DIRS); add a built-in tool by its exact name."))
		else:
			unknown.append(entry)
			matched = []
		names += [n for n in matched if n not in names]
	if unknown:
		raise ValueError(
			f"extra_tools refers to unknown AI tool(s): {unknown}. Known tools: "
			f"{sorted(TOOLS_BY_NAME)}. Check CONFIG.addons.ai.extra_tools / the run's "
			f"extra_tools (exact names or globs such as 'prefix_*'), and that the tool dir / "
			f"bundle is loaded.")
	return names


def build_tool_schemas(mode, is_subagent=False, backend=None, mode_is_auto=True, extra_tools=None):
	"""Schemas offered to the model in a mode: the mode's tools plus extras, minus what the run withholds."""
	from secator.ai.prompts import MODES, normalize_mode, mode_tool_patterns, tool_matches_mode, mode_excludes_tool
	try:
		from secator.loader import discover_ai_tools
		discover_ai_tools()
	except Exception:  # a broken external tool file must not take the built-in tools down
		pass
	norm = normalize_mode(mode)
	lookup = norm if norm in MODES else "chat"
	patterns = mode_tool_patterns(lookup)
	for pattern in patterns:
		if not str(pattern).startswith("!") and not any(fnmatch.fnmatchcase(t.name, str(pattern)) for t in TOOLS):
			_warn_once((lookup, pattern), f"AI mode {lookup!r}: tools pattern {pattern!r} matches no known tool.")
	extras = set(resolve_extra_tools(extra_tools))
	excluded = set()
	if is_subagent:  # runs at the mode it was given and spawns nothing
		excluded |= {"change_mode", "run_subagent"}
	if not mode_is_auto and mode == "chat":  # a chat the user pinned stays read-only
		excluded.add("change_mode")
	schemas = [
		t.schema for t in TOOLS
		if not t.injected and t.name not in excluded and (
			tool_matches_mode(t.name, patterns, external=t.external)
			or (t.name in extras and not mode_excludes_tool(t.name, patterns)))]
	return schemas + backend.extra_tools()
