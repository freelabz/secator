"""Tool contract of the ai task: the call, the tool, the context tools run in, the registry."""
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from secator.ai.encryption import NullEncryptor
from secator.ai.history import TOOL_ACK_RESULT
from secator.output_types import Ai, Warning
from secator.output_types.ai import AI_TYPES
from secator.rich import console

_TARGETS_SCHEMA = {
	"type": "array",
	"items": {"type": "string"},
	"description": "List of targets (hosts, URLs, IPs)."
}

_DESCRIPTION_SCHEMA = {
	"type": "string",
	"description": "A short plain-English statement of your INTENT — WHY you are running this, in 4-10 words. "
	               "Do NOT paste the command, and do NOT just repeat the task name; describe the PURPOSE. "
	               "BAD (never do this): 'naabu', 'httpx', 'curl -sk http://...'. "
	               "GOOD: 'Scan for open services and versions', 'Probe which HTTP methods are allowed', "
	               "'Fire the reflected-XSS payload at level 1'. Shown to the user in place of the bare task name."
}

_BACKGROUND_SCHEMA = {
	"type": "boolean",
	"description": "Run this call as a BACKGROUND job: it is approved like any call, started, and your turn goes on "
	               "WITHOUT waiting for it (the other calls of the batch still run normally). Read its results later "
	               "with check_background_jobs; stop it with cancel_background_job. Use it ONLY for long or unbounded "
	               "work (nuclei on many hosts, a long fuzz, a big workflow, a server or `docker compose up`); keep "
	               "quick calls in the foreground."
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
	("cached_tokens", "ai_cached_tokens", int),
	("cache_write_tokens", "ai_cache_write_tokens", int),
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

	def __init__(self, name, args=None, id=""):
		super().__init__(args or {})
		self.name, self.id = name, id
		self.state = None     # what preflight leaves for run
		self.verdict = None   # the permission engine's verdict on this call
		self.failed = False   # the tool reports a failure that is not an Error item
		self.done = False     # preflight produced the whole result: nothing left to run
		self.background = False   # admitted as a background job: started, not waited for
		self.kept = []        # the items the model reads as this call's result

	@property
	def description(self):
		"""The intent the model gave, or the argument that best names the call."""
		if not self:
			return "stopped" if self.name == "stop" else self.name
		return (self.get("description") or self.get("name", "") or self.get("query") or self.get("command")
		        or self.get("mode") or "unknown")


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
	background = None           # whether a call runs as a background job unless it says; None: never
	needs_store: bool = False   # keeps its data in a ToolStore: offered only when the run's query backend has one
	stores: dict = {}           # query backend -> ToolStore class; each registered tool gets its own
	# A tool from a tools folder: 1 = `run(action, ctx)` behind ExternalTool, auto-allowed; 2 = the built-in contract.
	plugin_api: int = 1
	modes: tuple = ()           # a tool from a tools folder: the modes it may be offered in; empty: all

	def offered(self, context):
		"""Whether a run with that context can use the tool: one that needs a store needs one for its backend."""
		return not self.needs_store or _query_backend(context) in self.stores

	def store(self, ctx):
		"""The tool's store for the run's query backend."""
		backend = _query_backend(ctx.context)
		if backend not in self.stores:
			raise ToolError(f"{self.name} is not available with the {backend!r} query backend.")
		return self.stores[backend](ctx)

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

	def reread(self, runner_id, count):
		"""How the model reads the rest of a result of ``count`` items: (a note added to it, the hint when it is cut)."""
		return "", self.truncation_hint

	def label(self, call):
		"""Short name of the call in a progress display."""
		return self.action

	def preflight(self, call, ctx):
		"""Checks and asks before the batch runs (a function or a generator of items): a ``Denial``, True or None."""
		return None

	def run(self, call, ctx):
		"""Generator of the call's items; raises ``ToolError`` on failure."""
		raise NotImplementedError(f"AI tool {self.name!r} defines no handler")

	def handle(self, action, ctx):
		"""Run the tool on an action dict (the entry point external code calls)."""
		from secator.ai.tools.pipeline import dispatch
		args = {k: v for k, v in action.items() if k not in ("action", "tool_call_id", "tool_call_name")}
		builtin = (TOOLS_BY_NAME.get(self.name) is self and not self.external) or self.plugin_api == 2
		return dispatch(Call(self.name, args, id=action.get("tool_call_id") or ""), ctx,
		                tool=self if builtin else ExternalTool(self))


class ToolStore:
	"""Where a tool with ``needs_store`` keeps its data, for one query backend.

	A tool defines the methods its store has (a subclass of this class); a store implements them for
	``backend``, a key of ``QueryEngine.BACKENDS``. Core and tools folders register stores with
	``register_tool_store``: the last one registered for a (tool, backend) wins.
	"""
	tool: str = ""      # name of the tool it serves
	backend: str = ""   # query backend it serves

	def __init__(self, ctx):
		self.ctx = ctx


def _query_backend(context):
	"""Name of the query backend a run with that context reads and writes."""
	from secator.query import QueryEngine
	return QueryEngine.resolve_backend_from_drivers((context or {}).get("drivers"))


class ExternalTool(BaseTool):
	"""An external tool behind the plugin API it was written against: its name, schema, action and ``run``."""
	external = auto_allow = True

	def __init__(self, tool):
		self.tool, self.name, self.schema, self.action = tool, tool.name, tool.schema, tool.action or tool.name

	def run(self, call, ctx):
		action = {"action": self.action, "description": call.description, **call,
		          "tool_call_id": call.id, "tool_call_name": call.name}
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
	model_override: str = ""      # the model this turn talks to: the fallback, set by a failover or /fallback
	override_reason: str = ""     # why the override is on: refused | blocked | unavailable | user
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
	jobs: Any = None              # the run's background jobs; None: every call runs in the foreground
	result_budget: int = 0        # token budget of one model-facing result; 0 means the default
	spawned_runners: Dict = field(default_factory=dict, repr=False)   # runner id -> runner this run started
	subagent_sessions: set = field(default_factory=set, repr=False)   # session ids of its subagents
	unapproved_streak: int = 0    # subagent: denials in a row that nobody could approve
	blocked: Dict = field(default_factory=lambda: {"unapproved": {}, "denied": {}}, repr=False)
	_query_engine: Any = field(default=None, repr=False)

	@property
	def active_model(self):
		"""The model this turn talks to: the override (the fallback) while one is on, else the model the user chose."""
		return self.model_override or self.model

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
_RESERVED_NAMES = ("tool_result", "token_usage", "usage", "mode_changed", "turn_completed", "error")


def _add(tool):
	tool.action = tool.action or tool.name
	TOOLS.append(tool)
	TOOLS_BY_NAME[tool.name] = TOOLS_BY_ACTION[tool.action] = tool
	tool.stores = {}
	if not tool.injected:
		TOOL_SCHEMAS[tool.name] = tool.schema


def lookup(name):
	"""The registered tool of that name; an external one behind the plugin API it was written against."""
	tool = TOOLS_BY_NAME.get(name)
	return ExternalTool(tool) if tool is not None and tool.external and tool.plugin_api == 1 else tool


def _spec_error(tool):
	"""Why an external tool cannot be registered, or None."""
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
	if tool.plugin_api not in (1, 2):
		return f"{name!r}: unknown plugin_api {tool.plugin_api!r} (1 or 2)"
	return None


def register_ai_tool(tool):
	"""Register an external tool (class or instance); returns it, or None with a warning when it is invalid."""
	from secator.ai.mode import _warned
	tool = tool() if isinstance(tool, type) else tool
	error = _spec_error(tool)
	if error:
		console.print(Warning(message=f"Skipping external AI tool: {error}."))
		return None
	if (tool.action or tool.name) in TOOLS_BY_ACTION:
		console.print(Warning(
			message=f"Skipping external AI tool {tool.name!r}: action {tool.action!r} already registered."))
		return None
	# An external tool gets no permission rule of its own: what it runs through run_task_from_tool is checked, and a
	# plugin_api 2 tool asks the user in its `preflight`.
	tool.external = tool.auto_allow = True
	_add(tool)
	_warned.clear()
	return tool


def register_tool_store(store):
	"""Register a ToolStore subclass for its tool and backend; returns it, or None with a warning when it is invalid."""
	tool = TOOLS_BY_NAME.get(store.tool)
	if tool is None or not tool.needs_store or not store.backend:
		console.print(Warning(message=(
			f"Skipping AI tool store {store.__name__}: it needs `tool` (a tool with a store, not {store.tool!r}) "
			f"and a `backend`.")))
		return None
	tool.stores[store.backend] = store
	return store
