"""Permissions of a tool call: the engine's verdict, the approvals asked to the front end, the denial texts."""
from secator.ai.guardrails.engine import CHECK_FAULTS
from secator.ai.interactivity import Prompt
from secator.ai.tools.base import Denial, lookup
from secator.ai.tools.shell import _scrub_secrets

UNANSWERED_ASK = "needs user approval, but no user can answer in this non-interactive run"
_MAX_ASK_ROUNDS = 5
# permission type -> (question, denial); `{v}` is the value asked about
_ASK_TEXTS = {
	"shell": ("Shell command requires approval", "Action denied: shell command not approved"),
	"target": ("Target {v} requires approval", "Action denied: target {v} not approved"),
	"read": ("Read access to {v} requires approval", "Action denied: read access to {v} not approved"),
	"write": ("Write access to {v} requires approval", "Action denied: write access to {v} not approved"),
	"env": ("Use of environment variable(s) {v} requires approval",
	        "Action denied: use of environment variable(s) {v} not approved"),
}


class Interjected(Exception):
	"""The user sent a message instead of answering an approval prompt."""

	def __init__(self, steers):
		super().__init__("not run: the user sent a new message instead of answering the approval prompt")
		self.steers = steers


def url_denial(engine, url):
	"""Why a tool may not fetch a URL, or None: deny rules and the scope apply, nothing is asked."""
	try:
		verdict = engine.check_value("target", url)
	except CHECK_FAULTS as e:
		return f"Action denied by guardrails: target check error (fail-closed): {type(e).__name__}"
	return _denial_text(verdict) if verdict.decision == "deny" and verdict.kind != "no_rule" else None


def _denial_text(verdict, after_prompt=False):
	"""Model-facing text of a deny verdict."""
	if after_prompt:
		return f"Action denied after prompt: {verdict.reason}"
	if verdict.kind in ("out_of_scope", "not_in_scope"):
		return f"Target {verdict.value} is not in the allowed scope (reason: out_of_scope)"
	return f"Action denied by guardrails: {verdict.reason}"


def ask(ctx, question, permission_type, value, deny_message, command=""):
	"""Put one approval to the front end; generator returning a ``Denial`` or None. Only "allow" approves."""
	answer = yield from ctx.backend.ask(Prompt("permission", question, ["allow", "allow_all", "deny"],
	                                           ptype=permission_type, value=value, command=_scrub_secrets(command)))
	if answer is not None and answer.steers:
		raise Interjected(answer.steers)
	if answer is None and not ctx.backend.interactive:  # a subagent's parent may answer it
		return Denial(f"{deny_message} ({UNANSWERED_ASK})", unanswered=True)
	return None if answer is not None and answer.text == "allow" else Denial(deny_message)


def authorize(call, ctx):
	"""Check one call against the permission engine, asking when it says so; returns a ``Denial`` or None."""
	engine = ctx.permission_engine
	tool = lookup(call.name)
	request = tool.permission(call)
	denied = next(filter(None, (url_denial(engine, url) for url in tool.urls(call))), None)
	if denied:
		return Denial(denied)
	call.verdict = verdict = engine.check_action(request)
	if verdict.decision == "deny":
		return Denial(_denial_text(verdict))
	if tool.own_asks:
		return None
	for _ in range(_MAX_ASK_ROUNDS):
		if verdict.decision != "ask":
			return None
		for pending in verdict.pending:
			is_shell = pending.ptype == "shell"
			# An approval given earlier in this round may already cover this value.
			if not is_shell and engine.check_value(pending.ptype, pending.value).decision == "allow":
				continue
			question, deny_message = (text.format(v=pending.value) for text in _ASK_TEXTS.get(pending.ptype, (
				f"{pending.ptype.capitalize()} {{v}} requires approval",
				f"Action denied: {pending.ptype} {{v}} not approved")))
			denial = yield from ask(
				ctx, pending.reason or question if is_shell else question, pending.ptype, pending.value, deny_message,
				command=pending.value if is_shell else tool.display(call))
			if denial:
				return denial
			if is_shell:
				engine.approved_shell_commands.add(pending.value.strip())
		verdict = engine.check_action(request)
		if verdict.decision == "deny":
			return Denial(_denial_text(verdict, after_prompt=True))
	if verdict.decision == "ask":
		return Denial(f"Action denied: guardrail check unresolved after {_MAX_ASK_ROUNDS} prompts")
	return None
