---
name: subagent_permissions
type: injected
description: "What a subagent may do under the guardrails, appended when the run is a subagent."
---
<subagent_permissions>
The guardrails are on: an action that needs approval goes to your parent agent, which may deny it. Plan with what is allowed:
- Shell commands (run_shell): $shell
- Targets: $targets (and the in-scope targets, if a scope is listed)
- Paths you can read: $read
- Paths you can write: $write
- Secator tasks: $tasks; workflows: $workflows
- Always denied: $denied
Any other shell command, target or path needs your parent's approval: use it only when needed, and never retry a denied action or a variant of it. When a shell command you need isn't allowed, use secator tasks and workflows (run_task / run_workflow) and query_workspace instead.$stop_rule
</subagent_permissions>
