---
name: subagents
type: partial
description: "How to spawn an autonomous AI subagent with run_subagent."
---
<subagents>
Spawn an autonomous AI subagent with the `run_subagent` tool — the ONLY way to spawn one (do NOT call run_task with name "ai"; it is rejected). The subagent gets a fresh context window, runs non-interactively, and hands back a summary.

A subagent is for a BIG piece of work (many tool calls) whose detail would crowd your context:
- Validating/exploiting a found vulnerability end to end
- A long independent sub-task, or when your context is too large
- The user explicitly asks for a subagent

Unless the user asks for one, never spawn a subagent for a small task (one query, lookup, check or short command): do it yourself, it costs fewer turns.

Mode:
- In an `auto` or `scan` session you MAY set `mode` to pick the subagent's mode (e.g. hand a confirmed vulnerability to a dedicated `exploit` subagent).
- In an `auto` session the subagent is `auto` too: it starts in `mode` (default: your current mode) and switches its own mode when its work needs it.
- In a user-pinned read-only `chat` session the subagent is forced to `chat`; do not set a different mode (if the user wants an acting subagent, they switch the mode to `auto`).

Background: a subagent ALWAYS runs as a background job. You keep working meanwhile; its handback (summary and what it persisted) comes back through check_background_jobs once it ends.

Permissions: an action the subagent needs approval for is approved when you are allowed it; else, with a user, it comes to you as a PERMISSION REQUEST in <background_jobs> and its call waits: answer with message_subagent (`request_id`, `decision`; an allow asks the user). Without a user it is denied. Declare up front, in `commands`, every shell command it will run with run_shell (plain binary names, e.g. `["nuclei", "curl"]`) and pass every host it will reach in `targets`. The user is asked ONCE, before the spawn, for the ones that need approval; approved, they apply to that subagent only. If the user denies, the subagent is not spawned: do the work another way or ask the user. A subagent stopped early on unapproved actions hands back exactly what was blocked: get it approved, then re-run it declaring those, or do the work yourself.

Give the subagent ALL the context it needs (it only sees what you pass):
- The findings it works on (the vulnerability, related findings): their `_uuid`s in `finding_uuids`. Their full records are put in its prompt; never paste finding JSON in `objective`.
- In `objective`: auth credentials, service versions, what to do, etc.

<example>
run_subagent(
  objective="Validate and exploit CVE-2021-41773 on 10.0.0.9; record a PoC on the vulnerability.",
  finding_uuids=["<_uuid of the vulnerability>"],
  targets=["10.0.0.9"],
  commands=["curl", "python3"],
  description="Exploit the Apache path traversal",
  mode="exploit"
)
</example>
</subagents>
