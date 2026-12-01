# The `ai` task

An agent that talks to a model and runs secator tools for it. One run is a small state machine
(`agent.py`) over one tool pipeline (`tools/pipeline.py`). Everything a run produces is an item
it yields; the runner stores and prints items like those of any other task.

## Modules

| Module | Its one job |
|---|---|
| `tasks/ai.py` | The task: its options, and building the `Run` the agent drives |
| `agent.py` | The state machine, the `Run` state, the limits |
| `llm.py` | `call_llm()`: one model call that returns a `Reply` and never raises |
| `history.py` | The messages, the copy sent to the model (trim, call / result pairing), compaction |
| `session.py` | What a run saves, and `load()`: what it starts or resumes from |
| `compat.py` | Reading sessions stored by earlier versions |
| `interactivity.py` | The front ends: `Cli`, `Tui`, `Remote`, `Auto` |
| `mode.py` | Which mode a user message asks for |
| `prompts.py` | Modes, system prompt, tool-result formatting |
| `encryption.py` | Placeholders for sensitive values |
| `guardrails/` | The permission engine |
| `tools/base.py` | `BaseTool`, `Call`, the tool context, the registry |
| `tools/pipeline.py` | `execute()`: the one path of every tool call |
| `tools/*.py` | The tools |

## State machine

A *turn* is one user message until the agent settles. A *run* is one execution of the task and
serves several turns when someone can answer.

```mermaid
stateDiagram-v2
    [*] --> START
    START --> PREPARE: conversation ready
    START --> WAIT: local session resumed
    START --> DONE: nothing to do
    PREPARE --> MODEL
    PREPARE --> SETTLE: budget spent
    MODEL --> TOOLS: tool calls
    MODEL --> MODEL: smaller window / fallback model
    MODEL --> PREPARE: nudge / retry
    MODEL --> SETTLE: text / refusal
    MODEL --> FAILED: provider error, attempts spent
    TOOLS --> PREPARE: results
    TOOLS --> SETTLE: stop tool
    TOOLS --> DONE: subagent blocked
    TOOLS --> PARKED: prompt timed out
    SETTLE --> PREPARE: message pending
    SETTLE --> WAIT: someone can answer
    SETTLE --> DONE: nobody to ask
    WAIT --> PREPARE: answer or message
    WAIT --> WAIT: dismissed (local) / compaction asked
    WAIT --> DONE: no answer / repeated answer
    WAIT --> PARKED: prompt timed out
```

| State | Does |
|---|---|
| START | Load the session (store, saved file, or none), restore history, placeholders, approvals and mode; first `prompt` item |
| PREPARE | Take the user's pending messages and control changes; check the budget; at most one compaction; store the placeholder map |
| MODEL | One model call; account its usage first; route on `Reply.stop` |
| TOOLS | `execute()` the calls; add their results to the history in call order |
| SETTLE | Save; decide whether anyone can be asked what is next |
| WAIT | Ask; an answer or a message starts the next turn |
| DONE, FAILED, PARKED, ABORTED | `finish()`: save, park prompts, tear down the sandbox, mark the delivery done |

The driver checks for an abort at every state entry, inside every wait, and between tool items.
A prompt nobody answers in time ends the run as PARKED: the prompt stays pending, and answering
it later starts the task again from the stored session. Every bound of a run is in one table
(`LIMITS`) and one object (`Budget`).

## Tool pipeline

`execute(calls, ctx)` is used for every call, whoever makes it (the loop, a subagent, a plugin).

Admission, one call at a time so prompts never race:

1. The tool exists and was offered to the model for this call.
2. Arguments parse as JSON; they are coerced to the schema types.
3. Unknown placeholders are rejected, known ones are replaced by their values.
4. The permission engine decides: deny, allow, or ask the front end (then check again).
5. The tool's own `preflight`.

Then the admitted calls run (one inline, several in a thread pool), items stream as they are
produced, and each call gets one model-facing result: capped, fenced when it holds data from
targets, sensitive values replaced by placeholders. A tool that changes the agent's state
(`change_mode`, `stop`) ends its segment: the calls after it are admitted once it ran.

The outcome is `results`, `blocked` (a subagent that keeps needing approvals nobody can give),
`interjected` (the user sent a message instead of answering an approval: that call and the
later ones are not run) or `aborted`.

## Permissions

Layers, all evaluated, any deny wins: explicit deny rules, the scope of the run (`in_scope`,
`out_of_scope`), the targets and paths a call touches, the allow rules (configured, approved by
the user during the run, or handed to a subagent at its spawn). What no rule covers is asked to
the user when there is one, and denied otherwise.

The check of a shell command reads its text. It is **sound about what it allows, not
complete**: a command is allowed only when everything in it was read and matched (a command it
cannot fully read is asked or denied), but a text check cannot see what a program does once it
runs. Keeping a command inside its scope on the network is the job of isolation (`--isolated`
runs shell commands in a container; network policy belongs there), not of this check.

## Writing a tool

```python
from secator.ai.tools import BaseTool, register_ai_tool
from secator.output_types import Tag

class LabelHost(BaseTool):
    name = "label_host"
    schema = {"type": "function", "function": {
        "name": "label_host", "description": "Attach a label to a host.",
        "parameters": {"type": "object", "required": ["host", "label"], "properties": {
            "host": {"type": "string"}, "label": {"type": "string"}}}}}

    def run(self, action, ctx):
        yield Tag(name="label", value=action["label"], match=action["host"])

register_ai_tool(LabelHost)
```

- `run` is a generator of items; raise `ToolError(message)` to report a failure to the model.
- `ctx` gives `targets`, `context`, `session_id`, `mode`, `dry_run`, `encryptor`,
  `get_query_engine()` and `permission_engine`.
- To run a secator task from a tool, use `secator.ai.actions.run_task_from_tool`: the task goes
  through the same permission checks as a model call.
- A tool is offered in a mode when the mode's `tools` patterns match it, or when the run names it
  in `extra_tools`.

## Writing a front end

A front end is a subclass of `interactivity.Frontend`. It says what it is (`interactive`,
`persistent`, `local`, `owns_display`) and overrides what it needs:

- `ask(prompt)`: a generator. It yields the items to store (a pending prompt), returns an
  `Answer` or `None`, and raises `UserInputTimeout` when a prompt it waits on gets no answer.
- `steers()` and `consume(steer, message)`: the messages the user sent while the agent worked.
- `control()`: mode, permission bypass, name or compaction asked for since the last call.
- `adopt(doc)`, `withdraw(doc)`, `park()`: the life of a prompt that is a stored item.
- `initial_prompt()`, `pick_session(sessions)`, `replay(saved)`, `report()`, `say(item)`,
  `status(text)`: what it shows.

The agent never asks which front end it has: it calls these methods.
