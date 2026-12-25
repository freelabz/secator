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
| `endpoint.py`, `debug.py` | The model endpoint (base URL check, TLS, OAuth2 token); the request / reply panels of the `litellm` debug flag |
| `history.py` | The messages, the copy sent to the model (trim, call / result pairing), compaction |
| `session.py` | What a run saves, and `load()`: what it starts or resumes from |
| `compat.py` | Reading sessions stored by earlier versions |
| `interactivity.py` | The front ends: `Cli`, `Tui`, `Remote`, `Subagent`, and `Frontend` itself when nobody answers |
| `mode.py` | Which mode a user message asks for, which tools a mode offers |
| `prompts.py` | Modes, system prompt, tool-result formatting |
| `encryption.py` | Placeholders for sensitive values |
| `guardrails/` | The permission engine |
| `tools/base.py` | `BaseTool`, `Call`, the tool context, the registry |
| `tools/pipeline.py` | `execute()`: the one path of every tool call |
| `tools/permissions.py` | `authorize()`: the engine's verdict, the approvals asked, the denial texts |
| `tools/jobs.py` | Background jobs: `Jobs`, `check_background_jobs`, `cancel_background_job` |
| `tools/*.py` | The tools |

## State machine

A *turn* is one user message until the agent settles. A *run* is one execution of the task and
serves several turns when someone can answer.

```mermaid
stateDiagram-v2
    [*] --> START
    START --> PREPARE: conversation ready
    START --> SETTLE: no new message, last turn ended
    START --> WAIT: local session resumed
    START --> DONE: nothing to do / delivery already taken
    START --> FAILED: store cannot be read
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
    SETTLE --> WAIT: someone can answer / background jobs pending
    SETTLE --> DONE: nobody to ask
    WAIT --> PREPARE: answer or message / a background job ended
    WAIT --> WAIT: dismissed (local) / compaction asked
    WAIT --> DONE: no answer / repeated answer
    WAIT --> PARKED: prompt timed out
```

| State | Does |
|---|---|
| START | Load the session (store, saved file, or none), claim the delivery, restore history, placeholders, approvals and mode; first `prompt` item |
| PREPARE | Pass on what background jobs produced; take the user's pending messages and control changes; check the budget; at most one compaction; store the placeholder map |
| MODEL | One model call; account its usage first; route on `Reply.stop` |
| TOOLS | `execute()` the calls; add their results to the history in call order |
| SETTLE | Save; decide whether anyone can be asked what is next |
| WAIT | Ask; an answer or a message starts the next turn |
| DONE, FAILED, PARKED, ABORTED | `finish()`: save, park prompts, tear down the sandbox, release the delivery; an aborted run stops the children it started |

The driver checks for an abort at every state entry, inside every wait, between tool items,
and every second while tools produce nothing. A prompt nobody answers in time ends the run as
PARKED: the prompt stays pending, and answering it later starts the task again from the stored
session. Every bound of a run is in one table (`LIMITS`) and one object (`Budget`); every
extension of the budget (an answer, a steer, a workspace query) is charged against one limit.

## Sessions on a document store

- **One delivery, one run.** A run with a delivery id writes a turn marker (`running`) at its
  start, reads the markers back and goes on only if its own is the oldest; it ends `completed`,
  or `aborted` when revoked (then it can be delivered again). Best effort: the store has no
  insert-if-absent.
- **A new turn is told by ids, never by text.** The prompt of a run is a new turn unless its
  delivery already stored a `prompt` item. A run without a message goes on with a turn that did
  not end, else waits for the user without calling the model.
- **A store that cannot be read at start fails the run**; it is never taken for an empty session.
- **An answer given after the run ended** is the next user turn, stored as a `prompt` item.
- **Steers** are marked as read in the store and remembered by the run: each is read once.
- **Earlier versions** (`compat.py`) are read doc by doc: a doc without a `message` field is
  text, tool-call arguments cut into non-JSON are wrapped in a JSON object.

## Tool pipeline

`execute(calls, ctx)` is used for every call, whoever makes it (the loop, a subagent, a plugin).

Admission, one call at a time so prompts never race:

1. The tool exists and was offered to the model for this call.
2. Arguments parse as JSON; they are coerced to the schema types.
3. Unknown placeholders are rejected, known ones are replaced by their values.
4. The permission engine decides: deny, allow, or ask the front end (then check again).
5. The tool's own `preflight`.

Then the admitted calls run, items stream as they are produced, and each call gets one
model-facing result: capped, fenced when it holds data from targets, sensitive values replaced
by placeholders. One call runs on the loop thread (terminal, menus, Ctrl-C); several run in a
thread pool, and so does one call in a worker or of a tool that declares a `timeout`. The wait
for a pool ends when the run is revoked (`Aborted`); a call past its timeout is answered with
an error. A tool that changes the agent's state (`change_mode`, `stop`) ends its segment: the
calls after it are admitted once it ran.

The outcome is `results`, `blocked` (a subagent that keeps needing approvals nobody can give)
or `interjected` (the user sent a message instead of answering an approval: that call and the
later ones are not run).

## Background jobs

A tool with `background` set (not `None`) can run a call as a job. The model picks only where the
tool offers a `background` param: `run_shell` runs as a job when the call says `background: true`.
The others decide by rule: `run_subagent` always, and `run_task` / `run_workflow` when the child
is heavy (`_is_heavy_runner`: every workflow, a long, chunked or wide task; set in their
`preflight`). Inside a subagent, which is a job already, its `run_task` / `run_workflow` calls run in
the foreground; its `run_shell` can still start a job of its own.
The run keeps its jobs in `Run.jobs` (`tools/jobs.py`); a context without them (a plugin, a
context built by hand) runs every call in the foreground.

- **Admission is the same.** A background call goes through the five admission steps above;
  then, instead of running, it is submitted. Its result, in call order, is a `background_job`
  item with the job id (`bg-N`); the other calls of the batch run as usual. A run holds at most
  `addons.ai.background_max_jobs` running jobs; past that the call is answered with an error.
- **A job is the same call, in a thread.** It runs through the same item path as a foreground
  call, quiet and out of the batch; its children carry the call id like any other.
- **Reading.** `check_background_jobs` returns what a job produced since the last check, not
  the execution items. At PREPARE the run passes on what jobs produced since the last turn, so
  it is printed and stored, and stores one `background_job` record per change of status.
  MODEL adds a `<background_jobs>` status block to the last user message sent; the block is
  never stored in the history. A job read after it ended leaves the block.
- **End of a turn.** With someone to answer, the run waits as usual; a remote front end
  freezes its idle timer while a job runs. With nobody to answer, SETTLE goes to WAIT while
  jobs run or ended unreported, unless the model stopped the run or the budget is spent; WAIT
  waits for a job to end, then gives the model one more turn.
- **Wake.** A job that ends while the run waits at its end-of-turn prompt wakes the model:
  the remote and TUI front ends withdraw the prompt (the TUI only while its input is empty),
  and WAIT stores a `wake` item whose message (a `<background_wake>` block, one line per job)
  starts the turn, so a resumed session has it too. Jobs that end within
  `background_wake_debounce` seconds of the first make one turn (no wait once none still
  runs). A user message in the meantime wins: its turn's status block carries the ended jobs.
  A permission prompt is never interrupted, the plain terminal menu is not either, and there
  are at most `background_max_wakes` wakes per user message, none once the budget is spent.
  A run with nobody to answer stores the same item.
- **Cancel.** `cancel_background_job` stops the children of the job's call; the job thread
  stops at its next item. `finish()` cancels what still runs, gives the threads a few seconds,
  and stores what they produced: a stop, a spent budget, a revoke and an error end the jobs
  the same way. A stopped child ends `REVOKED`; an in-process subagent stops at its next step.
- **Messages to a subagent.** A subagent gets an id `sa-<first 8 hex of its session id>`, shown in
  its job's records. `message_subagent` appends to the `ParentChannel` the parent handed the child in
  process (an opt that is never stored; a run option that is not a live channel opens none). The
  child's `Subagent` front end serves those messages as steers, read at its next PREPARE or SETTLE as
  `[Message from your parent agent]: ...`; a child waiting on its own jobs wakes for one. A message to
  a finished subagent is refused; messages that arrived too late are counted in its handback.
- **Permission requests of a subagent.** A subagent's `Subagent` front end puts each approval its
  guardrails ask for to the parent. What needs nobody is answered at once, on the child's thread
  (`parent_decision`): approved when the parent's own engine allows that exact value (live
  inheritance), denied as unanswered when the parent's run has no user (the parent's model alone could
  only deny; it counts toward `subagent_max_unapproved`, as before). Otherwise a `Request` is added to
  the channel and the call waits (polling its own revoke). The parent shows it (`Permission request
  from subagent sa-…`, from `Jobs.drain`, also while the TUI waits for the user) and lists it in the
  `<background_jobs>` block; the model answers with `message_subagent(subagent_id, request_id,
  decision)`. **A deny needs nobody; an allow is relayed only when the parent's engine allows that exact
  value, or when the parent's user approves it in a normal approval prompt of the parent** (its front
  end's `ask`, whose grant goes to the parent's engine, read live by its subagents). The child applies
  an allow as its own approval and sees a deny as any denial. A request still waiting when the
  subagent is stopped or the parent ends is an unanswered denial.
- **Lost jobs.** A job whose last stored record is `running` was never seen to end (its
  process died). The next run of the session stores it as `lost` and tells the model once,
  with the call id that finds what it stored.
- **Not built.** A job that outlives its run (the process ended first) wakes nothing: the
  next run of the session reports it as lost.

## Permissions

Layers, all evaluated, any deny wins: explicit deny rules, the scope of the run (`in_scope`,
`out_of_scope`), the targets and paths a call touches, the allow rules (configured, approved by
the user during the run, or handed to a subagent at its spawn). What no rule covers is asked to
the user when there is one (a subagent asks its parent), and denied otherwise.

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
  `get_query_engine()` and `permission_engine` (a context built by hand gets the default rules).
- `timeout = <seconds>` on the tool bounds one call; none by default.
- To run a secator task from a tool, use `secator.ai.actions.run_task_from_tool`: the task goes
  through the same permission checks as a model call.
- A tool file in the templates dir or in `SECATOR_AI_TOOLS_DIRS` is loaded on its own, but the model
  is offered it only when it is named in `extra_tools`: a mode's `tools` patterns never match an
  external tool, not even `*`. Name it for every run with
  `secator config set addons.ai.extra_tools "label_host"` (or `SECATOR_ADDONS_AI_EXTRA_TOOLS`), or
  for one run with the `ai` task's `extra_tools` option. Names and globs (`myapi_*`) work; a mode
  still excludes a tool with `tools: ["!label_host"]`.

## Writing a front end

A front end is a subclass of `interactivity.Frontend`. It says what it is (`interactive`,
`persistent`, `local`, `owns_display`) and overrides what it needs:

- `load()`, `save()`, `claim()`, `release(completed)`: where the conversation is kept, and the
  delivery the run takes.
- `ask(prompt)`: a generator. It yields the items to store (a pending prompt), returns an
  `Answer` or `None`, and raises `UserInputTimeout` when a prompt it waits on gets no answer.
- `steers()` and `consume(steer, message)`: the messages the user sent while the agent worked.
- `control()`: mode, permission bypass, name or compaction asked for since the last call.
- `adopt(doc)`, `withdraw(doc)`, `park()`: the life of a prompt that is a stored item.
- `initial_prompt()`, `pick_session(sessions)`, `replay(saved)`, `report()`, `say(item)`,
  `status(text)`: what it shows.

The agent never asks which front end it has: it calls these methods.
