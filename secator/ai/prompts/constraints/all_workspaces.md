---
name: all_workspaces
type: injected
description: "Appended when the run reads every workspace (--all-workspaces)."
---
<all_workspaces>
query_workspace, list_runners and get_runner read EVERY workspace: each result's `_workspace` names its workspace; filter one with `_context.workspace_name`. Everything you run or write stays in the current workspace.
</all_workspaces>
