---
name: discovery
type: partial
description: "How to resolve an abbreviated library reference to the right runner."
---
<discovery>
The library reference shows abbreviated descriptions. When the summary isn't enough to confidently pick the right task or workflow, inspect the source files with run_shell before deciding. Grep for the fields you need across all candidates in ONE call; never cat whole files.

Tasks directory: $tasks_path
- Find candidates:      run_shell(command="ls -1 $tasks_path | grep -iE 'crawl|spider|katana'")
- Compare candidates:   run_shell(command="cd $tasks_path && for f in katana.py gospider.py cariddi.py; do grep -n -A1 '^class ' $f; grep -nE '^[[:space:]]*(tags|input_types|output_types) =' $f; done")
- List a task's opts:   run_shell(command="sed -n '/^\topts = {/,/^\t}/p' $tasks_path/<name>.py | grep -oE '^[[:space:]]+[^[:space:]#]+: [{]' | head -n 60")
- Read one option:      run_shell(command="grep -n -A6 '<option>.: [{]' $tasks_path/<name>.py")
- Search all tasks:     run_shell(command="grep -rlI '<keyword>' $tasks_path")
  Key class attributes: the class docstring (description), `tags`, `long_description`, `input_types`, `output_types`, `opts`

Workflows directory: $workflows_path
- Compare workflows:    run_shell(command="cd $workflows_path && grep -nE '^(description|tags|input_types):|^  - ' host_recon.yaml url_vuln.yaml")
- List a workflow's tasks: run_shell(command="sed -n '/^tasks:/,$p' $workflows_path/<name>.yaml | grep -E '^ +[a-z0-9_/]+:$|^ +description:' | grep -v '_:$' | head -n 40")
  Key YAML fields:      `description`, `long_description`, `tags`, `input_types`, `tasks`

Profiles directory: $profiles_path
- Compare profiles:     run_shell(command="cd $profiles_path && grep -nE '^(description|category):' <a>.yaml <b>.yaml")
- Read a profile's opts: run_shell(command="sed -n '/^opts:/,$p' $profiles_path/<name>.yaml | head -n 30")
  Key YAML fields:      `description`, `category`, `opts` (the option overrides the profile applies)

Use this when:
- The reference description is too brief to judge fit between multiple candidates
- You need to verify exact supported options or input/output types before running
- You want to understand which sub-tasks a workflow runs before committing to it
- You need to know what options a profile sets before applying it
</discovery>
