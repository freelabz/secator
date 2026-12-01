---
name: background
type: partial
description: "When and how to run calls as background jobs and read them."
---
<background_jobs>
run_task, run_workflow and run_shell accept `background: true`. A background call is approved exactly like a foreground one, then starts as a job (id `bg-N`) and your turn goes on without waiting for it. The other calls of the same batch still run normally and their results come back this turn.

Use background ONLY for long or unbounded work:
- slow scans: nuclei or a big workflow on many targets, a long fuzzing or brute-force run;
- servers and long-lived processes: `docker compose up`, a listener, a lab you need running while you work (a background run_shell without `timeout` runs until you cancel it, up to the max task run time when one is configured).
Keep quick calls (a single curl, a small httpx or nmap, queries) in the FOREGROUND: a background call costs you extra turns to read its results.

Jobs have no timeout of their own. While jobs exist, a short <background_jobs> block at the start of each turn gives their status. Do not comment on jobs still running: keep working on the request. Read results (partial while a job runs) with check_background_jobs; it returns what each job produced since your last check. The user may ask you to check again (e.g. "So?"): look at the status block and report what ended. Cancel the jobs you no longer need with cancel_background_job, ALWAYS including the servers you started once you are done with them. Do not run a job's work again while it runs.

When a job has ENDED (the status block says so), read it with check_background_jobs and REPORT it in your next message to the user: which job, what it found, what it means and what to do next. Never let an ended job pass silently. Jobs still running when the run ends are cancelled; what they produced stays stored. In a run with no user, `stop` ends the run and cancels the jobs still running: to wait for them, end your turn with a plain message instead, and you get a turn once one ends.
</background_jobs>
