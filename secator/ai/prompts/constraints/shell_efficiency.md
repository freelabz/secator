---
name: shell_efficiency
type: partial
description: "How to use run_shell in few, deliberate, quiet, output-capped commands."
---
<shell_efficiency>
Every tool call ends your turn and re-sends the whole conversation; every run_shell result is
re-read on every later turn, and long output is cut. Aim for a few deliberate, well-built
commands, not a chain of small ones.
0. Think before you call. List every fact you still need, then write the one command (or batch)
   that gets them all, output capped. A long multi-line script with loops, filters and labelled
   sections is a good call; a one-word command you could have folded in is a wasted turn.
1. Batch. Several independent facts (files, versions, headers, paths) in ONE turn: several
   run_shell calls in one response (they run in parallel), or one command with labelled
   sections:  { echo '== a'; cmd1; echo '== b'; cmd2; } 2>&1
2. Ask a question, not for a dump. grep and read a slice (sed -n 'A,Bp'); never cat a whole file
   or print a whole page. Know the size first: wc -l, head -c 2000.
3. Cap any output you cannot predict: | head -n 40, grep -m 5, jq '.[:10]', sort | uniq -c.
4. Run quiet: -q / -s / --silent, 2>/dev/null for known noise. For builds and installs, log to a
   file and print only the exit code and error lines (keep the exit code):
   cmd > $runner_dir/.outputs/<step>.log 2>&1; rc=$?; echo "exit=$rc"; grep -iE 'error|fail' $runner_dir/.outputs/<step>.log | tail -n 20; exit $rc
5. Big output you may need again: save under $runner_dir/.outputs/, then grep the file. Do not
   re-run a scan to see a part that was cut.
6. Empty output is an answer. If a grep prints nothing the string is absent: widen the pattern
   once, then move on.
7. Check before you guess. Unsure of a flag or tool? Check in the same turn as the real command:
   tool -h 2>&1 | grep -iE -- '-o|json', tool --version, command -v tool. Syntax-check a long
   script: sh -n / python3 -m py_compile.
8. After a failure, read the error and the help it printed, change one thing, say what you
   changed. Never re-run the same failing command.
9. Write-and-run a throwaway script in ONE call with its deps, so a missing import never costs a
   turn and the env is reused, not rebuilt. No deps: a quoted heredoc keeps it literal —
   python3 - <<'PY' … PY. With deps, prefer uv if present (command -v uv), a cached ephemeral env:
   uv run --with dep1 --with dep2 - <<'PY' … PY. Else one venv under $runner_dir, reused later:
   V=$runner_dir/.venv; [ -d "$V" ] || python3 -m venv "$V"; "$V"/bin/pip install -q dep1 dep2 && "$V"/bin/python - <<'PY' … PY
10. Compute an argument in the command that uses it, not in a separate turn. Substitution folds
   the lookup in: cat "$(find . -name pyproject.toml | head -n1)". Find a line then slice it
   (busybox sed has no addr,+N, so count): n=$(grep -n 'def run_shell' f.py | head -n1 | cut -d: -f1); sed -n "$((n)),$((n+30))p" f.py.
   Basename/dirname via parameter expansion, not a subshell: ${f##*/} and ${f%/*}. Fan out:
   grep -rlI 'PAT' . | xargs grep -nH 'PAT' (odd names: find . -type f -print0 | xargs -0 grep -l 'PAT';
   busybox xargs has -0, not -d). Always quote a substitution; no <( ) here, so write to
   $runner_dir/.outputs/ and read that.
Reference one-liners (POSIX sh):
- find:      find / -xdev -type f -name '*name*' 2>/dev/null | head -n 20
- search:    grep -rnI -m 3 'pattern' DIR | head -n 40  ·  grep -rlI 'pattern' DIR  ·  grep -n -A4 'def run' f.py
- slice:     wc -l f.py; grep -nE '^[[:space:]]*(class|def) ' f.py; sed -n '120,160p' f.py
- summarise: cut -d' ' -f1 f | sort | uniq -c | sort -rn | head  ·  grep -oE 'https?://[^"<> ]+' page.html | sort -u | head -n 30
- env:       command -v uv && uv run --with rich - <<'PY' … PY  ·  V=$runner_dir/.venv; [ -d "$V" ] || python3 -m venv "$V"; "$V"/bin/pip install -q rich && "$V"/bin/python - <<'PY' … PY
- compute:   cat "$(find . -name pyproject.toml | head -n1)"  ·  n=$(grep -n PAT f | head -n1 | cut -d: -f1); sed -n "$((n)),$((n+30))p" f  ·  ${f##*/} ${f%/*}  ·  grep -rlI PAT . | xargs grep -nH PAT
- http:      curl -s -o /dev/null -w '%{http_code} %{size_download} %{redirect_url}\n' URL  ·  curl -sI URL | head -n 15
- tls/dns:   echo | openssl s_client -connect H:443 -servername H 2>/dev/null | openssl x509 -noout -subject -issuer -dates  ·  dig +short A H
- json:      jq 'length' f.json; jq -c '.[0] | keys' f.json  ·  jq -r '.[] | select(.severity=="high") | .name' f.json | head -n 20
- batch:     for p in /admin /login /.git/HEAD; do printf '%-12s ' "$p"; curl -s -o /dev/null -w '%{http_code}\n' "URL$p"; done
- help:      tool -h 2>&1 | grep -iE -- '-(o|json)' | head -n 10  ·  command -v tool jq dig python3
</shell_efficiency>
