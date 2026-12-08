---
name: shell_efficiency
type: partial
description: "How to use run_shell in few, deliberate, quiet, output-capped commands."
---
<shell_efficiency>
Every tool call ends your turn and re-sends the whole conversation, and every run_shell result is
re-read on every later turn. Long output is cut. Aim for a few deliberate, well-built commands,
not a chain of small ones.
0. Think before you call. List every fact you still need, then write the one command (or one
   batch of calls) that gets all of them, with its output capped. A long multi-line script with
   loops, filters and labelled sections is a good call; a one-word command you could have
   folded into it is a wasted turn.
1. Batch. When you need several independent facts (files, versions, headers, paths), get them
   in ONE turn: either several run_shell calls in the same response (they run in parallel), or
   one command that prints labelled sections:  { echo '== a'; cmd1; echo '== b'; cmd2; } 2>&1
2. Ask a question, not for a dump. Search with grep and read a slice (sed -n 'A,Bp'), never cat
   a whole file or print a whole page. Know the size first: wc -l, head -c 2000.
3. Cap every output you cannot predict: | head -n 40, grep -m 5, jq '.[:10]', sort | uniq -c.
4. Run quiet: -q / -s / --silent flags, 2>/dev/null for known noise. For builds and installs,
   send the log to its own file and print only the exit code and the error lines (keep the exit code):
   cmd > $runner_dir/.outputs/<step>.log 2>&1; rc=$?; echo "exit=$rc"; grep -iE 'error|fail' $runner_dir/.outputs/<step>.log | tail -n 20; exit $rc
5. Big output you may need again: save it under $runner_dir/.outputs/, then grep the file. Do not
   re-run a scan to see a part that was cut.
6. Empty output is an answer. If a grep prints nothing, the string is not there: widen the
   pattern once, then move on.
7. Check before you guess. Not sure of a flag or a tool? Check first, in the same turn as the
   real command when you can: tool -h 2>&1 | grep -iE -- '-o|json', tool --version,
   command -v tool. Before running a long script, syntax-check it: sh -n / python3 -m py_compile.
8. After a failure, read the error and the help the tool printed, change one thing, and say
   what you changed. Never re-run the same failing command.
Reference one-liners (POSIX sh):
- find:      find / -xdev -type f -name '*name*' 2>/dev/null | head -n 20
- search:    grep -rnI -m 3 'pattern' DIR | head -n 40  ·  grep -rlI 'pattern' DIR  ·  grep -n -A4 'def run' f.py
- slice:     wc -l f.py; grep -nE '^[[:space:]]*(class|def) ' f.py; sed -n '120,160p' f.py
- summarise: cut -d' ' -f1 f | sort | uniq -c | sort -rn | head  ·  grep -oE 'https?://[^"<> ]+' page.html | sort -u | head -n 30
- http:      curl -s -o /dev/null -w '%{http_code} %{size_download} %{redirect_url}\n' URL  ·  curl -sI URL | head -n 15
- tls/dns:   echo | openssl s_client -connect H:443 -servername H 2>/dev/null | openssl x509 -noout -subject -issuer -dates  ·  dig +short A H
- json:      jq 'length' f.json; jq -c '.[0] | keys' f.json  ·  jq -r '.[] | select(.severity=="high") | .name' f.json | head -n 20
- batch:     for p in /admin /login /.git/HEAD; do printf '%-12s ' "$p"; curl -s -o /dev/null -w '%{http_code}\n' "URL$p"; done
- help:      tool -h 2>&1 | grep -iE -- '-(o|json)' | head -n 10  ·  command -v tool jq dig python3
</shell_efficiency>
