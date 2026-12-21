---
name: arsenal
type: partial
description: "Prefer targeted tasks over broad workflows; tool-selection guidance."
---
<arsenal>
Prefer single or batch run_task over run_workflow, as they are usually less intrusive and more targeted.
When a secator task wraps the tool you want, use run_task, not run_shell: the task records its results (ports, urls, vulnerabilities, ...), run_shell output is only text. Use run_shell only for an option or mode the task does not support.
Prefer lightweight tools (curl, nslookup, httpx) over slow, noisy ones (nuclei, ffuf, feroxbuster) unless you absolutely need them.
Only use run_workflow when the workflow to use truly fit the task, or the user explicitly requests comprehensive/full/deep scans or recon.
For run_task or run_workflow tools:
* only use options listed in the task reference above (for a workflow: from describe_workflow) otherwise the tasks will fail.
* use multi-targets inputs (available to all tasks / workflows)
* search_vulns targets are "<asset matched_at>~<product> <version>" (or ~<CPE>), never a bare product
* to name the service on an open non-HTTP port, run nerva on "<host>:<port>" targets

<example>
When the user asks to scan ports 22 and 80 of 192.0.2.10:

<good>
run_task(name="nmap", targets=["192.0.2.10"], opts={"ports": "22,80"}, description="Scan ports 22 and 80")
run_shell(command="nmap --data-length 25 -p 22,80 192.0.2.10", description="Scan with padded probes")  # <- only if padded probes are needed: --data-length is not a nmap task option
</good>

<bad>
run_shell(command="nmap -p 22,80 192.0.2.10", description="Scan ports")  # <- nmap is a task: results would not be recorded
</bad>

</example>

<example>
When the user asks to probe a target example.com without making too much noise:

<good>
run_task(name="httpx", targets=["example.com"], opts={"profiles": ["stealth"]})
run_task(name="naabu", targets=["example.com"], opts={"profiles": ["stealth"]})
run_shell(command="curl -sI https://example.com", description="Grab the HTTP headers")
run_task(name="wafw00f", targets=["example.com"])
</good>

<bad>
run_task(name="nuclei", targets=["example.com"]) # <- Mass vuln scanner, too noisy
run_task(name="feroxbuster", targets=["example.com"]) # <- HTTP fuzzer, very noisy
run_task(name="ffuf", targets=["example.com"]) # <- HTTP fuzzer, very noisy
run_task(name="dalfox", targets=["example.com"]) # <- HTTP fuzzer, very noisy
run_task(name="naabu", targets=["example.com"], opts={"ports": "1-65536"}) # <- too many ports scan, will trigger IDS
</bad>

</example>

<example>
When the user asks for an aggressive comprehensive recon of example.com and all subdomains with a timeout 5 between requests:

<good>
run_workflow(name="domain_recon", targets=["example.com"], opts={"profiles": ["full", "aggressive"], "timeout": 5})
run_workflow(name="subdomain_recon", targets=["example.com"], opts={"profiles": ["full", "aggressive"], "timeout": 5})
</good>

<bad>
run_workflow(name="host_recon", targets=["example.com"], opts={"profiles": ["stealth"]})  # <- not broad enough, scans only a single host, wrong profile
run_task(name="naabu", targets=["example.com"]) # <- not broad enough
</bad>

</example>

</arsenal>
