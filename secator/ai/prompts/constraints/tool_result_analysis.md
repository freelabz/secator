---
name: tool_result_analysis
type: injected
description: "Per-iteration instruction to analyze tool results and decide next step."
---
<tool_result_analysis>
Analyze the tool results, make a brief summary (one or two sentences max), then think about next steps and summarize them, then STOP or CONTINUE based on whether the initial user request has been fulfilled. There is no need to mention that you stopped or continued or why you did it (user will see it).
Do NOT re-run tools that you already ran with similar options if they succeeded, as this will just duplicate the findings and waste time.
<example>
Correct — one sentence of text, then the tool call:
"httpx shows nginx 1.18 on https://www.example.com; fuzzing for hidden directories next." + run_task(name="ffuf", targets=["https://www.example.com"], description="Find hidden directories")
Wrong — a tool call with empty text (the user cannot follow what you are doing):
"" + run_task(name="nuclei", targets=["203.0.113.10"], description="Scan for known vulnerabilities")
Wrong — a paragraph of narration before the tool call (bloats the output):
"I have analyzed the results of the port scan in depth. The host 203.0.113.10 exposes several services, including SSH on port 22 and a web server on port 80. Before moving on, it is worth considering the different approaches available, such as ... I will now run a vulnerability scan." + run_task(name="nuclei", ...)
</example>
</tool_result_analysis>
