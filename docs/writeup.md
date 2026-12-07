# Building SecAudit: a security pipeline for AI-built apps

*Project write-up*

## The problem

AI coding tools made it easy to ship apps that call LLMs, and the same handful of mistakes keeps showing up in them: provider keys inlined into front-end bundles, Supabase tables with Row Level Security switched off, model output passed straight into `eval` or `innerHTML`, MCP servers pulled with `@latest`, and chat endpoints that hand over their system prompt when asked nicely. Stock scanners catch some of this, but they don't know that an LLM response is untrusted input, and running six tools by hand produces six overlapping reports.

## What I built

SecAudit turns a written audit methodology (a phased prompt mapped to the OWASP Top 10 for LLM Applications 2025 and the OWASP Agentic Top 10) into a tool that runs with one command:

- **A pinned toolchain in one Docker image:** gitleaks, osv-scanner, Trivy, Semgrep, Bandit, Checkov, picklescan and modelscan at exact versions, with the Go tools built from tagged source and verified through the Go checksum database.
- **Checks written for AI apps:** 20 Semgrep rules that use taint tracking from LLM SDK calls into dangerous sinks, plus built-in checks for client-exposed keys, Supabase RLS coverage and permissive policies, Firebase rules, MCP pinning, typosquatted package names, pickle model files and publicly bound Ollama or vector-database ports.
- **A budget-capped LLM red team:** 24 attacks with canary-based leak detection. It needs no attacker model, refuses any host not on an allowlist, and stops at a request and dollar budget. The same pack exports to promptfoo, and garak can run alongside it.
- **A website profile:** read-only SPF, DKIM, DMARC, DNSSEC, TLS and header checks, plus a manual checklist for the things only the owner can verify (account 2FA, form delivery, what the site discloses).

## Engineering decisions

**Speed.** Scanners run in parallel, and each result is cached under a key made from the tool version, its config and a hash of only the files it reads. A second run on an unchanged repo finishes in under a second. On pull requests, file-based scanners see only the diff, and dependency scanners run only if a manifest changed.

**Noise.** Different tools describe the same issue differently: osv-scanner reports a GHSA id where Trivy reports the CVE, and three IaC tools flag the same root container under three rule names. SecAudit merges these into one finding that lists every tool that saw it, and rolls 66 advisories in outdated libraries up into 7 "upgrade X" actions. A baseline file lets a team accept existing findings with a reason, an owner and a review date, so CI fails only on new problems, and lapsed acceptances fail again.

**Safety of the tool itself.** A security tool that leaks secrets is a vulnerability. Reports never show more than the first four characters of a secret, raw output is redacted and git-ignored, nothing is uploaded by default, and every step that does send data is listed in the report. The GitHub Action pins third-party actions to commit SHAs and runs with a read-only token. The project scans itself on every push.

## Results on the demo app

Against a deliberately vulnerable "chat with your docs" app, one run takes a few seconds and reports 15 critical and 23 high issues, including four leaked keys (one only visible in the built bundle), a vector table without RLS, a pickle file that would run a shell command when loaded, and model output reaching `eval`, raw SQL and server-side fetch. The red team succeeded on 68% of attacks against the demo's mock endpoint, with 100% success on system-prompt extraction and output-handling payloads. See the [full sample report](sample-report/AUDIT_REPORT.md).

## What I learned

- Taint analysis is the right model for LLM code: the model is a source of untrusted data, exactly like a web request.
- Most of the value in a security pipeline is in triage: de-duplication, baselines and clear fixes decide whether anyone reads the output.
- Guardrails belong in the tool, not in documentation: host allowlists, request budgets and redaction are enforced in code.

## Stack

Python 3.11+ (standard library plus PyYAML), Semgrep rule language, Docker, GitHub Actions, SARIF 2.1.0.
