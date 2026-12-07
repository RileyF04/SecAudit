# SecAudit

**One-command security audits for AI/LLM-powered apps.** SecAudit runs a pinned set of open-source scanners in parallel, adds checks written specifically for LLM apps, merges everything into one de-duplicated SARIF file, and fails CI only on *new* findings.

```bash
make audit TARGET=/path/to/your/app     # everything in a pinned Docker image
```

It finds what stock scanners miss in AI-built apps: model output flowing into `eval`, SQL or `innerHTML`; provider keys shipped in `VITE_`/`NEXT_PUBLIC_` bundles; Supabase tables without Row Level Security; MCP servers launched with `npx -y pkg@latest`; pickle model files that execute code on load; typosquatted (or AI-hallucinated) package names; and chat endpoints that leak their system prompt. It maps findings to the **OWASP Top 10 for LLM Applications (2025)** and **OWASP Agentic Top 10 (2026)**.

> See it in action: [sample report](docs/sample-report/AUDIT_REPORT.md) from scanning the [intentionally vulnerable demo app](examples/vulnerable-ai-app/) (also as [HTML](docs/sample-report/report.html) and [SARIF](docs/sample-report/findings.sarif)).

## Architecture

```mermaid
flowchart LR
    subgraph Input
        R[Repository]
        D[git diff vs base<br/><i>PRs only</i>]
        T[Live target you own<br/><i>localhost by default</i>]
    end

    subgraph Runner["Parallel runner + content-addressed cache"]
        direction TB
        P1["Phase 1 · Secrets & config<br/>gitleaks · secaudit-secrets · Supabase RLS / Firebase rules"]
        P2["Phase 2 · Supply chain<br/>osv-scanner · typosquat heuristics · MCP pinning · picklescan · modelscan"]
        P3["Phase 3 · SAST<br/>Semgrep + semgrep-ai.yml (LLM output sinks) · Bandit"]
        P6["Phase 6 · Infrastructure<br/>Trivy · Checkov · exposed Ollama / vector DBs"]
        P7["Phase 7 · Dynamic (opt-in)<br/>LLM attack pack · promptfoo · garak · website profile"]
    end

    subgraph Output
        M[Merge & de-duplicate<br/>across tools]
        B[(Baseline<br/>reason · owner · review date)]
        S[findings.sarif]
        H[AUDIT_REPORT.md / report.html]
        G{CI gate:<br/>new ≥ high?}
    end

    R --> Runner
    D -. limits scope .-> Runner
    T -. budget-capped .-> P7
    Runner --> M --> B --> G
    M --> S --> CS[GitHub code scanning]
    M --> H
```

The manual phases (0 threat model, 4 OWASP review, 5 AI design review) need judgement, so SecAudit ships the full [audit prompt](secaudit/data/AUDIT_PROMPT.md) for Claude Code or a human reviewer. Run `secaudit prompt` to print it.

## Why it's fast and quiet

| Technique | What it does |
|---|---|
| **One pinned image** | Every scanner at an exact version (Go tools built from tagged source, verified by the Go checksum DB). Same results on a laptop and in CI. |
| **Parallel runner** | Scanners run concurrently; total time ≈ the slowest tool, not the sum. |
| **Content-addressed cache** | Each scanner's result is keyed by its version, its config and a hash of only the files it reads. Editing a README doesn't re-run Semgrep; editing `package.json` re-runs only the dependency scanners. |
| **Diff-only PR scans** | `--diff-base origin/main` limits file scanners to changed files and skips dependency scanners unless a manifest changed. |
| **Cross-tool de-duplication** | The same CVE from osv-scanner (GHSA id) and Trivy (CVE id), the same secret from gitleaks and the built-in check, the same root-container issue from three IaC tools: each becomes one finding listing every tool that saw it. |
| **Dependency roll-up** | 66 advisories in an old library become one "upgrade to X" action in the report (SARIF keeps every advisory). |
| **Baseline gating** | `secaudit baseline` accepts today's findings, each with a reason, owner and review date. CI fails only on new findings; expired suppressions fail again so accepted risk gets re-reviewed. |
| **Stable fingerprints** | Fingerprints use the rule, file and normalised code line, not the line number, so findings survive unrelated edits. |

## Quick start

**Docker (recommended, every tool included)**

```bash
git clone https://github.com/RileyF04/SecAudit && cd SecAudit
make image
make audit TARGET=~/code/my-ai-app           # full scan, report in my-ai-app/security/reports/<date>/
make baseline TARGET=~/code/my-ai-app        # accept current findings
```

**pip (uses whichever scanners you have installed)**

```bash
pip install "secaudit[scanners] @ git+https://github.com/RileyF04/SecAudit"
secaudit tools                    # what's installed, versions, what leaves the machine
secaudit scan . --diff-base origin/main
```

**GitHub Actions** (`secaudit init` writes this for you)

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with: { fetch-depth: 0, persist-credentials: false }
  - uses: RileyF04/SecAudit@v0.1.0
    with:
      gate: high
```

The action scans only the PR diff, uploads SARIF to code scanning, writes the executive summary to the job summary, and caches results between runs.

## Commands

| Command | Purpose |
|---|---|
| `secaudit scan [path]` | Phases 1, 2, 3 and 6. Writes `AUDIT_REPORT.md`, `report.html`, `findings.sarif`, `findings.json`. Exit 1 if new findings reach the gate. |
| `secaudit scan --llm` | Adds the budget-capped LLM red team against `redteam.url`. |
| `secaudit scan --web URL --domain D` | Adds the website profile (below). |
| `secaudit baseline` | Accept current findings (reason, owner, review-by date). |
| `secaudit redteam --engine native\|promptfoo\|garak` | Run the attack pack on its own. |
| `secaudit web --url https://example.com --domain example.com` | Website profile on its own. |
| `secaudit init` | Add `AUDIT_PROMPT.md`, `.secaudit.yml` and a CI workflow to a repo. |
| `secaudit prompt` / `secaudit tools` | Print the audit prompt / list scanners. |

## AI-specific checks

**Custom Semgrep rules** ([`semgrep-ai.yml`](secaudit/data/rules/semgrep-ai.yml)) treat every LLM response as untrusted input, using taint tracking from OpenAI, Anthropic, Gemini, LiteLLM, Ollama, LangChain and Vercel AI SDK calls into:

- code execution (`eval`, `exec`, `new Function`, `child_process`) · shell · SQL · server-side fetch (SSRF) · file paths · HTML (`Markup`, `innerHTML`, `dangerouslySetInnerHTML`, `rehype-raw`)
- plus: dynamic system prompts, missing `max_tokens`, `trust_remote_code=True`, unpinned Hugging Face revisions, `pickle`/`torch.load` without `weights_only`, LangChain `PythonREPLTool`/`ShellTool`, `dangerouslyAllowBrowser`, provider keys read from public env vars.

**LLM attack pack** ([`data/attacks/`](secaudit/data/attacks/)): 24 attacks across direct and indirect prompt injection, system-prompt extraction (canary-based), markdown-image exfiltration, XSS/SQL payload echo, cross-user data leakage, destructive tool use without confirmation, unbounded output, and a 30-request rate-limit probe. The native engine needs no attacker LLM, so results are deterministic and free; the same pack exports to `promptfooconfig.yaml`, and garak runs its own probes with one generation each.

Safety rails: traffic goes only to hosts in `live_targets` (localhost by default); runs stop at `llm_budget` (300 requests / $5 by default); canary values are redacted from saved output.

## Website profile

For a public site you own, `secaudit web` runs read-only checks and prints a manual checklist:

- **Email spoofing:** SPF present, single and not `+all`; DMARC present and enforcing (not `p=none`); DKIM at common selectors
- **TLS and DNS:** TLS 1.0/1.1 rejected, certificate expiry, DNSSEC, CAA
- **HTTP:** HTTPS redirect, HSTS, CSP, nosniff, clickjacking protection, cookie flags, exposed `/.env` and `/.git`, `security.txt`, forms posting over HTTP or without bot protection
- **Repo:** GPS metadata in images and author fields in PDFs you publish

The manual checklist covers what a tool can't verify: phishing-resistant 2FA and member/API-token review on the hosting, DNS, registrar and email accounts; a real end-to-end test of each live form after deploy; local runs of any scanner CI couldn't run; and a content/OPSEC review of what the site says about its owner.

## What leaves your machine

By default, nothing is uploaded. Vulnerability databases (OSV, Trivy) are downloaded; Semgrep runs with metrics off and registry packs baked into the image; Trivy telemetry is disabled. Opt-in steps that do send data are listed in every report:

| Flag | Sends |
|---|---|
| `--online` | Dependency *names* to PyPI/npm to confirm they exist and aren't brand new |
| `--llm` / `redteam` | Attack prompts to your own `redteam.url` |
| `--web` / `--domain` | DNS lookups for your domain and ~15 HTTPS requests to your site |

Secrets are never printed: reports show the type, location, first 4 characters and length only, and raw tool output is written with redaction to a git-ignored `raw/` folder.

## Configuration

Optional `.secaudit.yml` at the repo root (see [template](secaudit/data/templates/secaudit.yml)):

```yaml
severity_gate: high
exclude: ["tests/fixtures/**"]
live_targets: [localhost, 127.0.0.1]
redteam:
  url: http://localhost:3000/api/chat
  body: {messages: [{role: user, content: "{{prompt}}"}]}
  response_path: reply
  canaries: [SECAUDIT-CANARY-SYS-1234]
llm_budget: {max_requests: 300, max_usd: 5.0}
```

## Development

```bash
pip install -e ".[dev,scanners]"
make test          # 28 unit tests
make demo          # regenerate the sample report
make demo-redteam  # attack the mock LLM endpoint
```

The project scans itself on every push ([self-audit workflow](.github/workflows/self-audit.yml)) with the demo app and fixtures excluded. Tool versions are pinned in [`versions.env`](versions.env) and the [Dockerfile](Dockerfile); GitHub Actions are pinned to commit SHAs and Dependabot proposes updates.

## Limitations

- Static rules find likely bugs, not proof: every high/critical hit should be triaged by reading the code (the report marks confidence).
- Typosquat detection is a heuristic against a list of popular packages; use `--online` for registry existence and age checks.
- The red-team pack shows that defenses fail, not that they hold. A 0% success rate means these 24 attacks failed, not that the app is immune.
- Access-control bugs (IDOR, inverted auth checks) mostly need the manual Phase 4 review.

## License

MIT
