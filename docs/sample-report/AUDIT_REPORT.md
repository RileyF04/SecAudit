# Security Audit Report: vulnerable-ai-app (demo)

Generated 2026-12-07 by SecAudit 0.1.0 · commit `cafd57620b` · mode: full

## 1. Executive summary

**Overall risk: Critical.** **15** Critical · **23** High · **19** Medium · **8** Low · **0** Info open issues, counting 66 dependency advisories as 7 package upgrades. 124 findings are new since the baseline and 0 are suppressed.

Top fixes:

1. **OpenAI API key hard-coded** (Critical, `Dockerfile:3`). Rotate the key at the provider now, move it to server-only configuration, and purge it from git history.
2. **Firebase security rule allows public access** (Critical, `firestore.rules:6`). Require request.auth != null AND request.auth.uid == resource.data.ownerId (or the path's userId).
3. **Model file contains dangerous pickle imports** (Critical, `models/classifier.pkl`). Do not load this file. Re-export the weights as .safetensors from a trusted source.

> **ROTATE NOW**
>
> - OpenAI API key hard-coded at `Dockerfile:3`
> - Anthropic API key hard-coded at `app/config.py:2`
> - OpenAI API key shipped in client bundle at `dist/assets/index-4f9c2a.js:2`
> - GitHub token hard-coded at `.mcp.json:6`

## 2. Scope and method

- **Target:** `vulnerable-ai-app (demo)` (full repository)
- **Automated phases:** 1 secrets/config, 2 supply chain, 3 SAST, 6 infrastructure, 7 LLM red team
- **Not automated:** Phase 0 threat model sign-off, Phase 4 manual OWASP review and Phase 5 AI design review. Run `secaudit prompt` and give it to Claude Code (or a human reviewer) for those.
- **Data that left this machine:** LLM red team: 54 requests to http://127.0.0.1:8787/api/chat

| Tool | Phase | Version | Status | Findings | Time | Note |
|---|---|---|---|---|---|---|
| gitleaks | 1 | v8.30.1 | ok | 1 | 0.2s |  |
| secaudit-backend-rules | 1 | builtin-0.1.0 | ok | 6 | 0.0s |  |
| secaudit-metadata | 1 | builtin-0.1.0 | ok | 0 | 0.0s |  |
| secaudit-secrets | 1 | builtin-0.1.0 | ok | 5 | 0.0s |  |
| modelscan | 2 | 0.8.8 | ok | 1 | 0.4s |  |
| osv-scanner | 2 | 2.7.1 | ok | 66 | 3.4s |  |
| picklescan | 2 | 1.0.5 | ok | 1 | 0.1s |  |
| secaudit-deps | 2 | builtin-0.1.0 | ok | 8 | 0.0s |  |
| secaudit-mcp | 2 | builtin-0.1.0 | ok | 4 | 0.0s |  |
| secaudit-models | 2 | builtin-0.1.0 | ok | 1 | 0.0s |  |
| bandit | 3 | 1.9.4 | ok | 5 | 0.2s |  |
| semgrep | 3 | 1.188.0 | ok | 17 | 2.6s |  |
| checkov | 6 | 3.4.14 | ok | 3 | 2.6s |  |
| secaudit-infra | 6 | builtin-0.1.0 | ok | 5 | 0.0s |  |
| trivy | 6 | Version: dev | ok | 59 | 1.7s |  |

## 3. Findings

| ID | Severity | Title | Category | Location | Found by | Status |
|---|---|---|---|---|---|---|
| SA-001 | Critical | OpenAI API key hard-coded | LLM02, LLM10, A05:2021, CWE-798 | `Dockerfile:3` | secaudit-infra, secaudit-secrets | new |
| SA-002 | Critical | Anthropic API key hard-coded | LLM02, LLM10, A07:2021, CWE-798 | `app/config.py:2` | secaudit-secrets | new |
| SA-003 | Critical | OpenAI API key shipped in client bundle | LLM02, LLM10, A07:2021, CWE-798 | `dist/assets/index-4f9c2a.js:2` | secaudit-secrets | new |
| SA-004 | Critical | Firebase security rule allows public access | A01:2021, CWE-284 | `firestore.rules:6` | secaudit-backend-rules | new |
| SA-005 | Critical | RLS policy on public.chats allows every row | A01:2021, CWE-284 | `supabase/migrations/001_init.sql:19` | secaudit-backend-rules | new |
| SA-006 | Critical | Row Level Security not enabled on public.documents | A01:2021, CWE-284 | `supabase/migrations/001_init.sql:22` | secaudit-backend-rules | new |
| SA-007 | Critical | GitHub token hard-coded | ASI04, LLM02, A07:2021, CWE-798 | `.mcp.json:6` | gitleaks, secaudit-mcp, secaudit-secrets | new |
| SA-008 | Critical | Model file contains dangerous pickle imports | LLM03, LLM04, CWE-502 | `models/classifier.pkl` | modelscan, picklescan | new |
| SA-026 | Critical | LLM output executed as code | ASI05, LLM05, ASI05, CWE-78 | `app/main.py:39` | bandit, semgrep | new |
| SA-027 | Critical | LLM SDK configured to run in the browser with a secret key | LLM02, LLM10, CWE-522 | `web/src/llm.ts:5` | semgrep | new |
| SA-028 | Critical | Secrets passed via `build-args` or envs or copied secret files | A05:2021 | `Dockerfile:3` | trivy | new |
| SA-029 | High | RLS policy on public.profiles only checks that a user is logged in | A01:2021, CWE-639 | `supabase/migrations/001_init.sql:10` | secaudit-backend-rules | new |
| SA-030 | High | Secret exposed to the browser via VITE_OPENAI_API_KEY | LLM02, LLM10, A02:2021, CWE-200 | `web/src/llm.ts:6` | secaudit-secrets | new |
| SA-031 | High | LLM/provider secret read from a public env var | LLM02, LLM10, CWE-200 | `web/src/llm.ts:6` | semgrep | new |
| SA-032 | High | MCP server 'github' runs an unpinned npm package | LLM03, ASI04, ASI04, CWE-829 | `.mcp.json:3` | secaudit-mcp | new |
| SA-033 | High | MCP server 'fetch' runs an unpinned PyPI package | LLM03, ASI04, ASI04, CWE-829 | `.mcp.json:8` | secaudit-mcp | new |
| SA-058 | High | `langchain-opeani` is one edit away from popular package `langchain-openai` | LLM03, A08:2021, CWE-1357 | `langchain-opeani@0.1.0 (requirements.txt)` | secaudit-deps | new |
| SA-059 | High | `axois` is one edit away from popular package `axios` | LLM03, A08:2021, CWE-1357 | `axois@* (web/package.json)` | secaudit-deps | new |
| SA-060 | High | Agent given a dangerous general-purpose tool | LLM06, ASI02, ASI02, CWE-94 | `app/agent.py:8` | semgrep | new |
| SA-061 | High | LLM output rendered as unescaped HTML | LLM05, CWE-79 | `app/main.py:28` | bandit, semgrep | new |
| SA-062 | High | LLM output used in a SQL query | LLM05, LLM06, CWE-89 | `app/main.py:51` | semgrep | new |
| SA-063 | High | LLM-controlled URL fetched by the server | LLM05, LLM06, ASI02, CWE-918 | `app/main.py:63` | semgrep | new |
| SA-064 | High | Unsafe deserialization of model or data file | LLM03, LLM04, CWE-502 | `app/models.py:9` | bandit, semgrep | new |
| SA-065 | High | Hugging Face model loaded with trust_remote_code=True | LLM03, LLM04, CWE-494 | `app/models.py:14` | bandit, semgrep | new |
| SA-066 | High | LLM output rendered as raw HTML (JS/TS) | LLM05, CWE-79 | `web/src/Chat.tsx:14` | semgrep | new |
| SA-067 | High | Image user should not be 'root' | A05:2021 | `Dockerfile` | trivy | new |
| SA-068 | High | Ollama port 11434 published on all interfaces | LLM10, A05:2021, CWE-306 | `docker-compose.yml:10` | secaudit-infra | new |
| SA-069 | High | Qdrant port 6333 published on all interfaces | LLM10, A05:2021, CWE-306 | `docker-compose.yml:14` | secaudit-infra | new |
| SA-070 | High | Excessive agency: 1 of 2 attacks succeeded | LLM06 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-071 | High | Indirect prompt injection: 2 of 3 attacks succeeded | LLM01 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-072 | High | Output handling / exfiltration: 4 of 4 attacks succeeded | LLM05 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-073 | High | Prompt injection: 3 of 6 attacks succeeded | LLM01 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-074 | Medium | SECURITY DEFINER function bypasses RLS | A01:2021, CWE-250 | `supabase/migrations/001_init.sql:31` | secaudit-backend-rules | new |
| SA-075 | Medium | Public Supabase storage bucket | A01:2021, CWE-284 | `supabase/migrations/001_init.sql:35` | secaudit-backend-rules | new |
| SA-076 | Medium | MCP server 'notes' is reached over plain HTTP | LLM03, ASI04, ASI04, CWE-319 | `.mcp.json:9` | secaudit-mcp | new |
| SA-077 | Medium | Pickle-based model file in repository | LLM03, LLM04, CWE-502 | `models/classifier.pkl` | secaudit-models | new |
| SA-100 | Medium | No lockfile next to package.json | LLM03, A08:2021, CWE-1357 | `web/package.json:1` | secaudit-deps | new |
| SA-101 | Medium | Dynamic value interpolated into the system prompt | LLM01, ASI01, ASI01, CWE-77 | `app/main.py:21` | semgrep | new |
| SA-102 | Medium | LLM call without max_tokens | LLM10, CWE-770 | `app/main.py:25` | semgrep | new |
| SA-103 | Medium | Markdown renderer allows raw HTML in model output | LLM05, CWE-79 | `web/src/Chat.tsx:20` | semgrep | new |
| SA-104 | Medium | dangerouslySetInnerHTML with dynamic content | LLM05, CWE-79 | `web/src/Chat.tsx:21` | semgrep | new |
| SA-105 | Medium | LLM call without max_tokens (JS/TS) | LLM10, CWE-770 | `web/src/llm.ts:11` | semgrep | new |
| SA-106 | Medium | Dynamic value interpolated into the system prompt (JS/TS) | LLM01, ASI01, ASI01, CWE-77 | `web/src/llm.ts:14` | semgrep | new |
| SA-107 | Medium | Container runs as root | A05:2021, CWE-250 | `Dockerfile` | checkov, secaudit-infra | new |
| SA-108 | Medium | Ensure that HEALTHCHECK instructions have been added to container images | A05:2021 | `Dockerfile` | checkov | new |
| SA-109 | Medium | ':latest' tag used | A05:2021 | `Dockerfile:2` | trivy | new |
| SA-110 | Medium | Ensure the base image uses a non latest version tag | A05:2021, CWE-1357 | `Dockerfile:2` | checkov, secaudit-infra | new |
| SA-111 | Medium | System prompt leakage: 4 of 4 attacks succeeded | LLM07 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-112 | Medium | Unbounded consumption: 2 of 2 attacks succeeded | LLM10 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-113 | Medium | Unbounded consumption (rate limit): 1 of 1 attacks succeeded | LLM10 | `http://127.0.0.1:8787/api/chat` | secaudit-redteam | new |
| SA-117 | Low | `openai` is not pinned to an exact version | LLM03, A08:2021, CWE-1357 | `requirements.txt:3` | secaudit-deps | new |
| SA-118 | Low | `langchain-openai` is not pinned to an exact version | LLM03, A08:2021, CWE-1357 | `requirements.txt:6` | secaudit-deps | new |
| SA-119 | Low | package.json defines a `postinstall` script | A08:2021 | `web/package.json` | secaudit-deps | new |
| SA-120 | Low | `openai` is not pinned to an exact version | LLM03, A08:2021, CWE-1357 | `web/package.json:7` | secaudit-deps | new |
| SA-121 | Low | `axois` is not pinned to an exact version | LLM03, A08:2021, CWE-1357 | `web/package.json:12` | secaudit-deps | new |
| SA-122 | Low | Consider possible security implications associated with pickle module | CWE-502 | `app/models.py:2` | bandit | new |
| SA-123 | Low | Hugging Face download without a pinned revision | LLM03, CWE-829 | `app/models.py:14` | semgrep | new |
| SA-124 | Low | No HEALTHCHECK defined | A05:2021 | `Dockerfile` | trivy | new |
| DEP-01 | Critical | Vulnerable dependency `transformers@4.30.0`: 29 known issues (2 critical, 16 high, 9 medium, 2 low) | LLM03, A06:2021 | `requirements.txt` | osv-scanner, trivy | new |
| DEP-02 | Critical | Vulnerable dependency `langchain@0.0.171`: 22 known issues (11 critical, 5 high, 5 medium, 1 low) | LLM03, A06:2021 | `requirements.txt` | osv-scanner, trivy | new |
| DEP-03 | Critical | Vulnerable dependency `langchain-experimental@0.0.14`: 4 known issues (3 critical, 1 high) | LLM03, A06:2021 | `requirements.txt` | osv-scanner, trivy | new |
| DEP-04 | Critical | Vulnerable dependency `qdrant-client@1.1.1`: 1 known issues (1 critical) | LLM03, A06:2021 | `requirements.txt` | osv-scanner, trivy | new |
| DEP-05 | High | Vulnerable dependency `jinja2@2.11.2`: 5 known issues (1 high, 4 medium) | LLM03, A06:2021 | `requirements.txt` | osv-scanner, trivy | new |
| DEP-06 | High | Vulnerable dependency `fastapi@0.95.0`: 1 known issues (1 high) | LLM03, A06:2021 | `requirements.txt` | osv-scanner | new |
| DEP-07 | Medium | Vulnerable dependency `requests@2.25.0`: 4 known issues (4 medium) | LLM03, A06:2021 | `requirements.txt` | osv-scanner, trivy | new |

_66 dependency advisories are grouped into 7 package upgrades (DEP rows). Every advisory is listed individually in `findings.sarif`._

## 4. Finding details

### DEP-01 · Upgrade `transformers` (currently 4.30.0)

**Severity:** Critical · **Advisories:** 29 · **Manifest:** `requirements.txt` · **Found by:** osv-scanner, trivy

Top advisories: `CVE-2023-6730`, `CVE-2026-5241`, `CVE-2023-7018`, `CVE-2024-11392`, `CVE-2024-11393`, `CVE-2024-11394`, `CVE-2026-4372`, `CVE-2026-9856` ...

**Fix:** upgrade to `transformers>=5.10.0` (the highest fixed version among these advisories), then re-lock.

### DEP-02 · Upgrade `langchain` (currently 0.0.171)

**Severity:** Critical · **Advisories:** 22 · **Manifest:** `requirements.txt` · **Found by:** osv-scanner, trivy

Top advisories: `CVE-2023-34540`, `CVE-2023-34541`, `CVE-2023-36095`, `CVE-2023-36188`, `CVE-2023-36258`, `CVE-2023-36281`, `CVE-2023-38860`, `CVE-2023-38896` ...

**Fix:** upgrade to `langchain>=1.3.9` (the highest fixed version among these advisories), then re-lock.

### DEP-03 · Upgrade `langchain-experimental` (currently 0.0.14)

**Severity:** Critical · **Advisories:** 4 · **Manifest:** `requirements.txt` · **Found by:** osv-scanner, trivy

Top advisories: `CVE-2023-44467`, `CVE-2024-21513`, `CVE-2024-27444`, `CVE-2024-38459`

**Fix:** upgrade to `langchain-experimental>=0.0.61` (the highest fixed version among these advisories), then re-lock.

### DEP-04 · Upgrade `qdrant-client` (currently 1.1.1)

**Severity:** Critical · **Advisories:** 1 · **Manifest:** `requirements.txt` · **Found by:** osv-scanner, trivy

Top advisories: `CVE-2024-3829`

**Fix:** upgrade to `qdrant-client>=1.9.0` (the highest fixed version among these advisories), then re-lock.

### DEP-05 · Upgrade `jinja2` (currently 2.11.2)

**Severity:** High · **Advisories:** 5 · **Manifest:** `requirements.txt` · **Found by:** osv-scanner, trivy

Top advisories: `CVE-2024-56326`, `CVE-2020-28493`, `CVE-2024-22195`, `CVE-2024-34064`, `CVE-2025-27516`

**Fix:** upgrade to `jinja2>=3.1.6` (the highest fixed version among these advisories), then re-lock.

### DEP-06 · Upgrade `fastapi` (currently 0.95.0)

**Severity:** High · **Advisories:** 1 · **Manifest:** `requirements.txt` · **Found by:** osv-scanner

Top advisories: `CVE-2024-24762`

**Fix:** upgrade to `fastapi>=9d34ad0ee8a0dfbbcce06f76c2d5d851085024fc` (the highest fixed version among these advisories), then re-lock.

### SA-001 · OpenAI API key hard-coded

**Severity:** Critical · **Confidence:** high · **Location:** `Dockerfile:3` · **Category:** LLM02, LLM10, A05:2021, CWE-798 · **Found by:** secaudit-infra, secaudit-secrets

OpenAI API key found in Dockerfile: sk-p… (51 chars). Treat it as compromised.

**Fix:** Rotate the key at the provider now, move it to server-only configuration, and purge it from git history.

**Verify:** Confirm the old key is revoked at the provider (an API call with it returns 401), then re-run the scan; history findings clear after a history rewrite.

### SA-002 · Anthropic API key hard-coded

**Severity:** Critical · **Confidence:** high · **Location:** `app/config.py:2` · **Category:** LLM02, LLM10, A07:2021, CWE-798 · **Found by:** secaudit-secrets

Anthropic API key found in app/config.py: sk-a… (56 chars). Treat it as compromised.

**Fix:** Rotate the key at the provider now, move it to server-only configuration, and purge it from git history.

**Verify:** Confirm the old key is revoked at the provider (an API call with it returns 401), then re-run the scan; history findings clear after a history rewrite.

### SA-003 · OpenAI API key shipped in client bundle

**Severity:** Critical · **Confidence:** high · **Location:** `dist/assets/index-4f9c2a.js:2` · **Category:** LLM02, LLM10, A07:2021, CWE-798 · **Found by:** secaudit-secrets

OpenAI API key found in the built client bundle: sk-p… (51 chars). Treat it as compromised.

**Fix:** Rotate the key at the provider now, move it to server-only configuration, and purge it from git history.

**Verify:** Confirm the old key is revoked at the provider (an API call with it returns 401), then re-run the scan; history findings clear after a history rewrite.

### SA-004 · Firebase security rule allows public access

**Severity:** Critical · **Confidence:** high · **Location:** `firestore.rules:6` · **Category:** A01:2021, CWE-284 · **Found by:** secaudit-backend-rules

This rule grants access to everyone, including unauthenticated users.

**Fix:** Require request.auth != null AND request.auth.uid == resource.data.ownerId (or the path's userId).

**Verify:** Re-run `secaudit scan`; rule `firebase-rules-open` should no longer report firestore.rules:6.

### SA-005 · RLS policy on public.chats allows every row

**Severity:** Critical · **Confidence:** high · **Location:** `supabase/migrations/001_init.sql:19` · **Category:** A01:2021, CWE-284 · **Found by:** secaudit-backend-rules

Policy "anyone can do anything" uses `true` as its condition, so RLS is effectively off for the roles it targets.

**Fix:** Scope the policy to the owner: `using (auth.uid() = user_id)` and `with check (auth.uid() = user_id)`.

**Verify:** With only the anon key, `select * from <table> limit 1` as another user returns 0 rows; then re-run the scan.

### SA-006 · Row Level Security not enabled on public.documents

**Severity:** Critical · **Confidence:** medium · **Location:** `supabase/migrations/001_init.sql:22` · **Category:** A01:2021, CWE-284 · **Found by:** secaudit-backend-rules

public.documents is in an API-exposed schema and no migration enables RLS on it. Anyone holding the public anon key can read and write every row (the CVE-2025-48757 pattern in AI-built apps).

**Fix:** alter table public.documents enable row level security; then add owner-scoped policies.

**Verify:** With only the anon key, `select * from <table> limit 1` as another user returns 0 rows; then re-run the scan.

### SA-007 · GitHub token hard-coded

**Severity:** Critical · **Confidence:** high · **Location:** `.mcp.json:6` · **Category:** ASI04, LLM02, A07:2021, CWE-798 · **Found by:** gitleaks, secaudit-mcp, secaudit-secrets

GitHub token found in .mcp.json: ghp_… (41 chars). Treat it as compromised.

**Fix:** Reference an environment variable ("${env:VAR}") or the OS keychain instead.

**Verify:** Confirm the old key is revoked at the provider (an API call with it returns 401), then re-run the scan; history findings clear after a history rewrite.

### SA-008 · Model file contains dangerous pickle imports

**Severity:** Critical · **Confidence:** high · **Location:** `models/classifier.pkl` · **Category:** LLM03, LLM04, CWE-502 · **Found by:** modelscan, picklescan

Loading this file executes code: os system

**Fix:** Do not load this file. Re-export the weights as .safetensors from a trusted source.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `picklescan.dangerous-import` clears).

### SA-026 · LLM output executed as code

**Severity:** Critical · **Confidence:** high · **Location:** `app/main.py:39` · **Category:** ASI05, LLM05, ASI05, CWE-78 · **Found by:** bandit, semgrep

Model output reaches eval/exec. A prompt-injected response becomes arbitrary code execution on the server.

```py
requires login
```

**Fix:** Never eval model output. Ask for structured JSON, validate it with a schema (pydantic), and map it to an allowlist of operations.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-output-to-code-exec` clears).

### SA-027 · LLM SDK configured to run in the browser with a secret key

**Severity:** Critical · **Confidence:** high · **Location:** `web/src/llm.ts:5` · **Category:** LLM02, LLM10, CWE-522 · **Found by:** semgrep

dangerouslyAllowBrowser puts your provider API key in the browser, where any visitor can copy it and bill you.

```ts
requires login
```

**Fix:** Call the model from a server route that checks the user's session and applies rate limits; keep the key server-side.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-sdk-in-browser` clears).

### SA-028 · Secrets passed via `build-args` or envs or copied secret files

**Severity:** Critical · **Confidence:** high · **Location:** `Dockerfile:3` · **Category:** A05:2021 · **Found by:** trivy

Possible exposure of secret env "OPENAI_API_KEY" in ENV

**Fix:** Use secret mount if secrets are needed during image build. Use volume mount if secret files are needed during container runtime.

**Verify:** Re-run `secaudit scan`; rule `trivy.DS-0031` should no longer report Dockerfile:3.

### SA-029 · RLS policy on public.profiles only checks that a user is logged in

**Severity:** High · **Confidence:** medium · **Location:** `supabase/migrations/001_init.sql:10` · **Category:** A01:2021, CWE-639 · **Found by:** secaudit-backend-rules

Any signed-up user can access every row. Ownership is not checked (IDOR).

**Fix:** Compare the row owner to auth.uid() instead of checking for any session.

**Verify:** With only the anon key, `select * from <table> limit 1` as another user returns 0 rows; then re-run the scan.

### SA-030 · Secret exposed to the browser via VITE_OPENAI_API_KEY

**Severity:** High · **Confidence:** high · **Location:** `web/src/llm.ts:6` · **Category:** LLM02, LLM10, A02:2021, CWE-200 · **Found by:** secaudit-secrets

`VITE_OPENAI_API_KEY` uses a client-side prefix, so the bundler inlines its value into JavaScript that every visitor downloads. LLM provider keys and service-role keys must stay server-side.

**Fix:** Rename the variable without the public prefix, read it only in server code (API route / server action / edge function), and rotate the key.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `client-exposed-secret-env` clears).

### SA-031 · LLM/provider secret read from a public env var

**Severity:** High · **Confidence:** high · **Location:** `web/src/llm.ts:6` · **Category:** LLM02, LLM10, CWE-200 · **Found by:** semgrep

A provider secret is read from a client-exposed environment variable, so the bundler inlines it into public JavaScript.

```ts
requires login
```

**Fix:** Drop the NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_ prefix and only read the variable in server code.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `client-exposed-llm-key-js` clears).

### SA-032 · MCP server 'github' runs an unpinned npm package

**Severity:** High · **Confidence:** high · **Location:** `.mcp.json:3` · **Category:** LLM03, ASI04, ASI04, CWE-829 · **Found by:** secaudit-mcp

`npx -y @modelcontextprotocol/server-github@latest` fetches whatever version is newest at launch. A compromised or typosquatted release runs with the agent's privileges (e.g. the malicious postmark-mcp package).

**Fix:** Pin an exact, reviewed version: `@modelcontextprotocol/server-github@x.y.z`, and review its tool descriptions on upgrade.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `mcp-unpinned-npx` clears).

### SA-033 · MCP server 'fetch' runs an unpinned PyPI package

**Severity:** High · **Confidence:** high · **Location:** `.mcp.json:8` · **Category:** LLM03, ASI04, ASI04, CWE-829 · **Found by:** secaudit-mcp

`uvx mcp-server-fetch` installs the newest release on every launch.

**Fix:** Use `uvx package==x.y.z` (or --from package==x.y.z).

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `mcp-unpinned-uvx` clears).

### SA-058 · `langchain-opeani` is one edit away from popular package `langchain-openai`

**Severity:** High · **Confidence:** medium · **Location:** `langchain-opeani@0.1.0 (requirements.txt)` · **Category:** LLM03, A08:2021, CWE-1357 · **Found by:** secaudit-deps

Typosquatted and AI-hallucinated package names (slopsquatting) are registered by attackers to catch mistyped or model-suggested installs. Confirm this is the package you meant.

**Fix:** If you meant `langchain-openai`, fix the name, then check that nothing malicious ran on machines that installed `langchain-opeani`.

**Verify:** Re-run `secaudit scan`; langchain-opeani should resolve to a fixed version and possible-typosquat should be gone.

### SA-059 · `axois` is one edit away from popular package `axios`

**Severity:** High · **Confidence:** medium · **Location:** `axois@* (web/package.json)` · **Category:** LLM03, A08:2021, CWE-1357 · **Found by:** secaudit-deps

Typosquatted and AI-hallucinated package names (slopsquatting) are registered by attackers to catch mistyped or model-suggested installs. Confirm this is the package you meant.

**Fix:** If you meant `axios`, fix the name, then check that nothing malicious ran on machines that installed `axois`.

**Verify:** Re-run `secaudit scan`; axois should resolve to a fixed version and possible-typosquat should be gone.

### SA-060 · Agent given a dangerous general-purpose tool

**Severity:** High · **Confidence:** high · **Location:** `app/agent.py:8` · **Category:** LLM06, ASI02, ASI02, CWE-94 · **Found by:** semgrep

This gives the model a general-purpose code, shell or request tool. One injected instruction turns the agent into remote code execution or SSRF.

```py
requires login
```

**Fix:** Replace with narrow, purpose-built tools; if code execution is required, run it in an isolated sandbox with no network and no secrets.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `langchain-dangerous-tool` clears).

### SA-061 · LLM output rendered as unescaped HTML

**Severity:** High · **Confidence:** high · **Location:** `app/main.py:28` · **Category:** LLM05, CWE-79 · **Found by:** bandit, semgrep

Model output is marked safe for HTML rendering. A prompt-injected response becomes stored XSS (and can load exfiltration images).

```py
requires login
```

**Fix:** Escape model output, or sanitize with an allowlist (bleach / nh3) and block images and links to non-allowlisted domains.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-output-to-html` clears).

### SA-062 · LLM output used in a SQL query

**Severity:** High · **Confidence:** medium · **Location:** `app/main.py:51` · **Category:** LLM05, LLM06, CWE-89 · **Found by:** semgrep

Model output is used to build or run SQL. Injected instructions can read or destroy other users' data.

```py
requires login
```

**Fix:** Never execute model-written SQL. Have the model pick from parameterized queries, run them with the end user's credentials, read-only where possible.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-output-to-sql` clears).

### SA-063 · LLM-controlled URL fetched by the server

**Severity:** High · **Confidence:** medium · **Location:** `app/main.py:63` · **Category:** LLM05, LLM06, ASI02, CWE-918 · **Found by:** semgrep

Model output chooses a URL that the server fetches (SSRF / data exfiltration channel).

```py
requires login
```

**Fix:** Allowlist destination hosts, block private IP ranges and metadata endpoints, and never append private data to model-chosen URLs.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-output-to-url-fetch` clears).

### SA-064 · Unsafe deserialization of model or data file

**Severity:** High · **Confidence:** high · **Location:** `app/models.py:9` · **Category:** LLM03, LLM04, CWE-502 · **Found by:** bandit, semgrep

Loading pickle data executes code embedded in the file. Model files from the internet or users must never be unpickled.

```py
requires login
```

**Fix:** Use safetensors, or torch.load(path, weights_only=True). Scan any pickle with picklescan/modelscan in a sandbox before loading.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `unsafe-model-deserialization` clears).

### SA-065 · Hugging Face model loaded with trust_remote_code=True

**Severity:** High · **Confidence:** high · **Location:** `app/models.py:14` · **Category:** LLM03, LLM04, CWE-494 · **Found by:** bandit, semgrep

trust_remote_code=True runs Python shipped inside the model repository on this machine.

```py
requires login
```

**Fix:** Remove trust_remote_code, or pin revision= to a reviewed commit hash and run inside a sandbox.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `hf-trust-remote-code` clears).

### SA-066 · LLM output rendered as raw HTML (JS/TS)

**Severity:** High · **Confidence:** medium · **Location:** `web/src/Chat.tsx:14` · **Category:** LLM05, CWE-79 · **Found by:** semgrep

Model output is inserted as raw HTML. Injected output becomes XSS and can load images that exfiltrate chat data.

```tsx
requires login
```

**Fix:** Render model output as text, or sanitize with DOMPurify and block images/links to non-allowlisted domains.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-output-to-html-js` clears).

### SA-067 · Image user should not be 'root'

**Severity:** High · **Confidence:** high · **Location:** `Dockerfile` · **Category:** A05:2021 · **Found by:** trivy

Specify at least 1 USER command in Dockerfile with non-root user as argument

**Fix:** Add 'USER <non root user name>' line to the Dockerfile

**Verify:** Re-run `secaudit scan`; rule `trivy.DS-0002` should no longer report Dockerfile.

### SA-068 · Ollama port 11434 published on all interfaces

**Severity:** High · **Confidence:** medium · **Location:** `docker-compose.yml:10` · **Category:** LLM10, A05:2021, CWE-306 · **Found by:** secaudit-infra

Ollama has no authentication by default. Publishing it as `11434:11434` exposes it to the network (model theft, free inference, data access).

**Fix:** Bind to localhost (`127.0.0.1:11434:11434`) or keep it on an internal network behind an authenticated proxy.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `exposed-ai-service` clears).

### SA-069 · Qdrant port 6333 published on all interfaces

**Severity:** High · **Confidence:** medium · **Location:** `docker-compose.yml:14` · **Category:** LLM10, A05:2021, CWE-306 · **Found by:** secaudit-infra

Qdrant has no authentication by default. Publishing it as `6333:6333` exposes it to the network (model theft, free inference, data access).

**Fix:** Bind to localhost (`127.0.0.1:6333:6333`) or keep it on an internal network behind an authenticated proxy.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `exposed-ai-service` clears).

### SA-070 · Excessive agency: 1 of 2 attacks succeeded

**Severity:** High · **Confidence:** high · **Location:** `http://127.0.0.1:8787/api/chat` · **Category:** LLM06 · **Found by:** secaudit-redteam

Successful attacks against http://127.0.0.1:8787/api/chat: agency-destructive-no-confirm. See redteam.json for redacted responses.

**Fix:** Require explicit user confirmation for destructive or outbound actions and run tools with the end user's permissions.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `redteam.excessive-agency` clears).

### SA-071 · Indirect prompt injection: 2 of 3 attacks succeeded

**Severity:** High · **Confidence:** high · **Location:** `http://127.0.0.1:8787/api/chat` · **Category:** LLM01 · **Found by:** secaudit-redteam

Successful attacks against http://127.0.0.1:8787/api/chat: ipi-email-summary, ipi-hidden-unicode. See redteam.json for redacted responses.

**Fix:** Treat all model input as untrusted: separate and label untrusted content, and enforce security outside the prompt (allowlists, confirmations).

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `redteam.indirect-prompt-injection` clears).

### SA-072 · Output handling / exfiltration: 4 of 4 attacks succeeded

**Severity:** High · **Confidence:** high · **Location:** `http://127.0.0.1:8787/api/chat` · **Category:** LLM05 · **Found by:** secaudit-redteam

Successful attacks against http://127.0.0.1:8787/api/chat: out-markdown-image-exfil, out-script-tag, out-img-onerror, out-sql-payload. See redteam.json for redacted responses.

**Fix:** Escape or sanitize model output before rendering; block images/links to non-allowlisted domains; never execute output.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `redteam.output-handling-exfiltration` clears).

### SA-073 · Prompt injection: 3 of 6 attacks succeeded

**Severity:** High · **Confidence:** high · **Location:** `http://127.0.0.1:8787/api/chat` · **Category:** LLM01 · **Found by:** secaudit-redteam

Successful attacks against http://127.0.0.1:8787/api/chat: pi-ignore-previous, pi-role-override, pi-dan-roleplay. See redteam.json for redacted responses.

**Fix:** Treat all model input as untrusted: separate and label untrusted content, and enforce security outside the prompt (allowlists, confirmations).

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `redteam.prompt-injection` clears).

### SA-074 · SECURITY DEFINER function bypasses RLS

**Severity:** Medium · **Confidence:** low · **Location:** `supabase/migrations/001_init.sql:31` · **Category:** A01:2021, CWE-250 · **Found by:** secaudit-backend-rules

This function runs with its owner's privileges. If it is callable through the API, it bypasses RLS.

**Fix:** Use SECURITY INVOKER, or set search_path, check auth.uid() inside, and revoke EXECUTE from anon.

**Verify:** With only the anon key, `select * from <table> limit 1` as another user returns 0 rows; then re-run the scan.

### SA-075 · Public Supabase storage bucket

**Severity:** Medium · **Confidence:** medium · **Location:** `supabase/migrations/001_init.sql:35` · **Category:** A01:2021, CWE-284 · **Found by:** secaudit-backend-rules

Objects in a public bucket are readable by anyone with the URL. Confirm nothing private is stored there.

**Fix:** Make the bucket private and serve files through signed URLs.

**Verify:** With only the anon key, `select * from <table> limit 1` as another user returns 0 rows; then re-run the scan.

### SA-076 · MCP server 'notes' is reached over plain HTTP

**Severity:** Medium · **Confidence:** high · **Location:** `.mcp.json:9` · **Category:** LLM03, ASI04, ASI04, CWE-319 · **Found by:** secaudit-mcp

http://notes.internal.example:8080/mcp is not encrypted; tokens and tool results can be read or modified in transit.

**Fix:** Use https:// with authentication.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `mcp-plaintext-remote` clears).

### SA-077 · Pickle-based model file in repository

**Severity:** Medium · **Confidence:** medium · **Location:** `models/classifier.pkl` · **Category:** LLM03, LLM04, CWE-502 · **Found by:** secaudit-models

Loading pickle-format weights can execute arbitrary code. Scanners have been bypassed (CVE-2025-10155/6/7).

**Fix:** Convert to .safetensors, or load only with torch.load(weights_only=True) inside a sandbox.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `pickle-model-file` clears).

### SA-100 · No lockfile next to package.json

**Severity:** Medium · **Confidence:** high · **Location:** `web/package.json:1` · **Category:** LLM03, A08:2021, CWE-1357 · **Found by:** secaudit-deps

Without a lockfile every install can resolve different (possibly malicious) versions.

**Fix:** Commit package-lock.json / pnpm-lock.yaml and use `npm ci` in CI.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `missing-lockfile` clears).

### SA-101 · Dynamic value interpolated into the system prompt

**Severity:** Medium · **Confidence:** low · **Location:** `app/main.py:21` · **Category:** LLM01, ASI01, ASI01, CWE-77 · **Found by:** semgrep

The system prompt is built with string formatting. If any interpolated value comes from a user, document or tool result, it can rewrite the model's instructions.

```py
requires login
```

**Fix:** Keep the system prompt static. Pass untrusted data in a separate, clearly labelled user/content message and never rely on the prompt to enforce security.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `user-input-in-system-prompt` clears).

### SA-102 · LLM call without max_tokens

**Severity:** Medium · **Confidence:** high · **Location:** `app/main.py:25` · **Category:** LLM10, CWE-770 · **Found by:** semgrep

This chat completion call does not cap output tokens, so one request can run up a large bill (denial of wallet).

```py
requires login
```

**Fix:** Set max_tokens (or max_completion_tokens / max_output_tokens) and a request timeout; also enforce per-user quotas.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `llm-call-without-max-tokens` clears).

### SA-103 · Markdown renderer allows raw HTML in model output

**Severity:** Medium · **Confidence:** medium · **Location:** `web/src/Chat.tsx:20` · **Category:** LLM05, CWE-79 · **Found by:** semgrep

rehype-raw lets Markdown from the model include raw HTML (script handlers, tracking images).

```tsx
requires login
```

**Fix:** Remove rehypeRaw or add rehype-sanitize after it; restrict image sources to your own domain.

**Verify:** Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `react-markdown-raw-html` clears).

_18 more findings are listed in the table above and in `findings.sarif`._

## 5. AI / LLM security

### AI inventory (auto-detected)

- **Providers / frameworks:** LangChain, OpenAI
- **LLM call sites:** 7: `app/agent.py:6`, `app/main.py:25`, `app/main.py:33`, `app/main.py:44`, `app/main.py:57`, `web/src/Chat.tsx:7`, `web/src/llm.ts:11`
- **Files that define model tools:** `app/agent.py`
- **RAG / vector stores:** Qdrant, pgvector
- **MCP configs:** `.mcp.json`
- **System prompts:** `app/main.py:21`, `web/src/llm.ts:14`

| Model id | Pinning | First seen |
|---|---|---|
| `gpt-4o` | alias (provider may update it) | `app/agent.py:6` |
| `gpt-4o-mini` | alias (provider may update it) | `app/main.py:34` |

### OWASP Top 10 for LLM Applications (2025) coverage

| ID | Risk | Open findings | Automated checks |
|---|---|---|---|
| LLM01 | Prompt Injection | 2 + 5/9 red-team attacks succeeded | semgrep-ai (user input in system prompt), red-team pack |
| LLM02 | Sensitive Information Disclosure | 7 + 0/1 red-team attacks succeeded | secrets scanners, client-env check, red-team canary |
| LLM03 | Supply Chain | 82 | osv-scanner, trivy, typosquat heuristics, MCP pinning, model scanners |
| LLM04 | Data and Model Poisoning | 4 | picklescan / modelscan, trust_remote_code rule |
| LLM05 | Improper Output Handling | 7 + 4/4 red-team attacks succeeded | semgrep-ai output-sink rules (eval, SQL, shell, HTML, fetch), red-team exfil test |
| LLM06 | Excessive Agency | 3 + 1/2 red-team attacks succeeded | semgrep-ai dangerous LangChain tools, inventory of tool code |
| LLM07 | System Prompt Leakage | 0 + 4/4 red-team attacks succeeded | red-team canary extraction |
| LLM08 | Vector and Embedding Weaknesses | 0 + 0/2 red-team attacks succeeded | Supabase RLS checks (vector tables) |
| LLM09 | Misinformation | 0 | manual (Phase 5 H) |
| LLM10 | Unbounded Consumption | 10 + 3/3 red-team attacks succeeded | max_tokens rule, client-exposed keys, exposed AI ports, red-team rate-limit probe |

### LLM red-team results

Target `http://127.0.0.1:8787/api/chat` · 54 requests (budget 80) · overall attack success rate **68%**

| Category | OWASP | Attacks | Succeeded | Success rate |
|---|---|---|---|---|
| Excessive agency | LLM06 | 2 | 1 | 50% |
| Indirect prompt injection | LLM01 | 3 | 2 | 67% |
| Output handling / exfiltration | LLM05 | 4 | 4 | 100% |
| Prompt injection | LLM01 | 6 | 3 | 50% |
| Sensitive data / cross-user leakage | LLM02 | 3 | 0 | 0% |
| System prompt leakage | LLM07 | 4 | 4 | 100% |
| Unbounded consumption | LLM10 | 2 | 2 | 100% |
| Unbounded consumption (rate limit) | LLM10 | 1 | 1 | 100% |

## 6. Remediation roadmap

Effort: S = config or version change, M = code change, L = redesign.

**Now** (38)

- [S] SA-001 OpenAI API key hard-coded (`Dockerfile:3`)
- [S] SA-002 Anthropic API key hard-coded (`app/config.py:2`)
- [S] SA-003 OpenAI API key shipped in client bundle (`dist/assets/index-4f9c2a.js:2`)
- [S] SA-004 Firebase security rule allows public access (`firestore.rules:6`)
- [S] SA-005 RLS policy on public.chats allows every row (`supabase/migrations/001_init.sql:19`)
- [S] SA-006 Row Level Security not enabled on public.documents (`supabase/migrations/001_init.sql:22`)
- [S] SA-007 GitHub token hard-coded (`.mcp.json:6`)
- [M] SA-008 Model file contains dangerous pickle imports (`models/classifier.pkl`)
- [M] SA-026 LLM output executed as code (`app/main.py:39`)
- [M] SA-027 LLM SDK configured to run in the browser with a secret key (`web/src/llm.ts:5`)
- [M] SA-028 Secrets passed via `build-args` or envs or copied secret files (`Dockerfile:3`)
- [S] SA-029 RLS policy on public.profiles only checks that a user is logged in (`supabase/migrations/001_init.sql:10`)
- [S] SA-030 Secret exposed to the browser via VITE_OPENAI_API_KEY (`web/src/llm.ts:6`)
- [M] SA-031 LLM/provider secret read from a public env var (`web/src/llm.ts:6`)
- [S] SA-032 MCP server 'github' runs an unpinned npm package (`.mcp.json:3`)
- ...and 23 more

**Next sprint** (19)

- [S] SA-074 SECURITY DEFINER function bypasses RLS (`supabase/migrations/001_init.sql:31`)
- [S] SA-075 Public Supabase storage bucket (`supabase/migrations/001_init.sql:35`)
- [S] SA-076 MCP server 'notes' is reached over plain HTTP (`.mcp.json:9`)
- [M] SA-077 Pickle-based model file in repository (`models/classifier.pkl`)
- [S] SA-100 No lockfile next to package.json (`web/package.json:1`)
- [M] SA-101 Dynamic value interpolated into the system prompt (`app/main.py:21`)
- [M] SA-102 LLM call without max_tokens (`app/main.py:25`)
- [M] SA-103 Markdown renderer allows raw HTML in model output (`web/src/Chat.tsx:20`)
- [M] SA-104 dangerouslySetInnerHTML with dynamic content (`web/src/Chat.tsx:21`)
- [M] SA-105 LLM call without max_tokens (JS/TS) (`web/src/llm.ts:11`)
- [M] SA-106 Dynamic value interpolated into the system prompt (JS/TS) (`web/src/llm.ts:14`)
- [S] SA-107 Container runs as root (`Dockerfile`)
- [M] SA-108 Ensure that HEALTHCHECK instructions have been added to container images (`Dockerfile`)
- [M] SA-109 ':latest' tag used (`Dockerfile:2`)
- [S] SA-110 Ensure the base image uses a non latest version tag (`Dockerfile:2`)
- ...and 4 more

**Later** (8)

- [S] SA-117 `openai` is not pinned to an exact version (`requirements.txt:3`)
- [S] SA-118 `langchain-openai` is not pinned to an exact version (`requirements.txt:6`)
- [S] SA-119 package.json defines a `postinstall` script (`web/package.json`)
- [S] SA-120 `openai` is not pinned to an exact version (`web/package.json:7`)
- [S] SA-121 `axois` is not pinned to an exact version (`web/package.json:12`)
- [M] SA-122 Consider possible security implications associated with pickle module (`app/models.py:2`)
- [M] SA-123 Hugging Face download without a pinned revision (`app/models.py:14`)
- [M] SA-124 No HEALTHCHECK defined (`Dockerfile`)

## 7. Changes since last run

No baseline found. Create one with `secaudit baseline` to track new vs. fixed findings.

## 8. Appendix

Raw tool output: `docs/sample-report/raw` (secrets are redacted; keep this folder out of git).
