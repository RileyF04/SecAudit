# vulnerable-ai-app (INTENTIONALLY VULNERABLE)

> **Do not deploy, install or run this app's dependencies.** Every file here contains deliberate security bugs so SecAudit has something realistic to find. All keys are fake. `requirements.txt` and `web/package.json` include typosquat-style names on purpose: never `pip install` or `npm install` them.

It models a typical AI-built "chat with your docs" app: a FastAPI backend calling an LLM with tools and RAG, a React front end, Supabase for data, an MCP config for the developer's editor, and a Docker Compose file with a local Ollama and Qdrant.

| Planted bug | File | Expected detector |
|---|---|---|
| LLM output passed to `eval` (calculator "tool") | `app/main.py` | semgrep-ai `llm-output-to-code-exec` |
| LLM-written SQL executed | `app/main.py` | semgrep-ai `llm-output-to-sql` |
| Model-chosen URL fetched by the server | `app/main.py` | semgrep-ai `llm-output-to-url-fetch` |
| Model output rendered with `Markup` | `app/main.py` | semgrep-ai `llm-output-to-html` |
| User name interpolated into system prompt | `app/main.py` | semgrep-ai `user-input-in-system-prompt` |
| No `max_tokens` (denial of wallet) | `app/main.py` | semgrep-ai `llm-call-without-max-tokens` |
| `trust_remote_code=True`, unpinned HF download, `pickle.load` | `app/models.py` | semgrep-ai, bandit |
| `PythonREPLTool` agent | `app/agent.py` | semgrep-ai `langchain-dangerous-tool` |
| Hard-coded (fake) Anthropic key | `app/config.py` | secaudit-secrets, gitleaks |
| OpenAI SDK in the browser with `VITE_` key | `web/src/llm.ts` | semgrep-ai, secaudit-secrets |
| Model output into `innerHTML` / `dangerouslySetInnerHTML` / `rehypeRaw` | `web/src/Chat.tsx` | semgrep-ai |
| Key inlined into the built bundle | `dist/assets/index-4f9c2a.js` | secaudit-secrets (bundle scan) |
| Committed `.env` | `.env` | secaudit-secrets |
| Table without RLS, `using (true)` policy, SECURITY DEFINER, public bucket | `supabase/migrations/001_init.sql` | secaudit-backend-rules |
| Firestore `allow read, write: if true` | `firestore.rules` | secaudit-backend-rules |
| MCP servers via `npx -y ...@latest` / bare `uvx`, inline token | `.mcp.json` | secaudit-mcp |
| Old vulnerable `langchain`, `transformers`, `jinja2`; typosquat name | `requirements.txt` | osv-scanner, trivy, secaudit-deps |
| No lockfile, `latest` versions, typosquat name | `web/package.json` | secaudit-deps |
| Pickle model that would run a command on load | `models/classifier.pkl` | picklescan, secaudit-models |
| Root container, `:latest` base, secret in `ENV` | `Dockerfile` | secaudit-infra, trivy, checkov |
| Ollama and Qdrant published on 0.0.0.0 | `docker-compose.yml` | secaudit-infra |

`mock_llm_server.py` is a deterministic, deliberately gullible fake LLM endpoint (no real model, no API key, binds to 127.0.0.1 only). It exists so the red-team pack can be demonstrated for free: `make demo-redteam`.
