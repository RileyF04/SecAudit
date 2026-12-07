"""Built-in, dependency-free checks for the AI-app failure modes stock scanners miss.

Phase 1: client-exposed LLM keys, keys in built bundles, committed .env files, Supabase RLS, Firebase rules.
Phase 2: MCP server pinning, slopsquatting heuristics, unpinned deps, pickle-format model files.
Phase 6: exposed AI infrastructure (Ollama, vector DBs, Jupyter) and container basics.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..context import ScanContext
from ..models import Finding, Severity
from .base import Scanner, redact

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# ---------------------------------------------------------------------------
# Phase 1: secrets and configuration
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("anthropic-api-key", "Anthropic API key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,}")),
    ("openai-api-key", "OpenAI API key", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{40,}\b")),
    ("google-api-key", "Google / Gemini API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("openrouter-api-key", "OpenRouter API key", re.compile(r"\bsk-or-v1-[0-9a-f]{40,}\b")),
    ("groq-api-key", "Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("huggingface-token", "Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("github-token", "GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{30,}\b")),
    ("aws-access-key", "AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("stripe-secret-key", "Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{20,}\b")),
    ("private-key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.(eyJ[A-Za-z0-9_\-]{10,})\.[A-Za-z0-9_\-]{10,}")
CLIENT_PREFIX = r"(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|PUBLIC_|GATSBY_|VUE_APP_)"
SENSITIVE_NAME = r"[A-Z0-9_]*(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|COHERE|OPENROUTER|REPLICATE|HUGGINGFACE|HF_TOKEN|PINECONE|SERVICE_ROLE|SECRET|PRIVATE|STRIPE_SECRET|ADMIN)[A-Z0-9_]*"
CLIENT_ENV = re.compile(rf"\b({CLIENT_PREFIX}{SENSITIVE_NAME})\b")
BUILD_DIRS = ("dist", "build", ".next/static", "out", ".output/public", "public/build", "www", "android/app/src/main/assets",
              "ios/main.jsbundle")
TEXT_EXT = ("*.js", "*.mjs", "*.cjs", "*.jsx", "*.ts", "*.tsx", "*.py", "*.json", "*.yml", "*.yaml", "*.toml", "*.env",
            ".env*", "*.html", "*.vue", "*.svelte", "*.go", "*.rb", "*.php", "*.java", "*.kt", "*.swift", "*.sh",
            "*.cfg", "*.ini", "*.conf", "*.txt", "*.md", "*.sql", "*.tf", "Dockerfile", "*.xml", "*.plist")


def _jwt_role(token_payload: str) -> str | None:
    import base64
    try:
        pad = token_payload + "=" * (-len(token_payload) % 4)
        return json.loads(base64.urlsafe_b64decode(pad)).get("role")
    except Exception:
        return None


def _is_placeholder(value: str) -> bool:
    v = value.lower()
    return any(m in v for m in ("xxxx", "your", "example", "placeholder", "changeme", "<", "${", "dummy")) or len(set(value)) < 6


class ClientSecrets(Scanner):
    name = "secaudit-secrets"
    phase = 1
    patterns = TEXT_EXT
    description = "LLM keys in code, client-exposed env vars, built bundles, committed .env, service_role JWTs."

    def run(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for rel in self.targets(ctx):
            text = ctx.read_text(rel)
            if text is None:
                continue
            name = rel.rsplit("/", 1)[-1]
            is_env = name == ".env" or name.startswith(".env.")
            is_example = any(t in name for t in ("example", "sample", "template", "dist"))
            if is_env and not is_example:
                out.append(Finding(
                    rule_id="committed-env-file", title="Environment file committed to the repository",
                    severity=Severity.MEDIUM, tool=self.name, phase=1, kind="config", path=rel, line=1,
                    message=f"{rel} is in version control. .env files usually hold real credentials.",
                    cwe=["CWE-538"], owasp=["A05:2021"], confidence="high",
                    fix="git rm --cached the file, add it to .gitignore, commit a .env.example with placeholders, rotate any real values.",
                    extra={"line_text": "env-file"},
                ))
            in_bundle = any(rel == d or rel.startswith(d + "/") or f"/{d}/" in f"/{rel}" for d in BUILD_DIRS)
            for i, line in enumerate(text.splitlines(), 1):
                if len(line) > 20000:
                    line = line[:20000]
                out += self._secrets_in_line(ctx, rel, i, line, bundle=in_bundle)
                m = CLIENT_ENV.search(line)
                if m and not re.search(r"ANON|PUBLISHABLE|PUBLIC_KEY\b", m.group(1)):
                    out.append(Finding(
                        rule_id="client-exposed-secret-env", title=f"Secret exposed to the browser via {m.group(1)}",
                        severity=Severity.HIGH, tool=self.name, phase=1, kind="config", path=rel, line=i,
                        message=(f"`{m.group(1)}` uses a client-side prefix, so the bundler inlines its value into JavaScript "
                                 "that every visitor downloads. LLM provider keys and service-role keys must stay server-side."),
                        cwe=["CWE-200", "CWE-522"], owasp=["A02:2021", "LLM02", "LLM10"], confidence="high",
                        fix="Rename the variable without the public prefix, read it only in server code (API route / server action / edge function), and rotate the key.",
                        dedupe_key="client-exposed-secret", extra={"line_text": line.strip()[:300]},
                    ))
        out += self._scan_bundles(ctx)
        return out

    def _secrets_in_line(self, ctx, rel, i, line, bundle: bool) -> list[Finding]:
        found = []
        for rid, label, rx in SECRET_PATTERNS:
            for m in rx.finditer(line):
                value = m.group(0)
                if _is_placeholder(value):
                    continue
                found.append(self._secret_finding(rel, i, line, rid, label, value, bundle))
        for m in JWT.finditer(line):
            role = _jwt_role(m.group(1))
            if role == "service_role":
                found.append(self._secret_finding(rel, i, line, "supabase-service-role-jwt", "Supabase service_role key", m.group(0), bundle))
        return found

    def _secret_finding(self, rel, i, line, rid, label, value, bundle) -> Finding:
        sev = Severity.CRITICAL
        where = "the built client bundle" if bundle else rel
        return Finding(
            rule_id=f"secret.{rid}", title=f"{label} {'shipped in client bundle' if bundle else 'hard-coded'}",
            severity=sev, tool=self.name, phase=1, kind="secret", path=rel, line=i,
            message=f"{label} found in {where}: {redact(value)}. Treat it as compromised.",
            cwe=["CWE-798"], owasp=["A07:2021", "LLM02"] + (["LLM10"] if "api-key" in rid else []), confidence="high",
            fix="Rotate the key at the provider now, move it to server-only configuration, and purge it from git history.",
            dedupe_key="secret", extra={"line_text": line.strip()[:300], "bundle": bundle},
        )

    def _scan_bundles(self, ctx: ScanContext) -> list[Finding]:
        """Build output is usually git-ignored, so walk it explicitly."""
        out = []
        tracked = set(ctx.all_files())
        for d in BUILD_DIRS:
            base = ctx.root / d
            if not base.exists():
                continue
            files = [base] if base.is_file() else [p for p in base.rglob("*") if p.is_file() and p.suffix in (".js", ".mjs", ".map", ".html", ".json", ".bundle", "")]
            for p in files[:5000]:
                rel = str(p.relative_to(ctx.root))
                if rel in tracked:
                    continue  # already scanned as a tracked file
                text = ctx.read_text(rel)
                if text is None:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    out += self._secrets_in_line(ctx, rel, i, line[:20000], bundle=True)
        return out


# ---------------------------------------------------------------------------
TABLE_RX = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)", re.I)
RLS_RX = re.compile(r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)\s+enable\s+row\s+level\s+security", re.I)
POLICY_RX = re.compile(r"create\s+policy\s+\"?([^\"\n]+?)\"?\s+on\s+((?:\"?\w+\"?\.)?\"?\w+\"?)(.*?);", re.I | re.S)
DEFINER_RX = re.compile(r"security\s+definer", re.I)
BUCKET_RX = re.compile(r"insert\s+into\s+storage\.buckets.*?values\s*\((.*?)\)", re.I | re.S)


def _tname(raw: str) -> str:
    t = raw.replace('"', "").lower()
    return t if "." in t else f"public.{t}"


class SupabaseFirebase(Scanner):
    name = "secaudit-backend-rules"
    phase = 1
    patterns = ("*.sql", "firestore.rules", "storage.rules", "database.rules.json", "*.rules")
    diff_mode = "manifest"   # RLS can be enabled in a different migration than the table
    description = "Supabase RLS coverage and permissive policies; Firebase rules open to everyone."

    def targets(self, ctx):
        return ctx.files(self.patterns, scope=False)

    def run(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        tables: dict[str, tuple[str, int]] = {}
        rls: set[str] = set()
        for rel in self.targets(ctx):
            text = ctx.read_text(rel) or ""
            if rel.endswith(".sql"):
                # strip line comments so commented-out statements don't count
                text_nc = re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), text)
                for m in TABLE_RX.finditer(text_nc):
                    t = _tname(m.group(1))
                    if t.split(".")[0] in ("public",):
                        tables.setdefault(t, (rel, text_nc.count("\n", 0, m.start()) + 1))
                rls.update(_tname(m.group(1)) for m in RLS_RX.finditer(text_nc))
                for m in POLICY_RX.finditer(text_nc):
                    body = re.sub(r"\s+", " ", m.group(3)).lower()
                    line = text_nc.count("\n", 0, m.start()) + 1
                    if re.search(r"(using|with check)\s*\(\s*true\s*\)", body):
                        writes = re.search(r"for\s+(all|insert|update|delete)", body)
                        out.append(Finding(
                            rule_id="supabase-policy-allows-all", title=f"RLS policy on {_tname(m.group(2))} allows every row",
                            severity=Severity.CRITICAL if writes or " to anon" in body or " to public" in body else Severity.HIGH,
                            tool=self.name, phase=1, kind="config", path=rel, line=line,
                            message=f"Policy \"{m.group(1).strip()}\" uses `true` as its condition, so RLS is effectively off for the roles it targets.",
                            cwe=["CWE-284", "CWE-639"], owasp=["A01:2021"], confidence="high",
                            fix="Scope the policy to the owner: `using (auth.uid() = user_id)` and `with check (auth.uid() = user_id)`.",
                            extra={"line_text": m.group(0).splitlines()[0][:300]},
                        ))
                    elif "auth.role() = 'authenticated'" in body or "auth.uid() is not null" in body:
                        out.append(Finding(
                            rule_id="supabase-policy-any-logged-in-user", title=f"RLS policy on {_tname(m.group(2))} only checks that a user is logged in",
                            severity=Severity.HIGH, tool=self.name, phase=1, kind="config", path=rel, line=line,
                            message="Any signed-up user can access every row. Ownership is not checked (IDOR).",
                            cwe=["CWE-639"], owasp=["A01:2021"], confidence="medium",
                            fix="Compare the row owner to auth.uid() instead of checking for any session.",
                            extra={"line_text": m.group(0).splitlines()[0][:300]},
                        ))
                for m in DEFINER_RX.finditer(text_nc):
                    line = text_nc.count("\n", 0, m.start()) + 1
                    out.append(Finding(
                        rule_id="supabase-security-definer", title="SECURITY DEFINER function bypasses RLS",
                        severity=Severity.MEDIUM, tool=self.name, phase=1, kind="config", path=rel, line=line,
                        message="This function runs with its owner's privileges. If it is callable through the API, it bypasses RLS.",
                        cwe=["CWE-250"], owasp=["A01:2021"], confidence="low",
                        fix="Use SECURITY INVOKER, or set search_path, check auth.uid() inside, and revoke EXECUTE from anon.",
                        extra={"line_text": (text_nc.splitlines()[line - 1] if line <= len(text_nc.splitlines()) else "").strip()},
                    ))
                for m in BUCKET_RX.finditer(text_nc):
                    if re.search(r"\btrue\b", m.group(1), re.I):
                        line = text_nc.count("\n", 0, m.start()) + 1
                        out.append(Finding(
                            rule_id="supabase-public-bucket", title="Public Supabase storage bucket",
                            severity=Severity.MEDIUM, tool=self.name, phase=1, kind="config", path=rel, line=line,
                            message="Objects in a public bucket are readable by anyone with the URL. Confirm nothing private is stored there.",
                            cwe=["CWE-284"], owasp=["A01:2021"], confidence="medium",
                            fix="Make the bucket private and serve files through signed URLs.",
                            extra={"line_text": "public-bucket"},
                        ))
            else:
                out += self._firebase(rel, text)
        for t, (rel, line) in sorted(tables.items()):
            if t not in rls:
                out.append(Finding(
                    rule_id="supabase-rls-disabled", title=f"Row Level Security not enabled on {t}",
                    severity=Severity.CRITICAL, tool=self.name, phase=1, kind="config", path=rel, line=line,
                    message=(f"{t} is in an API-exposed schema and no migration enables RLS on it. Anyone holding the public anon key "
                             "can read and write every row (the CVE-2025-48757 pattern in AI-built apps)."),
                    cwe=["CWE-284", "CWE-862"], owasp=["A01:2021"], confidence="medium",
                    fix=f"alter table {t} enable row level security; then add owner-scoped policies.",
                    extra={"line_text": f"create table {t}"},
                ))
        return out

    def _firebase(self, rel: str, text: str) -> list[Finding]:
        out = []
        for i, line in enumerate(text.splitlines(), 1):
            l = line.strip()
            if re.search(r"allow\s+[\w ,]*:\s*if\s+true\s*;", l) or re.search(r'"\.(read|write)"\s*:\s*true', l):
                out.append(Finding(
                    rule_id="firebase-rules-open", title="Firebase security rule allows public access",
                    severity=Severity.CRITICAL, tool=self.name, phase=1, kind="config", path=rel, line=i,
                    message="This rule grants access to everyone, including unauthenticated users.",
                    cwe=["CWE-284"], owasp=["A01:2021"], confidence="high",
                    fix="Require request.auth != null AND request.auth.uid == resource.data.ownerId (or the path's userId).",
                    extra={"line_text": l},
                ))
            elif re.search(r"if\s+request\.auth\s*!=\s*null\s*;", l):
                out.append(Finding(
                    rule_id="firebase-rules-any-user", title="Firebase rule only checks that a user is signed in",
                    severity=Severity.HIGH, tool=self.name, phase=1, kind="config", path=rel, line=i,
                    message="Every signed-in user can access the matched documents, not just their own.",
                    cwe=["CWE-639"], owasp=["A01:2021"], confidence="medium",
                    fix="Also compare request.auth.uid to the document owner.", extra={"line_text": l},
                ))
        return out


# ---------------------------------------------------------------------------
# Phase 2: supply chain
# ---------------------------------------------------------------------------
MCP_FILES = (".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json", "cline_mcp_settings.json")


class MCPConfig(Scanner):
    name = "secaudit-mcp"
    phase = 2
    patterns = MCP_FILES + (".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings*.json")
    description = "MCP servers launched unpinned (@latest, bare uvx), inline secrets, remote http servers."

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = []
        for rel in self.targets(ctx):
            text = ctx.read_text(rel)
            try:
                data = json.loads(text or "")
            except json.JSONDecodeError:
                continue
            servers = data.get("mcpServers") or data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
            lines = (text or "").splitlines()
            for name, spec in servers.items():
                if not isinstance(spec, dict):
                    continue
                line = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), None)
                cmd = str(spec.get("command", ""))
                args = [str(a) for a in spec.get("args") or []]
                pkg = next((a for a in args if not a.startswith("-")), "")
                base = dict(tool=self.name, phase=2, kind="config", path=rel, line=line, owasp=["LLM03", "ASI04"],
                            extra={"line_text": f"mcp:{name}"})
                if cmd.endswith(("npx", "bunx", "pnpx")) or (cmd.endswith("pnpm") and "dlx" in args):
                    if pkg.endswith("@latest") or not re.search(r".@\d", pkg):
                        out.append(Finding(
                            rule_id="mcp-unpinned-npx", title=f"MCP server '{name}' runs an unpinned npm package",
                            severity=Severity.HIGH, message=f"`{cmd} {' '.join(args)}` fetches whatever version is newest at launch. A compromised or typosquatted release runs with the agent's privileges (e.g. the malicious postmark-mcp package).",
                            cwe=["CWE-829", "CWE-1357"], confidence="high",
                            fix=f"Pin an exact, reviewed version: `{pkg.split('@latest')[0] if pkg.endswith('@latest') else pkg}@x.y.z`, and review its tool descriptions on upgrade.", **base))
                elif cmd.endswith("uvx") or (cmd.endswith("uv") and "run" in args):
                    if not re.search(r"==\d|@\d", " ".join(args)):
                        out.append(Finding(
                            rule_id="mcp-unpinned-uvx", title=f"MCP server '{name}' runs an unpinned PyPI package",
                            severity=Severity.HIGH, message=f"`{cmd} {' '.join(args)}` installs the newest release on every launch.",
                            cwe=["CWE-829"], confidence="high", fix="Use `uvx package==x.y.z` (or --from package==x.y.z).", **base))
                elif cmd.endswith("docker") and "run" in args:
                    image = next((a for a in args[args.index("run") + 1:] if not a.startswith("-") and ("/" in a or ":" in a)), "")
                    if image and "@sha256:" not in image and (":" not in image or image.endswith(":latest")):
                        out.append(Finding(
                            rule_id="mcp-unpinned-image", title=f"MCP server '{name}' uses a floating Docker tag",
                            severity=Severity.MEDIUM, message=f"Image `{image}` is not pinned to a version or digest.",
                            cwe=["CWE-829"], confidence="medium", fix="Pin the image by digest (image@sha256:...).", **base))
                for k, v in (spec.get("env") or {}).items():
                    if isinstance(v, str) and re.search(r"KEY|TOKEN|SECRET|PASSWORD", k, re.I) and v and not v.startswith("${") and not _is_placeholder(v):
                        kline = next((i for i, l in enumerate(lines, 1) if f'"{k}"' in l), line)
                        base = {**base, "line": kline, "extra": {"line_text": lines[kline - 1].strip() if kline else k}}
                        out.append(Finding(
                            rule_id="mcp-inline-secret", title=f"MCP server '{name}' has a secret inline in its config",
                            severity=Severity.HIGH, message=f"{k} is set to a literal value ({redact(v)}) in a file that is committed and readable by other tools.",
                            cwe=["CWE-798"], confidence="high", dedupe_key="secret",
                            fix="Reference an environment variable (\"${env:VAR}\") or the OS keychain instead.",
                            **{**base, "kind": "secret"}))
                url = str(spec.get("url") or spec.get("serverUrl") or "")
                if url.startswith("http://") and not re.match(r"http://(localhost|127\.|\[::1\])", url):
                    out.append(Finding(
                        rule_id="mcp-plaintext-remote", title=f"MCP server '{name}' is reached over plain HTTP",
                        severity=Severity.MEDIUM, message=f"{url} is not encrypted; tokens and tool results can be read or modified in transit.",
                        cwe=["CWE-319"], confidence="high", fix="Use https:// with authentication.", **base))
        return out


def _levenshtein1(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    if len(a) > len(b):
        a, b = b, a
    i = j = 0
    skipped = False
    while i < len(a) and j < len(b):
        if a[i] != b[j]:
            if skipped:
                return False
            skipped = True
            j += 1
        else:
            i += 1
            j += 1
    return True


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


class DependencyHygiene(Scanner):
    name = "secaudit-deps"
    phase = 2
    patterns = ("requirements*.txt", "pyproject.toml", "package.json", "Pipfile")
    diff_mode = "manifest"
    description = "Slopsquatting / typosquat heuristics, unpinned versions, missing lockfiles. Registry lookups only with --online."

    def __init__(self):
        data = json.loads((DATA_DIR / "popular_packages.json").read_text())
        self.popular = {eco: {_norm(n) for n in names} for eco, names in data.items()}

    def targets(self, ctx):
        return ctx.files(self.patterns, scope=False)

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = []
        files = set(ctx.all_files())
        for rel in self.targets(ctx):
            text = ctx.read_text(rel) or ""
            name = rel.rsplit("/", 1)[-1]
            folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            deps: list[tuple[str, str, int, str]] = []   # (name, spec, line, ecosystem)
            if name.startswith("requirements") and name.endswith(".txt"):
                for i, l in enumerate(text.splitlines(), 1):
                    l = l.split("#")[0].strip()
                    if not l or l.startswith(("-", "git+", "http")):
                        continue
                    m = re.match(r"([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)", l)
                    if m:
                        deps.append((m.group(1), m.group(3).strip(), i, "pypi"))
            elif name == "package.json":
                try:
                    pj = json.loads(text)
                except json.JSONDecodeError:
                    continue
                lines = text.splitlines()
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    for dep, spec in (pj.get(section) or {}).items():
                        line = next((i for i, l in enumerate(lines, 1) if f'"{dep}"' in l), None)
                        deps.append((dep, str(spec), line, "npm"))
                if not any(f"{folder}{lock}" in files for lock in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")):
                    out.append(Finding(
                        rule_id="missing-lockfile", title="No lockfile next to package.json", severity=Severity.MEDIUM,
                        tool=self.name, phase=2, kind="config", path=rel, line=1, owasp=["A08:2021", "LLM03"], cwe=["CWE-1357"],
                        message="Without a lockfile every install can resolve different (possibly malicious) versions.",
                        fix="Commit package-lock.json / pnpm-lock.yaml and use `npm ci` in CI.", confidence="high",
                        extra={"line_text": "lockfile"}))
                for hook in ("preinstall", "install", "postinstall"):
                    if hook in (pj.get("scripts") or {}):
                        out.append(Finding(
                            rule_id="npm-install-script", title=f"package.json defines a `{hook}` script", severity=Severity.LOW,
                            tool=self.name, phase=2, kind="config", path=rel, line=None, owasp=["A08:2021"],
                            message="Install-time scripts run automatically on every machine that installs the project.",
                            fix="Confirm it is needed; prefer explicit build steps.", confidence="medium", extra={"line_text": hook}))
            elif name == "pyproject.toml":
                in_deps = False
                for i, l in enumerate(text.splitlines(), 1):
                    s = l.strip()
                    if re.match(r"dependencies\s*=\s*\[", s):
                        in_deps = True
                        s = s.split("[", 1)[1]
                    if in_deps:
                        for m in re.finditer(r"[\"']([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*([^\"']*)[\"']", s):
                            deps.append((m.group(1), m.group(3).strip(), i, "pypi"))
                        if "]" in s and not s.endswith("[,"):
                            in_deps = False
            for dep, spec, line, eco in deps:
                out += self._check(rel, dep, spec, line, eco, ctx)
        return out

    def _check(self, rel, dep, spec, line, eco, ctx) -> list[Finding]:
        out = []
        n = _norm(dep.split("/")[-1] if eco == "npm" and dep.startswith("@") else dep)
        popular = self.popular.get(eco, set())
        if _norm(dep) not in popular and len(n) >= 5:
            near = sorted(p for p in popular if _levenshtein1(n, p))
            if near:
                out.append(Finding(
                    rule_id="possible-typosquat", title=f"`{dep}` is one edit away from popular package `{near[0]}`",
                    severity=Severity.HIGH, tool=self.name, phase=2, kind="dependency", path=rel, line=line,
                    package=dep, version=re.sub(r"^[=~^<>!]+", "", spec) or None, owasp=["LLM03", "A08:2021"], cwe=["CWE-1357"], confidence="medium",
                    message=("Typosquatted and AI-hallucinated package names (slopsquatting) are registered by attackers to catch "
                             "mistyped or model-suggested installs. Confirm this is the package you meant."),
                    fix=f"If you meant `{near[0]}`, fix the name, then check that nothing malicious ran on machines that installed `{dep}`.",
                    extra={"line_text": dep}))
        if eco == "pypi" and not spec.startswith("=="):
            out.append(self._unpinned(rel, dep, spec, line))
        if eco == "npm" and (spec in ("*", "latest", "") or spec.startswith((">", "x"))):
            out.append(self._unpinned(rel, dep, spec, line))
        if not ctx.offline:
            out += self._registry_check(rel, dep, line, eco)
        return out

    def _unpinned(self, rel, dep, spec, line) -> Finding:
        return Finding(
            rule_id="unpinned-dependency", title=f"`{dep}` is not pinned to an exact version", severity=Severity.LOW,
            tool=self.name, phase=2, kind="config", path=rel, line=line, owasp=["A08:2021", "LLM03"], cwe=["CWE-1357"],
            message=f"Version spec `{spec or '(none)'}` lets new releases install without review.", confidence="high",
            fix="Pin with == (Python) or an exact version plus a lockfile (npm).", extra={"line_text": dep})

    def _registry_check(self, rel, dep, line, eco) -> list[Finding]:
        """--online only: sends the package NAME to the public registry to confirm it exists and is not brand new."""
        import datetime as dt
        import urllib.request
        url = f"https://pypi.org/pypi/{dep}/json" if eco == "pypi" else f"https://registry.npmjs.org/{dep.replace('/', '%2F')}"
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                meta = json.load(r)
        except Exception as e:
            if "404" in str(e):
                return [Finding(
                    rule_id="package-does-not-exist", title=f"`{dep}` does not exist on the {eco} registry",
                    severity=Severity.CRITICAL, tool=self.name, phase=2, kind="dependency", path=rel, line=line, package=dep,
                    owasp=["LLM03"], cwe=["CWE-1357"], confidence="high",
                    message="A dependency name that is not registered is a classic hallucinated package. Anyone can register it and ship malware.",
                    fix="Remove it or replace it with the real package; register a placeholder if it is an internal name.",
                    extra={"line_text": dep})]
            return []
        if eco == "pypi":
            uploads = [f["upload_time_iso_8601"] for files in (meta.get("releases") or {}).values() for f in files]
            first = min(uploads) if uploads else None
        else:
            first = (meta.get("time") or {}).get("created")
        if first:
            created = dt.datetime.fromisoformat(first.replace("Z", "+00:00"))
            age = (dt.datetime.now(dt.timezone.utc) - created).days
            if age < 90:
                return [Finding(
                    rule_id="package-very-new", title=f"`{dep}` was first published {age} days ago",
                    severity=Severity.MEDIUM, tool=self.name, phase=2, kind="dependency", path=rel, line=line, package=dep,
                    owasp=["LLM03"], cwe=["CWE-1357"], confidence="medium",
                    message="Very new packages are higher risk for slopsquatting and account-takeover releases.",
                    fix="Confirm the publisher and source repository before trusting it.", extra={"line_text": dep})]
        return []


class ModelFiles(Scanner):
    name = "secaudit-models"
    phase = 2
    patterns = ("*.pkl", "*.pickle", "*.pt", "*.pth", "*.ckpt", "*.joblib", "*.bin")
    description = "Pickle-format model weights in the repo (code-execution risk on load)."

    def run(self, ctx: ScanContext) -> list[Finding]:
        return [Finding(
            rule_id="pickle-model-file", title="Pickle-based model file in repository", severity=Severity.MEDIUM,
            tool=self.name, phase=2, kind="model", path=rel, owasp=["LLM03", "LLM04"], cwe=["CWE-502"], confidence="medium",
            message="Loading pickle-format weights can execute arbitrary code. Scanners have been bypassed (CVE-2025-10155/6/7).",
            fix="Convert to .safetensors, or load only with torch.load(weights_only=True) inside a sandbox.",
            extra={"line_text": "model-file"}) for rel in self.targets(ctx)]


# ---------------------------------------------------------------------------
# Phase 6: infrastructure
# ---------------------------------------------------------------------------
AI_PORTS = {"11434": "Ollama", "6333": "Qdrant", "6334": "Qdrant gRPC", "8000": "Chroma / model server", "8080": "Weaviate / TGI",
            "8888": "Jupyter", "7860": "Gradio", "8501": "Streamlit", "19530": "Milvus", "5000": "MLflow", "3000": "Open WebUI / Langfuse"}
AI_IMAGES = ("ollama", "qdrant", "chroma", "weaviate", "milvus", "jupyter", "open-webui", "text-generation-inference", "vllm", "localai", "langfuse", "flowise", "n8n")


class Infra(Scanner):
    name = "secaudit-infra"
    phase = 6
    patterns = ("Dockerfile", "*.dockerfile", "Dockerfile.*", "docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml")
    description = "Containers running as root, floating base images, publicly bound AI services."

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = []
        for rel in self.targets(ctx):
            text = ctx.read_text(rel) or ""
            name = rel.rsplit("/", 1)[-1].lower()
            if "dockerfile" in name:
                lines = text.splitlines()
                froms = [(i, l) for i, l in enumerate(lines, 1) if l.strip().upper().startswith("FROM ")]
                users = [l for l in lines if l.strip().upper().startswith("USER ")]
                if froms and (not users or users[-1].split()[1] in ("root", "0")):
                    out.append(Finding(
                        rule_id="docker-runs-as-root", title="Container runs as root", severity=Severity.MEDIUM,
                        tool=self.name, phase=6, kind="infra", path=rel, line=None, cwe=["CWE-250"], owasp=["A05:2021"],
                        message="No non-root USER is set in the final stage, so a compromise of the app is root inside the container.",
                        fix="Add `RUN useradd -r app` and `USER app` before CMD.", confidence="high", dedupe_key="docker-root",
                        extra={"line_text": "root"}))
                for i, l in froms:
                    img = l.split()[1]
                    if img.lower() != "scratch" and "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")) and not re.match(r"^\$\{?\w", img):
                        out.append(Finding(
                            rule_id="docker-floating-base", title=f"Base image `{img}` is not pinned", severity=Severity.LOW,
                            tool=self.name, phase=6, kind="infra", path=rel, line=i, cwe=["CWE-1357"], owasp=["A08:2021"],
                            message="Untagged or :latest images change underneath you.", fix="Pin a version tag and digest.",
                            confidence="high", dedupe_key="docker-latest", extra={"line_text": l.strip()}))
                for i, l in enumerate(lines, 1):
                    m = re.match(r"\s*(ENV|ARG)\s+(\w*(?:KEY|TOKEN|SECRET|PASSWORD)\w*)[= ]\s*(\S+)", l, re.I)
                    if m and not m.group(3).startswith("$") and not _is_placeholder(m.group(3)):
                        out.append(Finding(
                            rule_id="docker-secret-in-layer", title=f"Secret `{m.group(2)}` baked into an image layer",
                            severity=Severity.HIGH, tool=self.name, phase=6, kind="secret", path=rel, line=i, cwe=["CWE-798"],
                            owasp=["A05:2021", "LLM02"], message=f"{m.group(1)} values are stored in the image history: {redact(m.group(3))}.",
                            fix="Pass secrets at runtime or with BuildKit `--mount=type=secret`.", confidence="high",
                            dedupe_key="secret", extra={"line_text": l.strip()}))
            else:
                out += self._compose(rel, text)
        return out

    def _compose(self, rel, text) -> list[Finding]:
        out = []
        current_image = ""
        for i, l in enumerate(text.splitlines(), 1):
            s = l.strip()
            if s.startswith("image:"):
                current_image = s.split(":", 1)[1].strip().strip("'\"").lower()
            m = re.match(r"-\s*[\"']?(?:(\d+\.\d+\.\d+\.\d+|\[?::\]?)\:)?(\d+):(\d+)", s)
            if not m:
                continue
            bind, host_port, cport = m.group(1), m.group(2), m.group(3)
            public = bind is None or bind in ("0.0.0.0", "::", "[::]")
            ai = cport in AI_PORTS or any(a in current_image for a in AI_IMAGES)
            if public and ai:
                svc = AI_PORTS.get(cport) or current_image
                out.append(Finding(
                    rule_id="exposed-ai-service", title=f"{svc} port {host_port} published on all interfaces",
                    severity=Severity.HIGH, tool=self.name, phase=6, kind="infra", path=rel, line=i,
                    cwe=["CWE-306", "CWE-668"], owasp=["A05:2021", "LLM10"], confidence="medium",
                    message=f"{svc} has no authentication by default. Publishing it as `{host_port}:{cport}` exposes it to the network (model theft, free inference, data access).",
                    fix=f"Bind to localhost (`127.0.0.1:{host_port}:{cport}`) or keep it on an internal network behind an authenticated proxy.",
                    extra={"line_text": s}))
        return out


# ---------------------------------------------------------------------------
# Website / OPSEC: metadata in published files
# ---------------------------------------------------------------------------
class PublishedMetadata(Scanner):
    name = "secaudit-metadata"
    phase = 1
    patterns = ("*.jpg", "*.jpeg", "*.JPG", "*.JPEG", "*.tif", "*.tiff", "*.heic", "*.pdf", "*.docx")
    description = "GPS coordinates in images and author/path metadata in PDFs that a website would publish."

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = []
        for rel in self.targets(ctx):
            try:
                with open(ctx.root / rel, "rb") as fh:
                    head = fh.read(256 * 1024)
            except OSError:
                continue
            low = rel.lower()
            if low.endswith((".jpg", ".jpeg", ".tif", ".tiff", ".heic")) and b"Exif" in head[:128 * 1024] and b"GPS" in head[:128 * 1024]:
                out.append(Finding(
                    rule_id="image-gps-metadata", title="Image may contain GPS location metadata", severity=Severity.LOW,
                    tool=self.name, phase=1, kind="config", path=rel, cwe=["CWE-200"], owasp=["A01:2021"], confidence="low",
                    message="The EXIF block includes GPS tags. Published photos can reveal where they were taken.",
                    fix="Strip metadata before publishing (e.g. `exiftool -all= file.jpg`).", extra={"line_text": "exif"}))
            elif low.endswith(".pdf"):
                m = re.search(rb"/Author\s*\(([^)]{1,80})\)", head)
                if m and m.group(1).strip():
                    out.append(Finding(
                        rule_id="pdf-author-metadata", title="PDF carries author metadata", severity=Severity.INFO,
                        tool=self.name, phase=1, kind="config", path=rel, cwe=["CWE-200"], confidence="medium",
                        message="The PDF's Author field is set. Check that it does not reveal a personal or internal account name.",
                        fix="Clear document properties before export, or run `exiftool -all= file.pdf`.", extra={"line_text": "pdf-author"}))
        return out
