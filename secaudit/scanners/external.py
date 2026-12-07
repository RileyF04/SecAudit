"""Adapters for pinned open-source scanners. Each one normalises tool output into Findings."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..context import ScanContext
from ..models import Finding, Severity
from .base import Scanner, ScannerError, redact

CODE_EXT = ("*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.vue", "*.svelte", "*.go", "*.java",
            "*.rb", "*.php", "*.cs", "*.kt", "*.rs", "*.html", "*.sql", "*.yml", "*.yaml", "*.json", "*.tf",
            "Dockerfile", "*.dockerfile", "*.sh")
MANIFESTS = ("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "requirements*.txt",
             "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock", "go.mod", "go.sum", "Cargo.lock",
             "Gemfile.lock", "composer.lock", "pom.xml", "build.gradle*")
IAC = ("Dockerfile", "*.dockerfile", "docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml",
       "*.tf", "*.tfvars", "*.yaml", "*.yml", "*.json", "Chart.yaml")
DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Same Dockerfile issue under different names in different tools -> one merged finding.
# (key, file_level) where file_level findings ignore the line number when merging.
INFRA_CANON = {
    "DS002": ("docker-root", True), "CKV_DOCKER_3": ("docker-root", True), "CKV_DOCKER_8": ("docker-root", True),
    "DS001": ("docker-latest", False), "CKV_DOCKER_7": ("docker-latest", False),
    "DS026": ("docker-healthcheck", True), "CKV_DOCKER_2": ("docker-healthcheck", True),
    "DS031": ("secret", False),
}


def _canon(check_id: str, line):
    key, file_level = INFRA_CANON.get(check_id, (None, False))
    return key, (None if file_level else line)


def _rel(ctx: ScanContext, path: str) -> str:
    p = Path(path)
    if p.is_absolute():
        try:
            return str(p.resolve().relative_to(ctx.root.resolve()))
        except ValueError:
            return str(p)
    return path[2:] if path.startswith("./") else path


# ---------------------------------------------------------------------------
class Gitleaks(Scanner):
    name = "gitleaks"
    phase = 1
    binary = "gitleaks"
    patterns = ("*",)
    diff_mode = "always"
    description = "Secrets in the working tree and full git history (redacted)."

    def cache_options(self, ctx):
        return {**super().cache_options(ctx), "history": ctx.history, "head": ctx.head_commit(), "diff": ctx.diff_base}

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        report = ctx.raw_dir / "gitleaks-dir.json"
        # --redact keeps secrets out of the raw report; exit code 1 means "leaks found".
        if ctx.changed_files() is None:
            self.exec(ctx, ["gitleaks", "dir", ".", "--redact", "--no-banner", "--report-format", "json",
                            "--report-path", str(report), "--exit-code", "1"], ok_codes=(0, 1))
            findings += self._parse(ctx, report, "working tree")
        else:
            for rel in sorted(ctx.changed_files()):
                out = ctx.raw_dir / f"gitleaks-file-{abs(hash(rel))}.json"
                self.exec(ctx, ["gitleaks", "dir", rel, "--redact", "--no-banner", "--report-format", "json",
                                "--report-path", str(out), "--exit-code", "1"], ok_codes=(0, 1))
                findings += self._parse(ctx, out, "working tree")
        if ctx.is_git and (ctx.history or ctx.diff_base):
            hist = ctx.raw_dir / "gitleaks-git.json"
            args = ["gitleaks", "git", ".", "--redact", "--no-banner", "--report-format", "json",
                    "--report-path", str(hist), "--exit-code", "1"]
            if ctx.diff_base:
                args += ["--log-opts", f"{ctx.diff_base}..HEAD"]
            self.exec(ctx, args, ok_codes=(0, 1))
            seen = {(f.path, f.line) for f in findings}
            for f in self._parse(ctx, hist, "git history"):
                if (f.path, f.line) not in seen:
                    findings.append(f)
        return findings

    def _parse(self, ctx, report: Path, where: str) -> list[Finding]:
        if not report.exists():
            return []
        try:
            items = json.loads(report.read_text() or "[]") or []
        except json.JSONDecodeError as e:
            raise ScannerError(f"bad gitleaks JSON: {e}") from e
        out = []
        for it in items:
            rel = _rel(ctx, it.get("File", ""))
            commit = (it.get("Commit") or "")[:10]
            msg = f"{it.get('Description', 'Secret')} found in {where}"
            if commit:
                msg += f" (commit {commit}). Removing the file does not remove it from history: rotate the key."
            f = Finding(
                rule_id=f"gitleaks.{it.get('RuleID', 'secret')}", title=f"Hard-coded secret: {it.get('Description', it.get('RuleID'))}",
                severity=Severity.CRITICAL if where == "working tree" else Severity.HIGH, tool=self.name, phase=1,
                message=msg, path=rel, line=it.get("StartLine"), kind="secret", cwe=["CWE-798"],
                owasp=["A07:2021", "LLM02"], dedupe_key="secret", confidence="high",
                fix="Move the value to a server-side secret store or environment variable, rotate it at the provider, "
                    "and purge it from git history (git filter-repo) if it was committed.",
                extra={"commit": commit, "where": where, "line_text": self.line_text(ctx, rel, it.get("StartLine"))},
            )
            out.append(f)
        return out


# ---------------------------------------------------------------------------
class Semgrep(Scanner):
    python_dist = "semgrep"
    name = "semgrep"
    phase = 3
    binary = "semgrep"
    patterns = CODE_EXT
    default_timeout = 1800
    description = "SAST with OWASP packs plus custom LLM-sink rules (semgrep-ai.yml)."

    def rule_configs(self, ctx: ScanContext) -> list[str]:
        configs = [str(DATA_DIR / "rules" / "semgrep-ai.yml")]
        extra = ctx.config.get("semgrep_rules") or []
        configs += [str((ctx.root / p).resolve()) for p in extra]
        # Registry packs are pre-downloaded into the Docker image so runs stay offline.
        packs_dir = Path(os.environ.get("SECAUDIT_SEMGREP_PACKS", "/opt/secaudit/semgrep-packs"))
        if packs_dir.is_dir():
            configs += [str(p) for p in sorted(packs_dir.glob("*.yml"))]
        elif not ctx.offline:
            configs += ["p/owasp-top-ten", "p/secrets", "p/python", "p/javascript", "p/typescript", "p/react", "p/nextjs"]
        return configs

    def cache_options(self, ctx):
        rules = {c: (Path(c).stat().st_mtime_ns if Path(c).exists() else c) for c in self.rule_configs(ctx)}
        return {**super().cache_options(ctx), "rules": rules}

    def run(self, ctx: ScanContext) -> list[Finding]:
        targets = self.targets(ctx)
        if not targets:
            return []
        args = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
                "--timeout", "30", "--jobs", str(max(1, (os.cpu_count() or 2) - 1))]
        for c in self.rule_configs(ctx):
            args += ["--config", c]
        if ctx.changed_files() is None:
            for pat in ctx.excludes:
                args += ["--exclude", pat.replace("**/", "").rstrip("/*") or pat]
            args.append(".")
        else:
            args += targets
        proc = self.exec(ctx, args, ok_codes=(0, 1))
        (ctx.raw_dir / "semgrep.json").write_text(_strip_semgrep_lines(proc.stdout))
        data = json.loads(proc.stdout or "{}")
        out = []
        for r in data.get("results", []):
            meta = (r.get("extra") or {}).get("metadata") or {}
            rel = _rel(ctx, r["path"])
            line = r["start"]["line"]
            is_secret = "secret" in r["check_id"].lower() or meta.get("secaudit-kind") == "secret"
            sev = meta.get("secaudit-severity") or r["extra"].get("severity")
            cwe = [c.split(":")[0].strip() for c in _as_list(meta.get("cwe"))]
            owasp = [o.split(" - ")[0].strip() for o in _as_list(meta.get("owasp"))]
            owasp += _as_list(meta.get("owasp-llm")) + _as_list(meta.get("owasp-agentic"))
            snippet = None if is_secret else (r["extra"].get("lines") or "").strip()[:400]
            out.append(Finding(
                rule_id=_short_rule_id(r["check_id"]),
                title=meta.get("title") or _first_sentence(r["extra"].get("message", "")),
                severity=Severity.parse(sev), tool=self.name, phase=int(meta.get("secaudit-phase", 3)),
                message=r["extra"].get("message", "").strip(), path=rel, line=line, end_line=r["end"]["line"],
                snippet=snippet, kind="secret" if is_secret else meta.get("secaudit-kind", "code"),
                cwe=cwe, owasp=owasp, fix=meta.get("fix") or r["extra"].get("fix"),
                confidence=str(meta.get("confidence", "medium")).lower(),
                dedupe_key="secret" if is_secret else (cwe[0] if cwe else None),
                extra={"line_text": self.line_text(ctx, rel, line), "references": _as_list(meta.get("references"))},
            ))
        errors = [e for e in data.get("errors", []) if e.get("level") == "error"]
        if errors and not out:
            raise ScannerError("; ".join((e.get("message") or e.get("type", ""))[:200] for e in errors[:3]))
        return out



# ---------------------------------------------------------------------------
class Bandit(Scanner):
    python_dist = "bandit"
    name = "bandit"
    phase = 3
    binary = "bandit"
    patterns = ("*.py",)
    description = "Python-specific SAST."

    def run(self, ctx: ScanContext) -> list[Finding]:
        targets = self.targets(ctx)
        if not targets:
            return []
        proc = self.exec(ctx, ["bandit", "-f", "json", "-q", *targets], ok_codes=(0, 1))
        data = json.loads(proc.stdout or "{}")
        out = []
        for r in data.get("results", []):
            sev = Severity.parse(r.get("issue_severity"))
            if r.get("issue_confidence", "").upper() == "LOW" and sev > Severity.LOW:
                sev = Severity(int(sev) - 1)
            cwe_id = (r.get("issue_cwe") or {}).get("id")
            rel = _rel(ctx, r["filename"])
            out.append(Finding(
                rule_id=f"bandit.{r['test_id']}.{r['test_name']}", title=r["issue_text"].split(".")[0],
                severity=sev, tool=self.name, phase=3, message=r["issue_text"], path=rel, line=r["line_number"],
                snippet=(r.get("code") or "").strip()[:400] or None, cwe=[f"CWE-{cwe_id}"] if cwe_id else [],
                confidence=r.get("issue_confidence", "medium").lower(),
                dedupe_key=f"CWE-{cwe_id}" if cwe_id else None,
                extra={"line_text": self.line_text(ctx, rel, r["line_number"]), "references": [r.get("more_info")]},
            ))
        return out


# ---------------------------------------------------------------------------
class OSVScanner(Scanner):
    name = "osv-scanner"
    phase = 2
    binary = "osv-scanner"
    patterns = MANIFESTS
    diff_mode = "manifest"
    needs_network = True
    description = "Known-vulnerable and known-malicious (MAL-) dependencies. Offline DB by default."

    def cache_options(self, ctx):
        return {**super().cache_options(ctx), "scope": "repo"}

    def targets(self, ctx):
        return ctx.files(self.patterns, scope=False)

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not self.targets(ctx):
            return []
        args = ["osv-scanner", "scan", "source", "-r", "--format", "json", "--allow-no-lockfiles"]
        if ctx.offline:
            args += ["--offline-vulnerabilities", "--download-offline-databases"]
        args.append(".")
        proc = self.exec(ctx, args, ok_codes=(0, 1, 128), raw_name="osv-scanner.json")
        if proc.returncode == 128:
            return []  # no packages found
        data = json.loads(proc.stdout or "{}")
        out = []
        for res in data.get("results") or []:
            src = _rel(ctx, (res.get("source") or {}).get("path", ""))
            for pkg in res.get("packages") or []:
                p = pkg.get("package") or {}
                vulns = {v["id"]: v for v in pkg.get("vulnerabilities") or []}
                for group in pkg.get("groups") or [{"ids": [i]} for i in vulns]:
                    ids = group.get("ids") or []
                    if not ids:
                        continue
                    v = vulns.get(ids[0], {})
                    aliases = sorted(set(ids + list(group.get("aliases") or []) + list(v.get("aliases") or [])),
                                     key=lambda i: (not i.startswith("CVE"), not i.startswith("GHSA"), i))
                    malicious = any(i.startswith("MAL-") for i in ids)
                    sev = Severity.CRITICAL if malicious else Severity.parse(
                        group.get("max_severity") or (v.get("database_specific") or {}).get("severity"), Severity.MEDIUM)
                    fixed = _osv_fixed(v, p.get("name"))
                    out.append(Finding(
                        rule_id=aliases[0], title=("Known MALICIOUS package: " if malicious else "") +
                        (v.get("summary") or f"{aliases[0]} in {p.get('name')}"),
                        severity=sev, tool=self.name, phase=2, kind="dependency", path=src,
                        package=p.get("name"), version=p.get("version"), vuln_ids=aliases,
                        message=(v.get("details") or v.get("summary") or "")[:600],
                        owasp=["A06:2021", "LLM03"], cwe=["CWE-506"] if malicious else ["CWE-1395"],
                        fix=(f"Upgrade {p.get('name')} to {fixed} or later." if fixed else
                             "Remove the package immediately and rotate any credentials on machines that installed it."
                             if malicious else "Upgrade to a patched version or replace the package."),
                        confidence="high", extra={"ecosystem": p.get("ecosystem"), "fixed": fixed},
                    ))
        return out


def _osv_fixed(v: dict, name: str | None) -> str | None:
    for aff in v.get("affected") or []:
        if name and (aff.get("package") or {}).get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    return ev["fixed"]
    return None


# ---------------------------------------------------------------------------
class TrivyFS(Scanner):
    name = "trivy"
    phase = 6
    binary = "trivy"
    patterns = MANIFESTS + IAC
    diff_mode = "manifest"
    needs_network = True
    default_timeout = 1800
    description = "Dependency CVEs and IaC/Dockerfile misconfigurations."

    def targets(self, ctx):
        return ctx.files(self.patterns, scope=False)

    def run(self, ctx: ScanContext) -> list[Finding]:
        args = ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet",
                "--skip-dirs", "node_modules", "--skip-dirs", ".git", "--skip-dirs", ".secaudit-cache"]
        for flag in ("--disable-telemetry", "--skip-version-check"):
            if self._has_flag(flag):
                args.append(flag)
        args.append(".")
        proc = self.exec(ctx, args, ok_codes=(0,), raw_name="trivy.json")
        data = json.loads(proc.stdout or "{}")
        out = []
        for res in data.get("Results") or []:
            target = _rel(ctx, res.get("Target", ""))
            for v in res.get("Vulnerabilities") or []:
                ids = [v["VulnerabilityID"]] + [a for a in (v.get("VendorIDs") or [])]
                out.append(Finding(
                    rule_id=v["VulnerabilityID"], title=v.get("Title") or f"{v['VulnerabilityID']} in {v.get('PkgName')}",
                    severity=Severity.parse(v.get("Severity")), tool=self.name, phase=2, kind="dependency",
                    path=target, package=v.get("PkgName"), version=v.get("InstalledVersion"), vuln_ids=ids,
                    message=(v.get("Description") or "")[:600], owasp=["A06:2021", "LLM03"], cwe=v.get("CweIDs") or [],
                    fix=f"Upgrade {v.get('PkgName')} to {v['FixedVersion']}." if v.get("FixedVersion") else "No fixed version yet; mitigate or replace.",
                    confidence="high", extra={"fixed": v.get("FixedVersion")},
                ))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") == "PASS":
                    continue
                line = ((m.get("CauseMetadata") or {}).get("StartLine")) or None
                key, line = _canon(m.get("ID", ""), line)
                out.append(Finding(dedupe_key=key, kind="secret" if key == "secret" else "infra",
                    rule_id=f"trivy.{m.get('ID')}", title=m.get("Title") or m.get("ID"), severity=Severity.parse(m.get("Severity")),
                    tool=self.name, phase=6, path=target, line=line, message=m.get("Message") or m.get("Description", ""),
                    fix=m.get("Resolution"), owasp=["A05:2021"], confidence="high",
                    extra={"line_text": self.line_text(ctx, target, line), "references": [m.get("PrimaryURL")]},
                ))
        return out

    def _has_flag(self, flag: str) -> bool:
        import subprocess
        try:
            out = subprocess.run(["trivy", "fs", "--help"], capture_output=True, text=True, timeout=30)
            return flag in out.stdout
        except Exception:
            return False


# ---------------------------------------------------------------------------
class Checkov(Scanner):
    python_dist = "checkov"
    name = "checkov"
    phase = 6
    binary = "checkov"
    patterns = IAC
    diff_mode = "manifest"
    default_timeout = 1800
    description = "IaC policy checks (Terraform, Kubernetes, Dockerfile, GitHub Actions)."

    def targets(self, ctx):
        return ctx.files(self.patterns, scope=False)

    def run(self, ctx: ScanContext) -> list[Finding]:
        env = {**os.environ, "BC_SKIP_MAPPING": "TRUE", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false"}
        proc = self.exec(ctx, ["checkov", "-d", ".", "-o", "json", "--quiet", "--compact", "--skip-download",
                               "--framework", "dockerfile", "kubernetes", "terraform", "github_actions", "helm",
                               "--skip-path", "node_modules", "--skip-path", ".secaudit-cache"],
                         ok_codes=(0, 1), raw_name="checkov.json", env=env)
        text = proc.stdout.strip() or "[]"
        data = json.loads(text)
        reports = data if isinstance(data, list) else [data]
        out = []
        for rep in reports:
            for c in (rep.get("results") or {}).get("failed_checks") or []:
                rel = _rel(ctx, c.get("file_path", "").lstrip("/"))
                rng = c.get("file_line_range") or [None]
                key, cline = _canon(c["check_id"], rng[0] or None)
                out.append(Finding(dedupe_key=key,
                    rule_id=f"checkov.{c['check_id']}", title=c.get("check_name", c["check_id"]),
                    severity=Severity.parse(c.get("severity"), Severity.MEDIUM), tool=self.name, phase=6, kind="infra",
                    path=rel, line=cline, message=c.get("check_name", ""), owasp=["A05:2021"],
                    fix=c.get("guideline"), confidence="medium",
                    extra={"line_text": self.line_text(ctx, rel, rng[0]), "references": [c.get("guideline")]},
                ))
        return out


# ---------------------------------------------------------------------------
MODEL_EXT = ("*.pkl", "*.pickle", "*.pt", "*.pth", "*.bin", "*.ckpt", "*.joblib", "*.h5", "*.keras", "*.npy", "*.npz")


class PickleScan(Scanner):
    python_dist = "picklescan"
    name = "picklescan"
    phase = 2
    binary = "picklescan"
    patterns = MODEL_EXT
    description = "Dangerous imports inside pickle-based model files (never loads them)."

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = []
        for rel in self.targets(ctx):
            proc = self.exec(ctx, ["picklescan", "-p", rel], ok_codes=(0, 1, 2))
            text = proc.stdout + proc.stderr
            dangerous = re.findall(r"dangerous import '([^']+)'", text)
            if proc.returncode == 1 or dangerous:
                out.append(Finding(
                    rule_id="picklescan.dangerous-import", title="Model file contains dangerous pickle imports",
                    severity=Severity.CRITICAL, tool=self.name, phase=2, kind="model", path=rel,
                    message="Loading this file executes code: " + ", ".join(sorted(set(dangerous))[:8]),
                    owasp=["LLM03", "LLM04"], cwe=["CWE-502"], confidence="high", dedupe_key="malicious-model",
                    fix="Do not load this file. Re-export the weights as .safetensors from a trusted source.",
                ))
            elif proc.returncode == 2:
                raise ScannerError(text.strip()[-300:])
        return out


class ModelScan(Scanner):
    python_dist = "modelscan"
    name = "modelscan"
    phase = 2
    binary = "modelscan"
    patterns = MODEL_EXT + ("*.safetensors", "*.onnx", "*.gguf", "*.pb")
    description = "Protect AI modelscan: unsafe operators in model files."

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = []
        for rel in self.targets(ctx):
            report = ctx.raw_dir / f"modelscan-{abs(hash(rel))}.json"
            self.exec(ctx, ["modelscan", "-p", rel, "-r", "json", "-o", str(report)], ok_codes=(0, 1, 2, 3, 4))
            if not report.exists():
                continue
            data = json.loads(report.read_text() or "{}")
            for issue in data.get("issues") or []:
                out.append(Finding(
                    rule_id="modelscan.unsafe-operator", title=f"Unsafe operator in model file: {issue.get('operator')}",
                    severity=Severity.parse(issue.get("severity")), tool=self.name, phase=2, kind="model", path=rel,
                    message=issue.get("description", ""), owasp=["LLM03", "LLM04"], cwe=["CWE-502"],
                    dedupe_key="malicious-model", confidence="high",
                    fix="Do not load this file. Use safetensors from a pinned, trusted revision.",
                ))
        return out


_OWN_RULES: set[str] | None = None


def _short_rule_id(check_id: str) -> str:
    """Semgrep prefixes local rules with their file path (home.user....semgrep-ai.rule-id); keep just our id."""
    global _OWN_RULES
    if _OWN_RULES is None:
        import yaml
        _OWN_RULES = {r["id"] for r in yaml.safe_load((DATA_DIR / "rules" / "semgrep-ai.yml").read_text())["rules"]}
    last = check_id.rsplit(".", 1)[-1]
    return last if last in _OWN_RULES else check_id


def _strip_semgrep_lines(stdout: str) -> str:
    """Raw output is kept for debugging, minus matched source lines (they may contain secrets)."""
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return ""
    for r in data.get("results", []):
        (r.get("extra") or {}).pop("lines", None)
    return json.dumps(data, indent=1)


def _as_list(v) -> list[str]:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)]


def _first_sentence(s: str) -> str:
    s = s.strip().split("\n")[0]
    return (s.split(". ")[0])[:120]


__all__ = ["Gitleaks", "Semgrep", "Bandit", "OSVScanner", "TrivyFS", "Checkov", "PickleScan", "ModelScan", "redact"]
