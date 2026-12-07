"""Run scanners in parallel with a content-addressed cache, then merge and de-duplicate findings."""
from __future__ import annotations

import hashlib
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .context import ScanContext
from .models import Finding, Severity, ToolRun
from .scanners import Scanner, ScannerError, all_scanners

CACHE_VERSION = "1"


class Cache:
    """Results keyed by sha256(scanner, tool version, options, input file hashes).

    Editing a README does not invalidate semgrep; editing package.json only re-runs dependency scanners.
    """

    def __init__(self, root: Path, enabled: bool = True):
        self.dir = root / ".secaudit-cache"
        self.enabled = enabled

    def key(self, scanner: Scanner, ctx: ScanContext, version: str) -> str:
        scope = scanner.diff_mode == "files"
        h = hashlib.sha256()
        for part in (CACHE_VERSION, scanner.name, version, scanner.config_digest(ctx), ctx.inputs_digest(scanner.patterns, scope=scope),
                     str(sorted(ctx.changed_files())) if ctx.changed_files() is not None and scope else "full"):
            h.update(part.encode())
            h.update(b"\0")
        return h.hexdigest()

    def get(self, name: str, key: str) -> list[Finding] | None:
        if not self.enabled:
            return None
        p = self.dir / name / f"{key}.json"
        if not p.is_file():
            return None
        try:
            return [Finding.from_dict(d) for d in json.loads(p.read_text())]
        except Exception:
            return None

    def put(self, name: str, key: str, findings: list[Finding]) -> None:
        if not self.enabled:
            return
        d = self.dir / name
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("*.json"):  # keep one entry per scanner
            old.unlink(missing_ok=True)
        (d / f"{key}.json").write_text(json.dumps([f.to_dict() for f in findings]))
        gi = self.dir / ".gitignore"
        if not gi.exists():
            gi.write_text("*\n")


def select_scanners(only: list[str] | None, skip: list[str] | None, config: dict) -> list[Scanner]:
    scanners = all_scanners()
    disabled = set(skip or []) | set(config.get("disable") or [])
    if only:
        scanners = [s for s in scanners if s.name in only]
    return [s for s in scanners if s.name not in disabled]


def run_all(ctx: ScanContext, scanners: list[Scanner], jobs: int = 4, use_cache: bool = True,
            log=lambda m: print(m, file=sys.stderr)) -> tuple[list[Finding], list[ToolRun]]:
    cache = Cache(ctx.root, enabled=use_cache)
    runs: list[ToolRun] = []
    findings: list[Finding] = []

    def one(s: Scanner) -> tuple[ToolRun, list[Finding]]:
        start = time.monotonic()
        if not s.available():
            return ToolRun(s.name, s.phase, "skipped", detail=f"`{s.binary}` not installed (use the Docker image for every tool)",
                           sends_data=s.sends_data), []
        ok, why = s.should_run(ctx)
        version = s.version()
        if not ok:
            return ToolRun(s.name, s.phase, "skipped", version=version, detail=why), []
        key = cache.key(s, ctx, version)
        cached = cache.get(s.name, key)
        if cached is not None:
            return ToolRun(s.name, s.phase, "cached", version=version, duration_s=time.monotonic() - start,
                           findings=len(cached), sends_data=s.sends_data), cached
        try:
            res = s.run(ctx)
        except ScannerError as e:
            return ToolRun(s.name, s.phase, "failed", version=version, duration_s=time.monotonic() - start, detail=str(e)), []
        except Exception as e:  # a broken adapter must never sink the whole audit (Rule 9)
            return ToolRun(s.name, s.phase, "failed", version=version, duration_s=time.monotonic() - start,
                           detail=f"{type(e).__name__}: {e}"), []
        cache.put(s.name, key, res)
        return ToolRun(s.name, s.phase, "ok", version=version, duration_s=time.monotonic() - start, findings=len(res),
                       sends_data=s.sends_data), res

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        futures = {pool.submit(one, s): s for s in scanners}
        for fut in as_completed(futures):
            run, res = fut.result()
            log(f"  {run.status:<7} {run.name:<24} {run.findings:>4} findings  {run.duration_s:6.1f}s  {run.detail[:90]}")
            runs.append(run)
            findings.extend(res)

    # Uniform excludes: external tools have different exclude syntaxes, so filter their output here.
    findings = [f for f in findings if not f.path or not ctx.excluded(f.path)]
    changed = ctx.changed_files()
    if changed is not None:
        # Diff mode: report only issues located in changed files (dependency issues keep their manifest path).
        findings = [f for f in findings if f.path is None or f.path in changed or f.kind == "dependency"]
    runs.sort(key=lambda r: (r.phase, r.name))
    return merge(findings), runs


def merge(findings: list[Finding]) -> list[Finding]:
    """Collapse the same issue reported by several tools; keep the highest severity and every tool name."""
    # Bandit and Semgrep flag the same line for the same root cause (e.g. eval of model output):
    # fold a Bandit hit into the Semgrep finding on that exact line.
    sem_lines = {(f.path, f.line): f for f in findings if f.tool == "semgrep" and f.line}
    for f in findings:
        if f.tool == "bandit" and (f.path, f.line) in sem_lines:
            target = sem_lines[(f.path, f.line)]
            f.dedupe_key, f.rule_id = target.dedupe_key, target.rule_id
    findings = sorted(findings, key=lambda f: f.tool == "bandit")
    merged: dict[str, Finding] = {}
    alias_index: dict[str, str] = {}
    for f in findings:
        key = f.location_key()
        if f.kind == "dependency" and f.vuln_ids:
            # osv-scanner says GHSA-x, trivy says CVE-y: merge if any alias overlaps for the same package/version
            for vid in f.vuln_ids:
                k = f"{(f.package or '').lower()}|{f.version}|{vid}"
                if k in alias_index:
                    key = alias_index[k]
                    break
            for vid in f.vuln_ids:
                alias_index.setdefault(f"{(f.package or '').lower()}|{f.version}|{vid}", key)
        cur = merged.get(key)
        if cur is None:
            merged[key] = f
            continue
        cur.tools = sorted(set(cur.tools) | set(f.tools))
        if f.severity > cur.severity:
            cur.severity = f.severity
            cur.title, cur.message = f.title, f.message or cur.message
        cur.cwe = sorted(set(cur.cwe) | set(f.cwe))
        cur.owasp = sorted(set(cur.owasp) | set(f.owasp))
        cur.vuln_ids = cur.vuln_ids + [v for v in f.vuln_ids if v not in cur.vuln_ids]
        cur.fix = cur.fix or f.fix
        if f.confidence == "high":
            cur.confidence = "high"
    out = list(merged.values())
    out.sort(key=lambda f: (-int(f.severity), f.phase, f.path or "", f.line or 0))
    for i, f in enumerate(out, 1):
        f.extra["id"] = f"SA-{i:03d}"
    return out


def counts(findings: list[Finding]) -> dict[str, int]:
    c = {s.label: 0 for s in sorted(Severity, reverse=True)}
    for f in findings:
        c[f.severity.label] += 1
    return c
