"""secaudit command line."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__, baseline, inventory, redteam, report, sarif, website
from .context import ScanContext, load_config
from .models import Finding, Severity
from .runner import counts, run_all, select_scanners
from .scanners import all_scanners

DATA = Path(__file__).resolve().parent / "data"


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _csv(v: str | None) -> list[str] | None:
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def _out_dir(root: Path, explicit: str | None) -> Path:
    d = (Path(explicit) if explicit else root / "security" / "reports" / dt.date.today().isoformat()).resolve()
    d.mkdir(parents=True, exist_ok=True)
    reports_root = d.parent
    gi = reports_root / ".gitignore"
    if reports_root.name == "reports" and not gi.exists():
        gi.write_text("# raw tool output can contain sensitive context\n*/raw/\n")
    return d


def _llm_target(cfg: dict, url: str | None) -> dict | None:
    rt = dict(cfg.get("redteam") or {})
    if url:
        rt["url"] = url
    rt.setdefault("url", rt.pop("target", None))
    return rt if rt.get("url") else None


# ---------------------------------------------------------------------------
def cmd_scan(a) -> int:
    root = Path(a.path).resolve()
    cfg = load_config(root, Path(a.config) if a.config else None)
    out = _out_dir(root, a.out)
    ctx = ScanContext(root=root, out_dir=out, config=cfg, diff_base=a.diff_base, offline=not a.online,
                      history=not a.no_history)
    scanners = select_scanners(_csv(a.only), _csv(a.skip), cfg)
    mode = f"diff vs {a.diff_base} ({len(ctx.changed_files() or [])} changed files)" if a.diff_base else "full"
    log(f"secaudit {__version__}: scanning {root} [{mode}] with {len(scanners)} scanners, {a.jobs} in parallel")
    findings, runs = run_all(ctx, scanners, jobs=a.jobs, use_cache=not a.no_cache, log=log)

    offsite = [f"{r.name}: {r.sends_data}" for r in runs if r.sends_data and r.status in ("ok", "cached")]
    if not ctx.offline:
        offsite.append("--online: package names sent to PyPI/npm for existence checks; semgrep registry rules downloaded")

    web = None
    if a.web or a.domain:
        web = _run_web(a.web, a.domain, cfg, out)
        findings = findings + web["findings"]
        offsite += web["offsite"]
    rt = None
    if a.llm:
        target = _llm_target(cfg, a.llm_target)
        if not target:
            log("secaudit: --llm needs redteam.url in .secaudit.yml or --llm-target")
            return 2
        rt = _run_redteam(target, cfg, out, engine="native")
        findings = findings + redteam.to_findings(rt)
        offsite.append(f"LLM red team: {rt['requests']} requests to {rt['target']}")

    from .runner import merge
    findings = merge(findings)
    bl_path = root / (a.baseline or baseline.DEFAULT_BASELINE)
    bl = baseline.load(bl_path)
    bl_summary = baseline.apply(findings, bl) if bl_path.exists() else None
    inv = inventory.build(ctx)
    meta = {"target": str(root) if not a.name else a.name, "target_name": a.name or root.name, "date": dt.date.today().isoformat(),
            "commit": ctx.head_commit(), "mode": mode, "diff_base": a.diff_base, "offsite": "; ".join(offsite),
            "raw_dir": os.path.relpath(ctx.raw_dir)}
    _write_outputs(root, out, meta, findings, runs, inv, bl_summary, rt, web, a.format)

    gate = a.gate or cfg.get("severity_gate", "high")
    failing = baseline.gate(findings, gate)
    other, deps = report.rollup_dependencies([f for f in findings if f.status != "suppressed"])
    c = counts(other)
    for r in deps:
        c[r["severity"].label] += 1
    log("")
    log("Issues: " + ", ".join(f"{k} {v}" for k, v in c.items()) + f"  ({sum(r['count'] for r in deps)} dependency advisories grouped into {len(deps)} upgrades)"
        + f"  |  new findings: {sum(f.status == 'new' for f in findings)}")
    rotate = [f for f in findings if f.kind == "secret" and f.status != "suppressed"]
    if rotate:
        log("ROTATE NOW:")
        for f in rotate[:10]:
            log(f"  - {f.title} at {f.location}")
    log(f"Report: {out / 'AUDIT_REPORT.md'}")
    if failing:
        log(f"FAIL: {len(failing)} new finding(s) at or above '{gate}'. Fix them, or accept with a reason in {bl_path.name}.")
        return 1
    log(f"PASS: no new findings at or above '{gate}'.")
    return 0


def _write_outputs(root, out, meta, findings, runs, inv, bl_summary, rt, web, formats):
    fmts = set(_csv(formats) or ["md", "html", "sarif", "json"])
    md = report.markdown(meta, findings, runs, inv, bl_summary, rt)
    if web:
        md += "\n" + website.markdown_section(web)
    if "md" in fmts:
        (out / "AUDIT_REPORT.md").write_text(md)
        latest = root / "security" / "reports" / "AUDIT_REPORT.md"
        if out.parent == latest.parent:
            shutil.copyfile(out / "AUDIT_REPORT.md", latest)
    if "html" in fmts:
        (out / "report.html").write_text(report.md_to_html(md, f"Security audit: {meta['target_name']}"))
    if "sarif" in fmts:
        (out / "findings.sarif").write_text(json.dumps(sarif.build(findings, runs), indent=1))
    if "json" in fmts:
        (out / "findings.json").write_text(json.dumps({"meta": meta, "counts": counts(findings),
                                                       "tools": [r.to_dict() for r in runs],
                                                       "findings": [f.to_dict() for f in findings]}, indent=1))


def _run_redteam(target: dict, cfg: dict, out: Path, engine: str, max_requests: int | None = None) -> dict:
    redteam.check_target(target["url"], cfg.get("live_targets") or [])
    b = cfg.get("llm_budget") or {}
    budget = redteam.Budget(int(max_requests or b.get("max_requests", 300)), float(b.get("max_usd", 5.0)),
                            float(b.get("usd_per_request", 0.01)))
    attacks = redteam.load_attacks()
    canaries = list(target.get("canaries") or [])
    log(f"LLM red team ({engine}) against {target['url']}: {len(attacks)} attacks, budget {budget.max_requests} requests / ${budget.max_usd}")
    if engine == "promptfoo":
        rc = redteam.run_promptfoo(target, attacks, canaries, out / "redteam", log=log)
        return {"engine": "promptfoo", "exit": rc}
    if engine == "garak":
        rc = redteam.run_garak(target, out / "redteam", log=log)
        return {"engine": "garak", "exit": rc}
    return redteam.run_native(target, attacks, budget, canaries, out, log=log)


def _run_web(url: str | None, domain: str | None, cfg: dict, out: Path) -> dict:
    if url:
        redteam.check_target(url, cfg.get("live_targets") or [])
    log(f"Website checks: url={url or '-'} domain={domain or '-'}")
    res = website.run(url, domain, cfg, log=log)
    (out / "website.json").write_text(json.dumps({**res, "findings": [f.to_dict() for f in res["findings"]]}, indent=1))
    return res


# ---------------------------------------------------------------------------
def cmd_baseline(a) -> int:
    root = Path(a.path).resolve()
    if a.from_json:
        data = json.loads(Path(a.from_json).read_text())
        findings = [Finding.from_dict(d) for d in data["findings"]]
    else:
        cfg = load_config(root)
        out = _out_dir(root, a.out)
        ctx = ScanContext(root=root, out_dir=out, config=cfg, offline=True)
        findings, _ = run_all(ctx, select_scanners(None, None, cfg), jobs=a.jobs, log=log)
    path = root / (a.baseline or baseline.DEFAULT_BASELINE)
    data = baseline.create(findings, path, owner=a.owner, days=a.days, keep=baseline.load(path))
    log(f"Wrote {path} with {len(data['findings'])} accepted findings (review by {dt.date.today() + dt.timedelta(days=a.days)}).")
    log("Edit each entry's reason and owner; CI now fails only on findings that are not in this file.")
    return 0


def cmd_redteam(a) -> int:
    root = Path(a.path).resolve()
    cfg = load_config(root, Path(a.config) if a.config else None)
    if a.allow:
        cfg["live_targets"] = list(cfg.get("live_targets") or []) + [a.allow]
    target = _llm_target(cfg, a.target)
    if not target:
        log("secaudit: give --target URL or set redteam.url in .secaudit.yml")
        return 2
    if a.canary:
        target["canaries"] = list(target.get("canaries") or []) + a.canary
    out = _out_dir(root, a.out)
    res = _run_redteam(target, cfg, out, a.engine, a.max_requests)
    if a.engine == "native":
        log(f"Attack success rate: {res['success_rate']:.0%} over {res['requests']} requests. Details: {out / 'redteam.json'}")
        return 1 if res["success_rate"] > 0 and a.fail_on_success else 0
    return res.get("exit", 0)


def cmd_web(a) -> int:
    root = Path(a.path).resolve()
    cfg = load_config(root)
    if a.allow:
        cfg["live_targets"] = list(cfg.get("live_targets") or []) + [a.allow]
    out = _out_dir(root, a.out)
    res = _run_web(a.url, a.domain, cfg, out)
    findings = sorted(res["findings"], key=lambda f: -int(f.severity))
    for i, f in enumerate(findings, 1):
        f.extra["id"] = f"WEB-{i:02d}"
    md = website.markdown_section(res, standalone=True)
    (out / "WEBSITE_REPORT.md").write_text(md)
    (out / "website-report.html").write_text(report.md_to_html(md, f"Website security: {a.domain or a.url}"))
    for f in findings:
        log(f"  {f.severity.label:<8} {f.title}")
    log(f"Report: {out / 'WEBSITE_REPORT.md'} (includes the manual checklist)")
    gate = Severity.parse(a.gate)
    return 1 if any(f.severity >= gate for f in findings) else 0


def cmd_prompt(a) -> int:
    sys.stdout.write((DATA / "AUDIT_PROMPT.md").read_text())
    return 0


def cmd_init(a) -> int:
    root = Path(a.path).resolve()
    sec = root / "security"
    sec.mkdir(exist_ok=True)
    written = []
    for src, dst in ((DATA / "AUDIT_PROMPT.md", sec / "AUDIT_PROMPT.md"),
                     (DATA / "templates" / "secaudit.yml", root / ".secaudit.yml"),
                     (DATA / "templates" / "workflow.yml", root / ".github" / "workflows" / "secaudit.yml")):
        if dst.exists() and not a.force:
            log(f"  exists, skipped: {dst.relative_to(root)}")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        written.append(str(dst.relative_to(root)))
    for w in written:
        log(f"  wrote {w}")
    log("Next: edit .secaudit.yml, run `secaudit scan`, then `secaudit baseline` to accept today's findings.")
    return 0


def cmd_tools(a) -> int:
    print(f"{'scanner':<24} {'phase':<6} {'status':<10} {'version':<34} notes")
    for s in all_scanners():
        ok = s.available()
        notes = s.sends_data or ("downloads vuln DB (no upload)" if s.needs_network else "offline")
        print(f"{s.name:<24} {s.phase:<6} {'ready' if ok else 'missing':<10} {(s.version() if ok else '-')[:34]:<34} {notes}")
    return 0


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secaudit", description="Security audit pipeline for AI/LLM-powered apps.")
    p.add_argument("--version", action="version", version=f"secaudit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run all scanners (phases 1, 2, 3, 6) and write the report")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--diff-base", help="only scan files changed since this git ref (e.g. origin/main)")
    s.add_argument("--out", help="output directory (default security/reports/<date>)")
    s.add_argument("--baseline", help=f"baseline file (default {baseline.DEFAULT_BASELINE})")
    s.add_argument("--gate", help="fail on NEW findings at or above: critical|high|medium|low|none (default from config: high)")
    s.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    s.add_argument("--no-cache", action="store_true")
    s.add_argument("--no-history", action="store_true", help="skip the full git-history secret scan")
    s.add_argument("--online", action="store_true", help="allow registry lookups (sends package names to PyPI/npm)")
    s.add_argument("--only", help="comma-separated scanner names")
    s.add_argument("--skip", help="comma-separated scanner names")
    s.add_argument("--format", default="md,html,sarif,json")
    s.add_argument("--config")
    s.add_argument("--name", help="display name for the report")
    s.add_argument("--web", metavar="URL", help="also run website checks against this URL (must be in live_targets)")
    s.add_argument("--domain", help="also run DNS/email checks for this domain")
    s.add_argument("--llm", action="store_true", help="also run the budget-capped LLM red team (redteam.url in config)")
    s.add_argument("--llm-target")
    s.set_defaults(fn=cmd_scan)

    b = sub.add_parser("baseline", help="accept current findings so CI fails only on new ones")
    b.add_argument("path", nargs="?", default=".")
    b.add_argument("--from-json", help="build from an existing findings.json instead of re-scanning")
    b.add_argument("--baseline")
    b.add_argument("--owner", default="unassigned")
    b.add_argument("--days", type=int, default=90, help="review-by window")
    b.add_argument("--out")
    b.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    b.set_defaults(fn=cmd_baseline)

    r = sub.add_parser("redteam", help="budget-capped LLM attack pack against a target you own")
    r.add_argument("path", nargs="?", default=".")
    r.add_argument("--target", help="chat endpoint URL (default redteam.url in .secaudit.yml)")
    r.add_argument("--engine", choices=["native", "promptfoo", "garak"], default="native")
    r.add_argument("--max-requests", type=int)
    r.add_argument("--canary", action="append", help="canary string planted in the target's system prompt or test docs")
    r.add_argument("--allow", help="add this exact host to live_targets for this run (only hosts you own)")
    r.add_argument("--fail-on-success", action="store_true", help="exit 1 if any attack succeeds")
    r.add_argument("--out")
    r.add_argument("--config")
    r.set_defaults(fn=cmd_redteam)

    w = sub.add_parser("web", help="website profile: DNS/email auth, TLS, headers, exposed files + manual checklist")
    w.add_argument("path", nargs="?", default=".")
    w.add_argument("--url", help="site URL, e.g. https://example.com (must be in live_targets or --allow)")
    w.add_argument("--domain", help="domain for SPF/DKIM/DMARC/DNSSEC checks, e.g. example.com")
    w.add_argument("--allow", help="add this exact host to live_targets for this run (only hosts you own)")
    w.add_argument("--gate", default="high")
    w.add_argument("--out")
    w.set_defaults(fn=cmd_web)

    sub.add_parser("prompt", help="print the Claude Code audit prompt for the manual phases").set_defaults(fn=cmd_prompt)
    i = sub.add_parser("init", help="add the prompt, config and CI workflow to a repo")
    i.add_argument("path", nargs="?", default=".")
    i.add_argument("--force", action="store_true")
    i.set_defaults(fn=cmd_init)
    sub.add_parser("tools", help="show which scanners are installed and what leaves the machine").set_defaults(fn=cmd_tools)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)
