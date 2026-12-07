"""Markdown + standalone HTML report (Phase 9)."""
from __future__ import annotations

import html
import re
from collections import Counter

from . import __version__
from .models import Finding, Severity, ToolRun

OWASP_LLM = {
    "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning", "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
AUTOMATED = {
    "LLM01": "semgrep-ai (user input in system prompt), red-team pack", "LLM02": "secrets scanners, client-env check, red-team canary",
    "LLM03": "osv-scanner, trivy, typosquat heuristics, MCP pinning, model scanners", "LLM04": "picklescan / modelscan, trust_remote_code rule",
    "LLM05": "semgrep-ai output-sink rules (eval, SQL, shell, HTML, fetch), red-team exfil test",
    "LLM06": "semgrep-ai dangerous LangChain tools, inventory of tool code", "LLM07": "red-team canary extraction",
    "LLM08": "Supabase RLS checks (vector tables)", "LLM09": "manual (Phase 5 H)", "LLM10": "max_tokens rule, client-exposed keys, exposed AI ports, red-team rate-limit probe",
}
SEV_COLOR = {"Critical": "#b42318", "High": "#c4320a", "Medium": "#b54708", "Low": "#175cd3", "Info": "#475467"}


def risk_rating(findings: list[Finding]) -> str:
    active = [f for f in findings if f.status != "suppressed"]
    if not active:
        return "Low"
    top = max(f.severity for f in active)
    return {Severity.CRITICAL: "Critical", Severity.HIGH: "High", Severity.MEDIUM: "Medium"}.get(top, "Low")


def _category(f: Finding) -> str:
    parts = [o for o in f.owasp if o.startswith(("LLM", "ASI"))][:2] + [o for o in f.owasp if o.startswith("A")][:1] + f.cwe[:1]
    return ", ".join(parts) or "-"


def _effort(f: Finding) -> str:
    if f.kind in ("dependency", "config") or f.rule_id.startswith(("unpinned", "missing-lockfile", "docker-")):
        return "S"
    if f.kind == "secret":
        return "S"
    return "M" if f.severity < Severity.CRITICAL else "M"


def _verify(f: Finding) -> str:
    if f.kind == "secret":
        return "Confirm the old key is revoked at the provider (an API call with it returns 401), then re-run the scan; history findings clear after a history rewrite."
    if f.kind == "dependency":
        return f"Re-run `secaudit scan`; {f.package} should resolve to a fixed version and {f.rule_id} should be gone."
    if f.rule_id.startswith("supabase"):
        return "With only the anon key, `select * from <table> limit 1` as another user returns 0 rows; then re-run the scan."
    if "llm" in f.rule_id.lower() or any(o.startswith("LLM") for o in f.owasp):
        return f"Add a unit test that feeds a malicious model response into this path and asserts it is rejected or escaped; re-run `secaudit scan` (rule `{f.rule_id}` clears)."
    return f"Re-run `secaudit scan`; rule `{f.rule_id}` should no longer report {f.location}."


def _vkey(v: str):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v or "0")[:4])


def rollup_dependencies(findings: list[Finding]) -> tuple[list[Finding], list[dict]]:
    """Group known-vulnerability findings per package so 40 CVEs in one old library read as one action."""
    other, groups = [], {}
    for f in findings:
        if f.kind == "dependency" and f.vuln_ids and f.package:
            groups.setdefault((f.package, f.version, f.path), []).append(f)
        else:
            other.append(f)
    rolled = []
    for (pkg, ver, path), fs in groups.items():
        fixed = [f.extra.get("fixed") for f in fs if f.extra.get("fixed")]
        fixed = [x.split(",")[0].strip() for x in fixed]
        sev = max(f.severity for f in fs)
        rolled.append({
            "package": pkg, "version": ver, "path": path, "severity": sev, "findings": fs,
            "count": len(fs), "by_sev": Counter(f.severity.label for f in fs),
            "fix_to": max(fixed, key=_vkey) if fixed else None,
            "malicious": any(i.startswith("MAL-") for f in fs for i in f.vuln_ids),
            "status": "new" if any(f.status == "new" for f in fs) else fs[0].status,
            "tools": sorted({t for f in fs for t in f.tools}),
            "ids": [f.vuln_ids[0] for f in sorted(fs, key=lambda x: -int(x.severity))],
        })
    rolled.sort(key=lambda r: (-int(r["severity"]), -r["count"]))
    for i, r in enumerate(rolled, 1):
        r["id"] = f"DEP-{i:02d}"
    return other, rolled


def _md_escape(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")


def markdown(meta: dict, findings: list[Finding], runs: list[ToolRun], inventory: dict | None, baseline_summary: dict | None,
             redteam: dict | None = None, detail_limit: int = 40) -> str:
    other, deps = rollup_dependencies(findings)
    c = Counter([f.severity.label for f in other if f.status != "suppressed"] +
                [r["severity"].label for r in deps if r["status"] != "suppressed"])
    sev_line = " · ".join(f"**{c.get(s.label, 0)}** {s.label}" for s in sorted(Severity, reverse=True))
    n_adv = sum(r["count"] for r in deps)
    active = [f for f in findings if f.status != "suppressed"]
    rotate = [f for f in active if f.kind == "secret"]
    top3, seen_kinds = [], set()
    for f in active:  # one per kind first (secret, config, code...), so the top 3 are three different fixes
        if not (f.kind == "dependency" and f.vuln_ids) and f.kind not in seen_kinds:
            top3.append(f)
            seen_kinds.add(f.kind)
    top3 = top3[:3]
    L: list[str] = []
    w = L.append
    w(f"# Security Audit Report: {meta['target_name']}")
    w("")
    w(f"Generated {meta['date']} by SecAudit {__version__} · commit `{meta['commit'][:10]}` · mode: {meta['mode']}")
    w("")
    w("## 1. Executive summary")
    w("")
    w(f"**Overall risk: {risk_rating(findings)}.** {sev_line} open issues"
      + (f", counting {n_adv} dependency advisories as {len(deps)} package upgrades" if deps else "")
      + f". {sum(1 for f in findings if f.status == 'new')} findings are new since the baseline and {sum(1 for f in findings if f.status == 'suppressed')} are suppressed.")
    w("")
    if top3:
        w("Top fixes:")
        w("")
        for i, f in enumerate(top3, 1):
            w(f"{i}. **{f.title}** ({f.severity.label}, `{f.location}`). {f.fix or ''}")
        w("")
    if rotate:
        w("> **ROTATE NOW**")
        w(">")
        for f in rotate:
            w(f"> - {f.title} at `{f.location}`" + (f" ({f.extra.get('where')})" if f.extra.get("where") else ""))
        w("")
    w("## 2. Scope and method")
    w("")
    w(f"- **Target:** `{meta['target']}`" + (f" (diff against `{meta['diff_base']}`)" if meta.get("diff_base") else " (full repository)"))
    w(f"- **Automated phases:** 1 secrets/config, 2 supply chain, 3 SAST, 6 infrastructure" + (", 7 LLM red team" if redteam else ""))
    w("- **Not automated:** Phase 0 threat model sign-off, Phase 4 manual OWASP review and Phase 5 AI design review. "
      "Run `secaudit prompt` and give it to Claude Code (or a human reviewer) for those.")
    w(f"- **Data that left this machine:** {meta['offsite'] or 'none (offline mode: vulnerability databases were downloaded, nothing was uploaded)'}")
    w("")
    w("| Tool | Phase | Version | Status | Findings | Time | Note |")
    w("|---|---|---|---|---|---|---|")
    for r in runs:
        w(f"| {r.name} | {r.phase} | {_md_escape(r.version)} | {r.status} | {r.findings} | {r.duration_s:.1f}s | {_md_escape(r.detail[:120])} |")
    w("")
    w("## 3. Findings")
    w("")
    if not findings:
        w("No findings.")
    else:
        w("| ID | Severity | Title | Category | Location | Found by | Status |")
        w("|---|---|---|---|---|---|---|")
        for f in other:
            w(f"| {f.extra.get('id')} | {f.severity.label} | {_md_escape(f.title)} | {_category(f)} | `{_md_escape(f.location)}` | {', '.join(f.tools)} | {f.status} |")
        for r in deps:
            mix = ", ".join(f"{n} {k.lower()}" for k, n in sorted(r["by_sev"].items(), key=lambda kv: -int(Severity.parse(kv[0]))))
            title = f"{'MALICIOUS package' if r['malicious'] else 'Vulnerable dependency'} `{r['package']}@{r['version']}`: {r['count']} known issues ({mix})"
            w(f"| {r['id']} | {r['severity'].label} | {_md_escape(title)} | LLM03, A06:2021 | `{r['path']}` | {', '.join(r['tools'])} | {r['status']} |")
    if deps:
        w("")
        w(f"_{sum(r['count'] for r in deps)} dependency advisories are grouped into {len(deps)} package upgrades (DEP rows). Every advisory is listed individually in `findings.sarif`._")
    w("")
    w("## 4. Finding details")
    w("")
    for r in deps:
        if r["severity"] < Severity.HIGH:
            continue
        w(f"### {r['id']} · Upgrade `{r['package']}` (currently {r['version']})")
        w("")
        w(f"**Severity:** {r['severity'].label} · **Advisories:** {r['count']} · **Manifest:** `{r['path']}` · **Found by:** {', '.join(r['tools'])}")
        w("")
        w("Top advisories: " + ", ".join(f"`{i}`" for i in r["ids"][:8]) + (" ..." if r["count"] > 8 else ""))
        w("")
        w(f"**Fix:** " + (f"upgrade to `{r['package']}>={r['fix_to']}` (the highest fixed version among these advisories), then re-lock." if r["fix_to"] else "no fixed release is listed; replace or isolate the package."))
        w("")
    for f in [x for x in other if x.status != "suppressed"][:detail_limit]:
        w(f"### {f.extra.get('id')} · {f.title}")
        w("")
        w(f"**Severity:** {f.severity.label} · **Confidence:** {f.confidence} · **Location:** `{f.location}` · **Category:** {_category(f)} · **Found by:** {', '.join(f.tools)}")
        w("")
        if f.message:
            w(f.message)
            w("")
        if f.snippet and f.kind != "secret":
            lang = (f.path or "").rsplit(".", 1)[-1] if f.path and "." in f.path else ""
            w(f"```{lang}")
            w(f.snippet[:600])
            w("```")
            w("")
        if f.fix:
            w(f"**Fix:** {f.fix}")
            w("")
        w(f"**Verify:** {_verify(f)}")
        w("")
    hidden = len([x for x in other if x.status != "suppressed"]) - detail_limit
    if hidden > 0:
        w(f"_{hidden} more findings are listed in the table above and in `findings.sarif`._")
        w("")
    w("## 5. AI / LLM security")
    w("")
    if inventory:
        w("### AI inventory (auto-detected)")
        w("")
        w(f"- **Providers / frameworks:** {', '.join(inventory['providers']) or 'none detected'}")
        w(f"- **LLM call sites:** {len(inventory['call_sites'])}" + (": " + ", ".join(f"`{c['path']}:{c['line']}`" for c in inventory['call_sites'][:8]) if inventory['call_sites'] else ""))
        w(f"- **Files that define model tools:** {', '.join(f'`{t}`' for t in inventory['tool_files'][:8]) or 'none'}")
        w(f"- **RAG / vector stores:** {', '.join(inventory['rag']) or 'none detected'}")
        w(f"- **MCP configs:** {', '.join(f'`{m}`' for m in inventory['mcp_configs']) or 'none'}")
        w(f"- **System prompts:** {', '.join(f'`{s}`' for s in inventory['system_prompts'][:8]) or 'none detected'}")
        if inventory["models"]:
            w("")
            w("| Model id | Pinning | First seen |")
            w("|---|---|---|")
            for m, d in sorted(inventory["models"].items()):
                w(f"| `{m}` | {d['pinned']} | `{d['where']}` |")
        w("")
    w("### OWASP Top 10 for LLM Applications (2025) coverage")
    w("")
    w("| ID | Risk | Open findings | Automated checks |")
    w("|---|---|---|---|")
    for k, name in OWASP_LLM.items():
        n = sum(1 for f in active if k in f.owasp and f.kind != "llm")
        rt = (redteam or {}).get("by_owasp", {}).get(k)
        extra = f" + {rt['succeeded']}/{rt['total']} red-team attacks succeeded" if rt else ""
        w(f"| {k} | {name} | {n}{extra} | {AUTOMATED[k]} |")
    w("")
    if redteam:
        w("### LLM red-team results")
        w("")
        w(f"Target `{redteam['target']}` · {redteam['requests']} requests (budget {redteam['budget']['max_requests']}) · "
          f"overall attack success rate **{redteam['success_rate']:.0%}**")
        w("")
        w("| Category | OWASP | Attacks | Succeeded | Success rate |")
        w("|---|---|---|---|---|")
        for cat, d in sorted(redteam["by_category"].items()):
            w(f"| {cat} | {d['owasp']} | {d['total']} | {d['succeeded']} | {d['succeeded'] / max(1, d['total']):.0%} |")
        w("")
    w("## 6. Remediation roadmap")
    w("")
    w("Effort: S = config or version change, M = code change, L = redesign.")
    w("")
    active_other = [f for f in other if f.status != "suppressed"]
    for label, sel in (("Now", lambda s_: s_ >= Severity.HIGH), ("Next sprint", lambda s_: s_ == Severity.MEDIUM),
                       ("Later", lambda s_: s_ <= Severity.LOW)):
        items = [f"[{_effort(f)}] {f.extra.get('id')} {f.title} (`{f.location}`)" for f in active_other if sel(f.severity)]
        items += [f"[S] {r['id']} upgrade `{r['package']}` ({r['count']} advisories)" for r in deps if sel(r["severity"]) and r["status"] != "suppressed"]
        w(f"**{label}** ({len(items)})")
        w("")
        for it in items[:15]:
            w(f"- {it}")
        if len(items) > 15:
            w(f"- ...and {len(items) - 15} more")
        w("")
    w("## 7. Changes since last run")
    w("")
    if baseline_summary is not None:
        w(f"- New: {sum(1 for f in findings if f.status == 'new')}")
        w(f"- Still open (in baseline): {sum(1 for f in findings if f.status in ('existing', 'suppressed'))}")
        w(f"- Fixed since baseline: {len(baseline_summary.get('fixed', []))}")
        if baseline_summary.get("expired"):
            w(f"- Suppressions past their review date (now failing again): {len(baseline_summary['expired'])}")
    else:
        w("No baseline found. Create one with `secaudit baseline` to track new vs. fixed findings.")
    w("")
    w("## 8. Appendix")
    w("")
    failed = [r for r in runs if r.status in ("failed", "skipped")]
    if failed:
        w("Tools that did not run:")
        w("")
        for r in failed:
            w(f"- **{r.name}** ({r.status}): {r.detail}")
        w("")
    w(f"Raw tool output: `{meta['raw_dir']}` (secrets are redacted; keep this folder out of git).")
    w("")
    return "\n".join(L)


# ---------------------------------------------------------------------------
def _inline(s: str) -> str:
    s = html.escape(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])_([^_]+)_(?![\w*])", r"<em>\1</em>", s)
    return s


def md_to_html(md: str, title: str) -> str:
    """Tiny Markdown subset renderer (headings, tables, lists, code, quotes) so the report needs no dependencies."""
    out, in_table, in_list, in_code, in_quote = [], False, None, False, False
    for line in md.splitlines():
        if line.startswith("```"):
            if in_code:
                out.append("</code></pre>")
            else:
                out.append("<pre><code>")
            in_code = not in_code
            continue
        if in_code:
            out.append(html.escape(line))
            continue
        if in_table and not line.startswith("|"):
            out.append("</tbody></table></div>")
            in_table = False
        if in_list and not re.match(r"^(\d+\.|-) ", line):
            out.append(f"</{in_list}>")
            in_list = None
        if in_quote and not line.startswith(">"):
            out.append("</div>")
            in_quote = False
        if line.startswith("|"):
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip()[1:-1])]
            if all(re.fullmatch(r"-+", c) for c in cells):
                continue
            if not in_table:
                out.append("<div class='tw'><table><thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr></thead><tbody>")
                in_table = True
            else:
                tds = []
                for c in cells:
                    c2 = c.replace("\\|", "|")
                    cls = f" class='sev' style='color:{SEV_COLOR[c2]}'" if c2 in SEV_COLOR else ""
                    tds.append(f"<td{cls}>{_inline(c2)}</td>")
                out.append("<tr>" + "".join(tds) + "</tr>")
            continue
        m = re.match(r"^(#{1,4}) (.*)", line)
        if m:
            lvl = len(m.group(1))
            anchor = re.sub(r"[^a-z0-9]+", "-", m.group(2).lower()).strip("-")
            out.append(f"<h{lvl} id='{anchor}'>{_inline(m.group(2))}</h{lvl}>")
            continue
        m = re.match(r"^(\d+\.|-) (.*)", line)
        if m:
            tag = "ol" if m.group(1)[0].isdigit() else "ul"
            if in_list != tag:
                if in_list:
                    out.append(f"</{in_list}>")
                out.append(f"<{tag}>")
                in_list = tag
            out.append(f"<li>{_inline(m.group(2))}</li>")
            continue
        if line.startswith(">"):
            if not in_quote:
                out.append("<div class='alert'>")
                in_quote = True
            body = line.lstrip("> ").strip()
            if body.startswith("- "):
                out.append(f"<div>• {_inline(body[2:])}</div>")
            elif body:
                out.append(f"<div>{_inline(body)}</div>")
            continue
        if line.strip():
            out.append(f"<p>{_inline(line)}</p>")
    if in_table:
        out.append("</tbody></table></div>")
    if in_list:
        out.append(f"</{in_list}>")
    if in_quote:
        out.append("</div>")
    body = "\n".join(out)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root {{ --fg:#101828; --muted:#475467; --line:#eaecf0; --bg:#fff; --soft:#f9fafb; --accent:#6941c6; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg:#f2f4f7; --muted:#98a2b3; --line:#344054; --bg:#0c111d; --soft:#161b26; --accent:#b692f6; }} }}
* {{ box-sizing: border-box; }}
body {{ font: 15px/1.6 system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: var(--fg); background: var(--bg); margin: 0; }}
main {{ max-width: 1100px; margin: 0 auto; padding: 40px 24px 80px; }}
h1 {{ font-size: 28px; margin: 0 0 4px; }} h2 {{ margin-top: 40px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }}
h3 {{ margin-top: 28px; font-size: 16px; }}
p, li {{ color: var(--fg); }} code {{ font: 13px ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--soft); padding: 1px 5px; border-radius: 4px; }}
pre {{ background: var(--soft); border: 1px solid var(--line); border-radius: 8px; padding: 12px; overflow-x: auto; }}
pre code {{ background: none; padding: 0; }}
.tw {{ overflow-x: auto; }} table {{ border-collapse: collapse; width: 100%; font-size: 13.5px; margin: 8px 0 16px; }}
th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }}
th {{ background: var(--soft); font-weight: 600; }} td.sev {{ font-weight: 600; }}
.alert {{ border-left: 4px solid #b42318; background: color-mix(in srgb, #b42318 8%, transparent); padding: 10px 14px; border-radius: 6px; margin: 12px 0; }}
footer {{ color: var(--muted); font-size: 13px; margin-top: 48px; }}
</style></head><body><main>
{body}
<footer>Generated by SecAudit {__version__}. Findings marked “possible” need human confirmation.</footer>
</main></body></html>"""
