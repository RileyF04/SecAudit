"""Merged SARIF 2.1.0 output that GitHub code scanning (and most IDEs) can ingest."""
from __future__ import annotations

from . import __version__
from .models import Finding, ToolRun

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def build(findings: list[Finding], runs: list[ToolRun]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        if f.rule_id not in rules:
            tags = ["security"] + f.cwe + [f"owasp:{o}" for o in f.owasp]
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": "".join(w.capitalize() for w in f.rule_id.replace(".", "-").replace("_", "-").split("-") if w)[:100],
                "shortDescription": {"text": f.title[:200]},
                "fullDescription": {"text": (f.message or f.title)[:1000]},
                "help": {"text": f.fix or f.title, "markdown": f"**Fix:** {f.fix}" if f.fix else f.title},
                "defaultConfiguration": {"level": f.severity.sarif_level},
                "properties": {"tags": sorted(set(tags)), "security-severity": f.severity.security_severity,
                               "precision": {"high": "high", "low": "low"}.get(f.confidence, "medium")},
            }
        elif float(f.severity.security_severity) > float(rules[f.rule_id]["properties"]["security-severity"]):
            rules[f.rule_id]["properties"]["security-severity"] = f.severity.security_severity
        res = {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {"text": f"{f.title}. {f.message}".strip()[:2000]},
            "partialFingerprints": {"secaudit/v1": f.fingerprint},
            "properties": {
                "severity": f.severity.label, "tools": f.tools, "phase": f.phase, "kind": f.kind,
                "status": f.status, "owasp": f.owasp, "cwe": f.cwe, "id": f.extra.get("id"),
                **({"package": f.package, "version": f.version, "vulnIds": f.vuln_ids} if f.package else {}),
            },
        }
        if f.path:
            region = {"startLine": f.line or 1}
            if f.end_line and f.line and f.end_line >= f.line:
                region["endLine"] = f.end_line
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                      "region": region}}]
        if f.status == "suppressed" and f.suppression:
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": f"{f.suppression.get('reason')} (owner: {f.suppression.get('owner')}, review by {f.suppression.get('review_by')})"}]
        results.append(res)
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SecAudit", "version": __version__, "informationUri": "https://github.com/RileyF04/SecAudit",
                "rules": list(rules.values()),
            }, "extensions": [{"name": r.name, "version": r.version or "n/a",
                               "properties": {"status": r.status, "findings": r.findings, "detail": r.detail}} for r in runs]},
            "results": results,
            "automationDetails": {"id": "secaudit/"},
        }],
    }
