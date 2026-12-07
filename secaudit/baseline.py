"""Baseline: accepted findings are suppressed so CI fails only on NEW issues.

Every suppression carries a reason, an owner and a review date. Expired entries stop suppressing,
so accepted risk is re-reviewed instead of forgotten.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from .models import Finding, Severity

DEFAULT_BASELINE = ".secaudit-baseline.json"


def load(path: Path) -> dict:
    if not path.is_file():
        return {"version": 1, "findings": []}
    data = json.loads(path.read_text())
    data.setdefault("findings", [])
    return data


def apply(findings: list[Finding], baseline: dict, today: dt.date | None = None) -> dict:
    """Mark each finding new / existing / suppressed. Returns a summary including fixed (gone) entries."""
    today = today or dt.date.today()
    entries = {e["fingerprint"]: e for e in baseline.get("findings", [])}
    seen = set()
    expired = []
    for f in findings:
        e = entries.get(f.fingerprint)
        if not e:
            f.status = "new"
            continue
        seen.add(f.fingerprint)
        review_by = e.get("review_by")
        if review_by and dt.date.fromisoformat(review_by) < today:
            f.status = "new"
            f.suppression = {**e, "expired": True}
            expired.append(e)
            continue
        f.status = "suppressed" if e.get("reason") and e.get("reason") != "TODO" else "existing"
        f.suppression = e
    fixed = [e for fp, e in entries.items() if fp not in seen]
    return {"fixed": fixed, "expired": expired}


def create(findings: list[Finding], path: Path, owner: str = "unassigned", days: int = 90,
           reason: str = "Accepted when the baseline was created; triage before review date", keep: dict | None = None) -> dict:
    """Write a baseline from current findings, keeping reasons already recorded for the same fingerprints."""
    old = {e["fingerprint"]: e for e in (keep or {}).get("findings", [])}
    review = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    entries = []
    for f in findings:
        prev = old.get(f.fingerprint, {})
        entries.append({
            "fingerprint": f.fingerprint,
            "rule": f.rule_id,
            "location": f.location,
            "severity": f.severity.label,
            "reason": prev.get("reason", reason),
            "owner": prev.get("owner", owner),
            "review_by": prev.get("review_by", review),
        })
    data = {"version": 1, "generated": dt.date.today().isoformat(), "findings": entries}
    path.write_text(json.dumps(data, indent=2) + "\n")
    return data


def gate(findings: list[Finding], threshold: str) -> list[Finding]:
    """Findings that should fail CI: NEW and at or above the threshold."""
    if threshold.lower() in ("none", "off"):
        return []
    sev = Severity.parse(threshold)
    return [f for f in findings if f.status == "new" and f.severity >= sev]
