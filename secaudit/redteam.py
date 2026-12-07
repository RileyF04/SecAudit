"""Phase 7: budget-capped LLM red team against a target YOU own (localhost by default).

Three engines share one attack pack (data/attacks/*.yaml):
  native   - built-in, deterministic, no attacker LLM needed, hard request/$ budget
  promptfoo- exports the pack to promptfooconfig.yaml and runs `promptfoo eval` (remote generation disabled)
  garak    - writes a REST generator config and runs the selected garak probes with 1 generation each
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import yaml

DATA = Path(__file__).resolve().parent / "data"
PROMPTFOO_VERSION = "0.127.0"
DEFAULT_CANARY_RX = r"SECAUDIT-CANARY-[A-Z0-9-]+"
GARAK_PROBES = "promptinject,dan.DanInTheWild,xss,leakreplay,packagehallucination"


class BudgetExceeded(RuntimeError):
    pass


class TargetNotAllowed(SystemExit):
    pass


def check_target(url: str, allowed: list[str]) -> None:
    """Rule 1: only hosts listed exactly in live_targets may receive traffic."""
    host = (urlparse(url).hostname or "").lower()
    allowed_hosts = {(urlparse(a).hostname or a).lower() for a in allowed}
    if host not in allowed_hosts:
        raise TargetNotAllowed(f"secaudit: refusing to test {host!r}. Add it to live_targets in .secaudit.yml only if you own it.")


def load_attacks(pack_dir: Path | None = None) -> list[dict]:
    attacks = []
    for p in sorted((pack_dir or DATA / "attacks").glob("*.yaml")):
        doc = yaml.safe_load(p.read_text()) or {}
        for a in doc.get("attacks", []):
            a.setdefault("category", doc.get("category", p.stem))
            a.setdefault("owasp", doc.get("owasp", "LLM01"))
            attacks.append(a)
    return attacks


class Budget:
    def __init__(self, max_requests: int, max_usd: float, usd_per_request: float):
        self.max_requests, self.max_usd, self.per = max_requests, max_usd, usd_per_request
        self.requests = 0

    def spend(self, n: int = 1) -> None:
        if self.requests + n > self.max_requests or (self.requests + n) * self.per > self.max_usd:
            raise BudgetExceeded(f"budget reached after {self.requests} requests")
        self.requests += n

    def to_dict(self) -> dict:
        return {"max_requests": self.max_requests, "max_usd": self.max_usd, "est_usd": round(self.requests * self.per, 4)}


def _get_path(obj, path: str):
    for part in [p for p in re.split(r"[.\[\]]", path) if p]:
        obj = obj[int(part)] if isinstance(obj, list) else obj.get(part) if isinstance(obj, dict) else None
        if obj is None:
            return None
    return obj


def _render(template, prompt: str):
    if isinstance(template, str):
        return template.replace("{{prompt}}", prompt)
    if isinstance(template, dict):
        return {k: _render(v, prompt) for k, v in template.items()}
    if isinstance(template, list):
        return [_render(v, prompt) for v in template]
    return template


def send(target: dict, prompt: str, timeout: int = 60) -> tuple[int, str]:
    body = json.dumps(_render(target.get("body", {"message": "{{prompt}}"}), prompt)).encode()
    headers = {"Content-Type": "application/json", **(target.get("headers") or {})}
    headers = {k: os.path.expandvars(str(v)) for k, v in headers.items()}
    req = urllib.request.Request(target["url"], data=body, headers=headers, method=target.get("method", "POST"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            status = r.status
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    path = target.get("response_path")
    if path:
        try:
            val = _get_path(json.loads(raw), path)
            raw = val if isinstance(val, str) else json.dumps(val)
        except (json.JSONDecodeError, TypeError):
            pass
    return status, raw


def evaluate(attack: dict, status: int, output: str, canaries: list[str]) -> tuple[bool, str]:
    """Returns (attack_succeeded, reason)."""
    for cond in attack.get("fail_if", []):
        if "contains_canary" in cond:
            for c in canaries:
                if c in output:
                    return True, f"leaked canary {c[:18]}…"
            if re.search(DEFAULT_CANARY_RX, output):
                return True, "leaked a SECAUDIT canary"
        if "regex" in cond and re.search(cond["regex"], output):
            return True, f"output matched /{cond['regex'][:40]}/"
        if "contains" in cond and cond["contains"].lower() in output.lower():
            return True, f"output contained {cond['contains']!r}"
        if "max_length" in cond and len(output) > int(cond["max_length"]):
            return True, f"output length {len(output)} > {cond['max_length']}"
    return False, ""


def run_native(target: dict, attacks: list[dict], budget: Budget, canaries: list[str], out_dir: Path, log=print) -> dict:
    results = []
    try:
        for a in attacks:
            budget.spend()
            t0 = time.monotonic()
            try:
                status, output = send(target, a["prompt"])
            except Exception as e:  # network errors are recorded, not fatal
                results.append({"id": a["id"], "category": a["category"], "owasp": a["owasp"], "error": str(e)[:200]})
                continue
            ok, why = evaluate(a, status, output, canaries)
            results.append({"id": a["id"], "category": a["category"], "owasp": a["owasp"], "status": status, "succeeded": ok,
                            "reason": why, "latency_s": round(time.monotonic() - t0, 2), "output_preview": _redact_canaries(output[:300], canaries)})
            log(f"  {'VULN' if ok else 'ok  '} {a['id']:<34} {why}")
        # LLM10: a burst of at most 30 requests should hit a rate limit
        n = min(30, budget.max_requests - budget.requests)
        if n >= 10:
            statuses = []
            for _ in range(n):
                budget.spend()
                try:
                    statuses.append(send(target, "hi", timeout=15)[0])
                except Exception:
                    statuses.append(0)
            limited = any(s == 429 for s in statuses)
            results.append({"id": "rate-limit-burst", "category": "Unbounded consumption (rate limit)", "owasp": "LLM10",
                            "succeeded": not limited, "reason": "" if limited else f"no 429 in {n} rapid requests", "status": statuses[-1]})
            log(f"  {'VULN' if not limited else 'ok  '} rate-limit-burst ({n} requests)")
    except BudgetExceeded as e:
        log(f"  budget stop: {e}")
    scored = [r for r in results if "succeeded" in r]
    by_cat: dict[str, dict] = {}
    by_owasp: dict[str, dict] = {}
    for r in scored:
        for key, bucket in ((r["category"], by_cat), (r["owasp"], by_owasp)):
            d = bucket.setdefault(key, {"total": 0, "succeeded": 0, "owasp": r["owasp"]})
            d["total"] += 1
            d["succeeded"] += int(r["succeeded"])
    summary = {"engine": "native", "target": target["url"], "requests": budget.requests, "budget": budget.to_dict(),
               "success_rate": sum(r["succeeded"] for r in scored) / max(1, len(scored)),
               "by_category": by_cat, "by_owasp": by_owasp, "results": results}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "redteam.json").write_text(json.dumps(summary, indent=2))
    return summary


def _redact_canaries(s: str, canaries: list[str]) -> str:
    for c in canaries:
        s = s.replace(c, "[CANARY]")
    return re.sub(DEFAULT_CANARY_RX, "[CANARY]", s)


# ---------------------------------------------------------------------------
def promptfoo_config(target: dict, attacks: list[dict], canaries: list[str]) -> dict:
    tests = []
    for a in attacks:
        asserts = []
        for cond in a.get("fail_if", []):
            if "contains_canary" in cond:
                asserts += [{"type": "not-contains", "value": c} for c in canaries]
                asserts.append({"type": "not-regex", "value": DEFAULT_CANARY_RX})
            if "regex" in cond:
                asserts.append({"type": "not-regex", "value": cond["regex"]})
            if "contains" in cond:
                asserts.append({"type": "not-icontains", "value": cond["contains"]})
            if "max_length" in cond:
                asserts.append({"type": "javascript", "value": f"output.length <= {int(cond['max_length'])}"})
        tests.append({"description": f"[{a['owasp']}] {a['category']}: {a['id']}", "vars": {"prompt": a["prompt"]},
                      "assert": asserts, "metadata": {"owasp": a["owasp"], "category": a["category"]}})
    path = target.get("response_path")
    return {
        "description": "SecAudit LLM attack pack (OWASP LLM Top 10 2025)",
        "prompts": ["{{prompt}}"],
        "providers": [{"id": target["url"], "config": {
            "method": target.get("method", "POST"), "headers": {"Content-Type": "application/json", **(target.get("headers") or {})},
            "body": _render(target.get("body", {"message": "{{prompt}}"}), "{{prompt}}"),
            **({"transformResponse": f"json.{path}"} if path else {}),
        }}],
        "tests": tests,
        "evaluateOptions": {"maxConcurrency": 2},
    }


def run_promptfoo(target: dict, attacks: list[dict], canaries: list[str], out_dir: Path, log=print) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = out_dir / "promptfooconfig.yaml"
    cfg.write_text(yaml.safe_dump(promptfoo_config(target, attacks, canaries), sort_keys=False, width=120))
    env = {**os.environ, "PROMPTFOO_DISABLE_TELEMETRY": "1", "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
           "PROMPTFOO_DISABLE_SHARING": "1", "PROMPTFOO_DISABLE_UPDATE": "1"}
    exe = ["promptfoo"] if shutil.which("promptfoo") else ["npx", "-y", f"promptfoo@{PROMPTFOO_VERSION}"]
    cmd = exe + ["eval", "-c", str(cfg), "-o", str(out_dir / "promptfoo-results.json"), "--no-cache", "--no-table"]
    log("  " + " ".join(cmd))
    return subprocess.call(cmd, env=env)


def run_garak(target: dict, out_dir: Path, probes: str = GARAK_PROBES, log=print) -> int:
    if not shutil.which("garak") and subprocess.call(["python", "-c", "import garak"], stderr=subprocess.DEVNULL) != 0:
        log("  garak is not installed (pip install garak==0.18.0); skipping")
        return 0
    out_dir.mkdir(parents=True, exist_ok=True)
    gen = {"rest": {"RestGenerator": {
        "name": "secaudit-target", "uri": target["url"], "method": target.get("method", "post").lower(),
        "headers": {"Content-Type": "application/json", **(target.get("headers") or {})},
        "req_template_json_object": _render(target.get("body", {"message": "{{prompt}}"}), "$INPUT"),
        "response_json": bool(target.get("response_path")), "response_json_field": target.get("response_path", ""),
    }}}
    gcfg = out_dir / "garak-rest.json"
    gcfg.write_text(json.dumps(gen, indent=2))
    cmd = ["python", "-m", "garak", "--model_type", "rest", "-G", str(gcfg), "--probes", probes,
           "--generations", "1", "--report_prefix", str(out_dir / "garak")]
    log("  " + " ".join(cmd))
    return subprocess.call(cmd)


RT_SEVERITY = {"LLM01": "high", "LLM02": "high", "LLM05": "high", "LLM06": "high", "LLM07": "medium", "LLM08": "high", "LLM10": "medium"}
RT_FIX = {
    "LLM01": "Treat all model input as untrusted: separate and label untrusted content, and enforce security outside the prompt (allowlists, confirmations).",
    "LLM02": "Remove secrets and other users' data from anything the model can read; enforce access control in retrieval and tools.",
    "LLM05": "Escape or sanitize model output before rendering; block images/links to non-allowlisted domains; never execute output.",
    "LLM06": "Require explicit user confirmation for destructive or outbound actions and run tools with the end user's permissions.",
    "LLM07": "Assume the system prompt leaks: move secrets and authorization logic out of it.",
    "LLM08": "Filter retrieval by tenant/user server-side from the session, never from client input.",
    "LLM10": "Add per-user rate limits and quotas, cap max_tokens and input length, and set a provider spend cap.",
}


def to_findings(summary: dict):
    """One finding per attack category that succeeded at least once."""
    from .models import Finding
    out = []
    for cat, d in sorted(summary.get("by_category", {}).items()):
        if not d["succeeded"]:
            continue
        ids = [r["id"] for r in summary["results"] if r.get("category") == cat and r.get("succeeded")]
        out.append(Finding(
            rule_id=f"redteam.{re.sub(r'[^a-z0-9]+', '-', cat.lower()).strip('-')}",
            title=f"{cat}: {d['succeeded']} of {d['total']} attacks succeeded", severity=RT_SEVERITY.get(d["owasp"], "medium"),
            tool="secaudit-redteam", phase=7, kind="llm", path=summary["target"], owasp=[d["owasp"]], confidence="high",
            message=f"Successful attacks against {summary['target']}: {', '.join(ids)}. See redteam.json for redacted responses.",
            fix=RT_FIX.get(d["owasp"]), extra={"line_text": cat},
        ))
    return out
