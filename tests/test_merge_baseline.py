import datetime as dt
import json

from secaudit import baseline, sarif
from secaudit.models import Finding, Severity, ToolRun
from secaudit.report import markdown, rollup_dependencies
from secaudit.runner import merge


def dep(tool, ids, sev="high", fixed=None):
    return Finding(ids[0], f"{ids[0]} in lib", sev, tool, 2, kind="dependency", package="lib", version="1.0",
                   vuln_ids=ids, path="requirements.txt", extra={"fixed": fixed})


def test_merge_aliases_across_tools():
    out = merge([dep("osv-scanner", ["GHSA-aaaa", "CVE-2024-1"], "medium"), dep("trivy", ["CVE-2024-1"], "critical")])
    assert len(out) == 1
    assert out[0].tools == ["osv-scanner", "trivy"] and out[0].severity == Severity.CRITICAL


def test_bandit_folds_into_semgrep_same_line():
    s = Finding("llm-output-to-code-exec", "LLM output executed", "critical", "semgrep", 3, path="a.py", line=5, cwe=["CWE-95"])
    b = Finding("bandit.B307.eval", "eval", "medium", "bandit", 3, path="a.py", line=5, cwe=["CWE-78"])
    out = merge([b, s])
    assert len(out) == 1 and out[0].title == "LLM output executed" and set(out[0].tools) == {"bandit", "semgrep"}


def test_docker_root_merges_across_tools():
    fs = [Finding("trivy.DS002", "root", "high", "trivy", 6, path="Dockerfile", dedupe_key="docker-root"),
          Finding("checkov.CKV_DOCKER_3", "user", "medium", "checkov", 6, path="Dockerfile", dedupe_key="docker-root"),
          Finding("docker-runs-as-root", "root", "medium", "secaudit-infra", 6, path="Dockerfile", dedupe_key="docker-root")]
    assert len(merge(fs)) == 1


def test_baseline_lifecycle(tmp_path):
    a = Finding("r1", "t", "high", "x", 3, path="a.py", line=1, extra={"line_text": "a"})
    b = Finding("r2", "t", "high", "x", 3, path="b.py", line=1, extra={"line_text": "b"})
    path = tmp_path / "bl.json"
    baseline.create([a, b], path)
    data = json.loads(path.read_text())
    data["findings"][0]["reason"] = "Test fixture, not shipped"
    data["findings"][1]["review_by"] = "2000-01-01"
    path.write_text(json.dumps(data))
    c = Finding("r3", "t", "critical", "x", 3, path="c.py", line=1, extra={"line_text": "c"})
    summary = baseline.apply([a, b, c], baseline.load(path))
    assert a.status == "suppressed" and b.status == "new" and c.status == "new"
    assert len(summary["expired"]) == 1
    assert baseline.gate([a, b, c], "high") == [b, c]
    assert baseline.gate([a, b, c], "critical") == [c]
    assert baseline.gate([a, b, c], "none") == []
    fixed = baseline.apply([c], baseline.load(path))["fixed"]
    assert len(fixed) == 2


def test_sarif_and_report_shape():
    f = Finding("secret.openai-api-key", "OpenAI API key hard-coded", "critical", "secaudit-secrets", 1, path="x.py", line=3,
                kind="secret", owasp=["LLM02"], extra={"line_text": "k = 'sk-proj-SHOULDNOTAPPEAR'"})
    d = dep("osv-scanner", ["CVE-2024-9"], fixed="2.0")
    fs = merge([f, d])
    runs = [ToolRun("secaudit-secrets", 1, "ok")]
    doc = sarif.build(fs, runs)
    assert doc["version"] == "2.1.0"
    res = doc["runs"][0]["results"]
    assert {r["ruleId"] for r in res} == {"secret.openai-api-key", "CVE-2024-9"}
    assert all("secaudit/v1" in r["partialFingerprints"] for r in res)
    md = markdown({"target": "t", "target_name": "t", "date": "d", "commit": "c" * 10, "mode": "full", "offsite": "", "raw_dir": "raw"},
                  fs, runs, None, None)
    for text in (json.dumps(doc), md):
        assert "SHOULDNOTAPPEAR" not in text
    assert "ROTATE NOW" in md and "DEP-01" in md and "lib>=2.0" in md
    other, deps = rollup_dependencies(fs)
    assert len(other) == 1 and deps[0]["count"] == 1
