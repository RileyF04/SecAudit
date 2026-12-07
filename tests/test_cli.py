import json
import shutil
import subprocess

import pytest

from secaudit.cli import main

from .conftest import ctx_for

BUILTINS = "secaudit-secrets,secaudit-backend-rules,secaudit-deps,secaudit-mcp,secaudit-models,secaudit-infra"


def test_scan_gate_and_baseline(demo, tmp_path):
    out = tmp_path / "r"
    assert main(["scan", str(demo), "--only", BUILTINS, "--out", str(out), "--no-history"]) == 1  # criticals fail the gate
    data = json.loads((out / "findings.json").read_text())
    assert data["counts"]["Critical"] > 0
    for name in ("AUDIT_REPORT.md", "report.html", "findings.sarif"):
        assert (out / name).exists()
    assert "DEMOonlyNotARealKey" not in "".join((out / n).read_text() for n in ("AUDIT_REPORT.md", "findings.sarif", "findings.json"))
    assert main(["baseline", str(demo), "--from-json", str(out / "findings.json")]) == 0
    assert main(["scan", str(demo), "--only", BUILTINS, "--out", str(out), "--no-history"]) == 0  # nothing new
    # a new critical issue appears -> gate fails again
    (demo / "app" / "new.py").write_text('KEY = "sk-ant-api03-ANOTHERfakeKeyForTests0000zzzzYYYYqrst"\n')
    assert main(["scan", str(demo), "--only", BUILTINS, "--out", str(out), "--no-history"]) == 1


def test_diff_mode_limits_scope(demo, tmp_path):
    (demo / "app" / "added.py").write_text('import os\nos.system(input())\n')
    ctx = ctx_for(demo, tmp_path, diff_base="HEAD")
    assert ctx.changed_files() == {"app/added.py"}
    out = tmp_path / "d"
    main(["scan", str(demo), "--diff-base", "HEAD", "--only", BUILTINS, "--out", str(out), "--gate", "none"])
    paths = {f["path"] for f in json.loads((out / "findings.json").read_text())["findings"] if f["kind"] != "dependency"}
    assert paths <= {"app/added.py"}


def test_cache_hits_on_second_run(demo, tmp_path, capsys):
    main(["scan", str(demo), "--only", "secaudit-secrets", "--out", str(tmp_path / "a"), "--gate", "none"])
    capsys.readouterr()
    main(["scan", str(demo), "--only", "secaudit-secrets", "--out", str(tmp_path / "b"), "--gate", "none"])
    assert "cached" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_semgrep_ai_rules_fire(demo, tmp_path):
    from secaudit.scanners.external import Semgrep
    got = {f.rule_id for f in Semgrep().run(ctx_for(demo, tmp_path))}
    expected = {"llm-output-to-code-exec", "llm-output-to-sql", "llm-output-to-url-fetch", "llm-output-to-html",
                "user-input-in-system-prompt", "llm-call-without-max-tokens", "hf-trust-remote-code", "unsafe-model-deserialization",
                "langchain-dangerous-tool", "llm-sdk-in-browser", "llm-output-to-html-js", "react-markdown-raw-html",
                "client-exposed-llm-key-js"}
    assert expected <= got, expected - got


def test_init_and_prompt(tmp_path, capsys):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    assert main(["init", str(tmp_path)]) == 0
    assert (tmp_path / "security" / "AUDIT_PROMPT.md").exists()
    assert (tmp_path / ".github" / "workflows" / "secaudit.yml").exists()
    main(["prompt"])
    assert "Phase 0 - Recon" in capsys.readouterr().out
