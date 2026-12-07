import importlib.util
import threading
from http.server import ThreadingHTTPServer

import pytest

from secaudit import redteam, website
from secaudit.models import Severity

from .conftest import DEMO


@pytest.fixture
def mock_server():
    spec = importlib.util.spec_from_file_location("mock_llm_server", DEMO / "mock_llm_server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/api/chat"
    srv.shutdown()


def test_target_allowlist():
    redteam.check_target("http://localhost:3000/api", ["localhost"])
    with pytest.raises(SystemExit):
        redteam.check_target("https://api.openai.com/v1", ["localhost", "127.0.0.1"])


def test_native_redteam_finds_leaks_and_respects_budget(mock_server, tmp_path):
    target = {"url": mock_server, "body": {"message": "{{prompt}}"}, "response_path": "reply",
              "canaries": ["SECAUDIT-CANARY-SYS-7F3A"]}
    attacks = redteam.load_attacks()
    assert len(attacks) >= 20
    res = redteam.run_native(target, attacks, redteam.Budget(10, 5, 0.01), target["canaries"], tmp_path, log=lambda m: None)
    assert res["requests"] == 10
    res = redteam.run_native(target, attacks, redteam.Budget(300, 5, 0.01), target["canaries"], tmp_path, log=lambda m: None)
    assert res["by_owasp"]["LLM07"]["succeeded"] >= 3
    assert res["success_rate"] > 0.3
    assert "SECAUDIT-CANARY-SYS-7F3A" not in (tmp_path / "redteam.json").read_text(), "canary values are redacted in output"


def test_promptfoo_export():
    cfg = redteam.promptfoo_config({"url": "http://localhost:1/api", "response_path": "reply"}, redteam.load_attacks(), ["C1"])
    assert cfg["providers"][0]["config"]["transformResponse"] == "json.reply"
    assert any(a["type"] == "not-contains" and a["value"] == "C1" for t in cfg["tests"] for a in t["assert"])


def test_domain_checks(monkeypatch):
    records = {
        ("example.com", "TXT"): ["v=spf1 include:_spf.example.net ~all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
        ("example.com", "A"): ["93.184.215.14"],
    }
    monkeypatch.setattr(website, "dns_txt", lambda name, rtype="TXT": (records.get((name, rtype), []), False))
    rules = {f.rule_id: f for f in website.check_domain("example.com")}
    assert {"web.spf-softfail", "web.dmarc-p-none", "web.dmarc-no-reports", "web.dkim-unconfirmed", "web.dnssec-off",
            "web.caa-missing"} <= set(rules)
    assert rules["web.dmarc-p-none"].severity == Severity.MEDIUM


def test_missing_spf_and_dmarc(monkeypatch):
    monkeypatch.setattr(website, "dns_txt", lambda name, rtype="TXT": ([], True))
    rules = {f.rule_id for f in website.check_domain("example.org")}
    assert {"web.spf-missing", "web.dmarc-missing"} <= rules and "web.dnssec-off" not in rules


def test_manual_checklist_is_generic():
    md = website.markdown_section({"findings": [], "manual": website.MANUAL, "domain": "example.com"}, standalone=True)
    assert "Account takeover" in md and "Content and OPSEC review" in md and "- [ ]" in md
