from secaudit.models import Finding, Severity


def test_severity_parse():
    assert Severity.parse("ERROR") == Severity.HIGH
    assert Severity.parse("moderate") == Severity.MEDIUM
    assert Severity.parse("9.8") == Severity.CRITICAL
    assert Severity.parse(None) == Severity.MEDIUM


def test_fingerprint_survives_line_shift():
    a = Finding("r", "t", "high", "x", 3, path="a.py", line=10, extra={"line_text": "eval(x)"})
    b = Finding("r", "t", "high", "x", 3, path="a.py", line=42, extra={"line_text": "  eval(x)  "})
    c = Finding("r", "t", "high", "x", 3, path="a.py", line=10, extra={"line_text": "exec(x)"})
    assert a.fingerprint == b.fingerprint != c.fingerprint


def test_roundtrip_keeps_fingerprint_without_line_text():
    a = Finding("r", "t", "high", "x", 3, path="a.py", line=10, extra={"line_text": "secret = 'sk-...'"})
    d = a.to_dict()
    assert "line_text" not in d["extra"]
    assert Finding.from_dict(d).fingerprint == a.fingerprint
