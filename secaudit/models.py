"""Core data model: findings, severities, and tool run records."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any, default: "Severity" = None) -> "Severity":
        if isinstance(value, Severity):
            return value
        if value is None:
            return default if default is not None else cls.MEDIUM
        s = str(value).strip().lower()
        aliases = {
            "critical": cls.CRITICAL, "crit": cls.CRITICAL,
            "high": cls.HIGH, "error": cls.HIGH,
            "medium": cls.MEDIUM, "moderate": cls.MEDIUM, "warning": cls.MEDIUM, "warn": cls.MEDIUM,
            "low": cls.LOW, "note": cls.LOW,
            "info": cls.INFO, "informational": cls.INFO, "none": cls.INFO, "unknown": cls.MEDIUM,
        }
        if s in aliases:
            return aliases[s]
        try:  # numeric CVSS score
            return cls.from_cvss(float(s))
        except ValueError:
            return default if default is not None else cls.MEDIUM

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0:
            return cls.LOW
        return cls.INFO

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @property
    def sarif_level(self) -> str:
        return {4: "error", 3: "error", 2: "warning", 1: "note", 0: "note"}[int(self)]

    @property
    def security_severity(self) -> str:
        # GitHub code scanning maps this number to its own severity buckets.
        return {4: "9.5", 3: "8.0", 2: "5.5", 1: "3.0", 0: "0.0"}[int(self)]


_WS = re.compile(r"\s+")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    tool: str
    phase: int
    message: str = ""
    path: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None          # never set for secrets
    kind: str = "code"                  # code | secret | dependency | config | model | infra | dynamic | llm
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)   # e.g. A01:2021, LLM05, ASI02
    fix: str | None = None
    confidence: str = "medium"          # high | medium | low
    package: str | None = None
    version: str | None = None
    vuln_ids: list[str] = field(default_factory=list)  # CVE / GHSA / OSV ids, first is primary
    dedupe_key: str | None = None       # set by a scanner when cross-tool merging should use it
    tools: list[str] = field(default_factory=list)   # every tool that reported it after merging
    status: str = "new"                 # new | existing | suppressed (baseline state)
    suppression: dict | None = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = Severity.parse(self.severity)
        if self.path:
            p = self.path.replace("\\", "/")
            while p.startswith("./"):
                p = p[2:]
            self.path = p
        if not self.tools:
            self.tools = [self.tool]

    # -- identity -----------------------------------------------------------
    def location_key(self) -> str:
        """Key used to merge the same issue reported by several tools."""
        if self.kind == "dependency" and self.package:
            ident = self.vuln_ids[0] if self.vuln_ids else self.rule_id
            return f"dep|{self.package.lower()}|{self.version}|{ident}"
        if self.dedupe_key:
            return f"{self.dedupe_key}|{self.path}|{self.line}"
        return f"{self.rule_id}|{self.path}|{self.line}"

    @property
    def fingerprint(self) -> str:
        """Stable across line shifts: rule + file + normalised code line (or package+vuln)."""
        if self.extra.get("fp"):
            return self.extra["fp"]
        if self.kind == "dependency" and self.package:
            basis = f"dep|{self.package.lower()}|{self.version}|{self.vuln_ids[0] if self.vuln_ids else self.rule_id}"
        else:
            content = _WS.sub(" ", (self.extra.get("line_text") or self.snippet or "")).strip()
            if not content:
                content = str(self.line)
            basis = f"{self.dedupe_key or self.rule_id}|{self.path}|{content}"
        return hashlib.sha256(basis.encode()).hexdigest()[:24]

    @property
    def location(self) -> str:
        if self.kind == "dependency" and self.package:
            where = f"{self.package}@{self.version}"
            return f"{where} ({self.path})" if self.path else where
        if self.path and self.line:
            return f"{self.path}:{self.line}"
        return self.path or "-"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["fingerprint"] = self.fingerprint
        d["extra"] = {k: v for k, v in self.extra.items() if k not in ("line_text", "fp")}
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        fp = d.pop("fingerprint", None)
        if fp:
            d["extra"] = {**(d.get("extra") or {}), "fp": fp}
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in known})


@dataclass
class ToolRun:
    name: str
    phase: int
    status: str            # ok | cached | skipped | failed
    version: str = ""
    duration_s: float = 0.0
    findings: int = 0
    detail: str = ""
    sends_data: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)
