"""Scan context: target repo, file inventory, diff scope, and project config."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_EXCLUDES = [
    ".git/**", "node_modules/**", "**/node_modules/**", ".venv/**", "venv/**", "**/__pycache__/**",
    ".secaudit-cache/**", ".secaudit-out/**", "security/reports/**", ".tox/**", ".mypy_cache/**", ".pytest_cache/**",
]
MAX_TEXT_BYTES = 2_000_000

DEFAULT_CONFIG = {
    "severity_gate": "high",
    "exclude": [],
    "disable": [],
    "live_targets": ["localhost", "127.0.0.1", "::1"],
    "llm_budget": {"max_requests": 300, "max_usd": 5.0, "usd_per_request": 0.01},
    "redteam": {},
}


def load_config(root: Path, explicit: Path | None = None) -> dict:
    cfg = {k: (v.copy() if isinstance(v, (dict, list)) else v) for k, v in DEFAULT_CONFIG.items()}
    for candidate in ([explicit] if explicit else [root / ".secaudit.yml", root / ".secaudit.yaml", root / "security" / "secaudit.yml"]):
        if candidate and candidate.is_file():
            data = yaml.safe_load(candidate.read_text()) or {}
            for k, v in data.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    cfg[k].update(v)
                else:
                    cfg[k] = v
            cfg["_path"] = str(candidate)
            break
    return cfg


def _git(root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode == 0 else None


@dataclass
class ScanContext:
    root: Path
    out_dir: Path
    config: dict
    diff_base: str | None = None
    offline: bool = True
    history: bool = True
    options: dict = field(default_factory=dict)
    _files: list[str] | None = None
    _changed: set[str] | None = None
    _hash_cache: dict[str, str] = field(default_factory=dict)

    @property
    def raw_dir(self) -> Path:
        d = self.out_dir / "raw"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def is_git(self) -> bool:
        return _git(self.root, "rev-parse", "--is-inside-work-tree") is not None

    @property
    def excludes(self) -> list[str]:
        return DEFAULT_EXCLUDES + list(self.config.get("exclude") or [])

    def excluded(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel + "/", pat) for pat in self.excludes)

    # -- file inventory -----------------------------------------------------
    def all_files(self) -> list[str]:
        """Tracked + untracked-but-not-ignored files (git), or a filtered walk."""
        if self._files is None:
            listed = _git(self.root, "ls-files", "-co", "--exclude-standard", "-z")
            if listed is not None:
                files = [f for f in listed.split("\0") if f]
            else:
                files = []
                for dirpath, dirnames, filenames in os.walk(self.root):
                    rel_dir = os.path.relpath(dirpath, self.root)
                    dirnames[:] = [d for d in dirnames if not self.excluded(os.path.normpath(os.path.join(rel_dir, d)) + "/x")]
                    for name in filenames:
                        files.append(os.path.normpath(os.path.join(rel_dir, name)))
            self._files = sorted(f for f in files if not self.excluded(f) and (self.root / f).is_file())
        return self._files

    def changed_files(self) -> set[str] | None:
        """Files changed relative to diff_base (committed + working tree). None = full scan."""
        if not self.diff_base:
            return None
        if self._changed is None:
            changed: set[str] = set()
            for args in (("diff", "--name-only", "--diff-filter=ACMR", f"{self.diff_base}...HEAD"),
                         ("diff", "--name-only", "--diff-filter=ACMR", "HEAD"),
                         ("ls-files", "-o", "--exclude-standard")):
                out = _git(self.root, *args)
                if out is None and args[0] == "diff" and "..." in args[-1]:
                    raise SystemExit(f"secaudit: cannot diff against '{self.diff_base}'. Fetch it first (git fetch origin <branch>).")
                changed.update(l.strip() for l in (out or "").splitlines() if l.strip())
            self._changed = {f for f in changed if not self.excluded(f) and (self.root / f).is_file()}
        return self._changed

    def files(self, patterns: tuple[str, ...] = ("*",), scope: bool = True) -> list[str]:
        """Files matching glob patterns, limited to the diff when diff mode is on and scope=True."""
        base = self.all_files()
        changed = self.changed_files() if scope else None
        out = []
        for f in base:
            if changed is not None and f not in changed:
                continue
            name = f.rsplit("/", 1)[-1]
            if any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(f, p) for p in patterns):
                out.append(f)
        return out

    def read_text(self, rel: str) -> str | None:
        p = self.root / rel
        try:
            if p.stat().st_size > MAX_TEXT_BYTES:
                return None
            data = p.read_bytes()
        except OSError:
            return None
        if b"\0" in data[:4096]:
            return None
        return data.decode("utf-8", errors="replace")

    # -- caching inputs -----------------------------------------------------
    def file_hash(self, rel: str) -> str:
        p = self.root / rel
        st = p.stat()
        key = f"{rel}|{st.st_size}|{st.st_mtime_ns}"
        if key not in self._hash_cache:
            h = hashlib.blake2b(digest_size=16)
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            self._hash_cache[key] = h.hexdigest()
        return self._hash_cache[key]

    def inputs_digest(self, patterns: tuple[str, ...], scope: bool = True) -> str:
        h = hashlib.sha256()
        for f in self.files(patterns, scope=scope):
            h.update(f.encode())
            h.update(self.file_hash(f).encode())
        return h.hexdigest()

    def head_commit(self) -> str:
        return (_git(self.root, "rev-parse", "HEAD") or "nogit").strip()
