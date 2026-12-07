"""Scanner plug-in interface."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from ..context import ScanContext
from ..models import Finding


class ScannerError(RuntimeError):
    pass


class Scanner:
    """A scanner turns a repo into a list of Findings.

    diff_mode controls behaviour when only a diff is scanned:
      files    -> run only on changed files matching `patterns`
      manifest -> run on the whole repo, but only if a matching file changed
      always   -> always run (cheap, repo-wide)
    """

    name = "base"
    phase = 0
    binary: str | None = None              # external executable, None for built-in checks
    patterns: tuple[str, ...] = ("*",)     # inputs that affect results (also the cache key)
    diff_mode = "files"
    default_timeout = 900
    sends_data: str | None = None          # description of anything that leaves the machine
    needs_network = False                  # e.g. downloads a vulnerability DB (no upload)
    description = ""

    # -- availability -------------------------------------------------------
    def available(self) -> bool:
        return self.binary is None or shutil.which(self.binary) is not None

    python_dist: str | None = None         # pip distribution name, for a fast version lookup

    def version(self) -> str:
        if getattr(self, "_version", None):
            return self._version
        self._version = self._detect_version()
        return self._version

    def _detect_version(self) -> str:
        if self.binary is None:
            from .. import __version__
            return f"builtin-{__version__}"
        if self.python_dist:
            try:
                from importlib.metadata import version as dist_version
                return dist_version(self.python_dist)
            except Exception:
                pass
        for flag in ("--version", "version"):
            try:
                out = subprocess.run([self.binary, flag], capture_output=True, text=True, timeout=20)
            except (OSError, subprocess.TimeoutExpired):
                continue
            text = (out.stdout or out.stderr).strip()
            if out.returncode == 0 and text:
                line = text.splitlines()[0]
                m = __import__("re").search(r"v?\d+\.\d+[\w.\-]*", line)
                return m.group(0) if m else line[:40]
        return "unknown"

    def config_digest(self, ctx: ScanContext) -> str:
        """Anything besides input files that changes the result (rules, options)."""
        return hashlib.sha256(json.dumps(self.cache_options(ctx), sort_keys=True, default=str).encode()).hexdigest()

    def cache_options(self, ctx: ScanContext) -> dict:
        import inspect
        src = inspect.getsourcefile(type(self)) or ""
        code = hashlib.sha256(Path(src).read_bytes()).hexdigest()[:16] if src else ""
        return {"offline": ctx.offline, "exclude": ctx.excludes, "adapter": code}

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        changed = ctx.changed_files()
        if changed is None or self.diff_mode == "always":
            return True, ""
        if not ctx.files(self.patterns):
            return False, "no relevant files changed"
        return True, ""

    def targets(self, ctx: ScanContext) -> list[str]:
        return ctx.files(self.patterns)

    def run(self, ctx: ScanContext) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError

    # -- helpers ------------------------------------------------------------
    def exec(self, ctx: ScanContext, args: list[str], ok_codes=(0,), timeout: int | None = None,
             raw_name: str | None = None, cwd: Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
        try:
            proc = subprocess.run(args, cwd=str(cwd or ctx.root), capture_output=True, text=True,
                                  timeout=timeout or self.default_timeout, env=env)
        except subprocess.TimeoutExpired as e:
            raise ScannerError(f"timed out after {e.timeout}s") from e
        except OSError as e:
            raise ScannerError(str(e)) from e
        if raw_name:
            (ctx.raw_dir / raw_name).write_text(proc.stdout or "")
        if proc.returncode not in ok_codes:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-5:]
            raise ScannerError(f"exit {proc.returncode}: " + " | ".join(tail)[:500])
        return proc

    @staticmethod
    def line_text(ctx: ScanContext, rel: str | None, line: int | None) -> str:
        if not rel or not line:
            return ""
        text = ctx.read_text(rel)
        if text is None:
            return ""
        lines = text.splitlines()
        return lines[line - 1].strip()[:300] if 0 < line <= len(lines) else ""


def redact(secret: str) -> str:
    """Rule 4: never show more than the first 4 characters and the length."""
    secret = secret or ""
    return f"{secret[:4]}… ({len(secret)} chars)" if secret else "(redacted)"
