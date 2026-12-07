import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "vulnerable-ai-app"


@pytest.fixture
def demo(tmp_path):
    """A throwaway git repo containing a copy of the demo app."""
    dst = tmp_path / "demo"
    shutil.copytree(DEMO, dst, ignore=shutil.ignore_patterns(".secaudit-cache"))
    subprocess.run(["git", "init", "-q", str(dst)], check=True)
    subprocess.run(["git", "-C", str(dst), "add", "-A", "-f"], check=True)
    subprocess.run(["git", "-C", str(dst), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init"], check=True)
    return dst


def ctx_for(root, tmp_path, **kw):
    from secaudit.context import ScanContext, load_config
    return ScanContext(root=root, out_dir=tmp_path / "out", config=load_config(root), **kw)
