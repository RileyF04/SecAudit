"""Scanner registry. Order is only for display; scanners run in parallel."""
from .base import Scanner, ScannerError
from .builtin import ClientSecrets, DependencyHygiene, Infra, MCPConfig, ModelFiles, PublishedMetadata, SupabaseFirebase
from .external import Bandit, Checkov, Gitleaks, ModelScan, OSVScanner, PickleScan, Semgrep, TrivyFS


def all_scanners() -> list[Scanner]:
    return [
        Gitleaks(), ClientSecrets(), SupabaseFirebase(), PublishedMetadata(),                       # Phase 1
        OSVScanner(), DependencyHygiene(), MCPConfig(), ModelFiles(), PickleScan(), ModelScan(),  # Phase 2
        Semgrep(), Bandit(),                                                   # Phase 3
        TrivyFS(), Checkov(), Infra(),                                         # Phase 6
    ]


__all__ = ["Scanner", "ScannerError", "all_scanners"]
