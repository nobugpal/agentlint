"""Check registry. Each checks/<module>.py exposes ``CHECKS: list[CheckFunc]``."""

from __future__ import annotations

from typing import Sequence

from ..models import CheckFunc, DiscoveredFile, Finding, ScanConfig, finding_sort_key
from . import config, quality, secrets, security

MODULES = (security, secrets, quality, config)


def registered_checks() -> list[CheckFunc]:
    checks: list[CheckFunc] = []
    for module in MODULES:
        checks.extend(getattr(module, "CHECKS", []))
    return checks


def run_all(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for check in registered_checks():
        findings.extend(check(files, config))
    findings.sort(key=finding_sort_key)
    return findings
