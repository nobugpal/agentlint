"""Security checks (AL001-AL003). Owned by slice s1."""

from __future__ import annotations

from ..models import CheckFunc, DiscoveredFile, Finding, ScanConfig

CHECKS: list[CheckFunc] = []
