"""Engineering-quality checks (AL020-AL022). Owned by slice s2."""

from __future__ import annotations

from ..models import CheckFunc, DiscoveredFile, Finding, ScanConfig

CHECKS: list[CheckFunc] = []
