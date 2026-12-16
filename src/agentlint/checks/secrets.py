"""Secret and permission checks (AL010-AL012). Owned by slice s1."""

from __future__ import annotations

from ..models import CheckFunc, DiscoveredFile, Finding, ScanConfig

CHECKS: list[CheckFunc] = []
