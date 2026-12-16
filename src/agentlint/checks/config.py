"""Config / MCP checks (AL030-AL032). Owned by slice s2."""

from __future__ import annotations

from ..models import CheckFunc, DiscoveredFile, Finding, ScanConfig

CHECKS: list[CheckFunc] = []
