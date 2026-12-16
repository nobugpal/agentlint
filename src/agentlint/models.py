"""Shared data contract for agentlint. Frozen at wave 0; do not change in slices."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Sequence

from . import __version__ as VERSION

__all__ = [
    "VERSION",
    "DEFAULT_MAX_TOKENS",
    "Severity",
    "FileKind",
    "DiscoveredFile",
    "Finding",
    "ScanConfig",
    "CheckFunc",
    "estimate_tokens",
    "finding_sort_key",
]

DEFAULT_MAX_TOKENS = 2000


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


class FileKind(str, Enum):
    RULES = "rules"
    SKILL = "skill"
    MCP = "mcp"
    SETTINGS = "settings"


@dataclass(frozen=True)
class DiscoveredFile:
    path: Path  # absolute path on disk
    rel_path: str  # path relative to scan root, POSIX separators
    kind: FileKind
    text: str  # decoded text (utf-8-sig, errors="replace")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    message: str
    path: str  # rel_path of the file, POSIX separators
    line: int = 1  # 1-based
    column: int = 1  # 1-based
    snippet: str = ""


@dataclass(frozen=True)
class ScanConfig:
    root: Path
    max_tokens: int = DEFAULT_MAX_TOKENS


CheckFunc = Callable[[Sequence[DiscoveredFile], ScanConfig], list[Finding]]


def estimate_tokens(text: str) -> int:
    """Rough token estimate: ~4 characters per token; 0 for empty text."""
    return (len(text) + 3) // 4


def finding_sort_key(f: Finding) -> tuple:
    return (f.path, f.line, f.column, f.rule, f.message)
