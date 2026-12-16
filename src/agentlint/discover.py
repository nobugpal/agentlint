"""Rule-file discovery interface. Owned by slice s1 (stub here so the package imports)."""

from __future__ import annotations

from pathlib import Path

from .models import DiscoveredFile

__all__ = ["SKIP_DIRS", "discover_files"]

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        "target",
    }
)


def discover_files(root: Path) -> list[DiscoveredFile]:
    """Return discovered agent rule/config files sorted by rel_path.

    Stub: slice s1 replaces this implementation. The stub returns no files so
    the CLI can run before slice s1 merges.
    """
    return []
