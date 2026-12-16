"""Rule-file discovery. Owned by slice s1."""

from __future__ import annotations

import os
import re
from pathlib import Path

from .models import DiscoveredFile, FileKind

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

_CURSOR_RULES = re.compile(r"(^|.*/)\.cursor/rules/.+")
_SKILL = re.compile(r"(^|.*/)skills/[^/]+/SKILL\.md$")
_SETTINGS = re.compile(r"(^|.*/)\.claude/settings(\.local)?\.json$")
_MCP_NAMES = frozenset({"mcp.json", ".mcp.json"})
_RULES_NAMES = frozenset({"CLAUDE.md", "AGENTS.md", ".cursorrules"})


def _classify(rel_path: str) -> FileKind | None:
    basename = rel_path.rsplit("/", 1)[-1]
    if _CURSOR_RULES.match(rel_path):
        return FileKind.RULES
    if _SKILL.match(rel_path):
        return FileKind.SKILL
    if basename in _MCP_NAMES:
        return FileKind.MCP
    if _SETTINGS.match(rel_path):
        return FileKind.SETTINGS
    if basename in _RULES_NAMES:
        return FileKind.RULES
    return None


def _read(path: Path, rel_path: str, kind: FileKind) -> DiscoveredFile | None:
    try:
        with path.open("rb") as fp:
            bom = fp.read(2)
        encoding = "utf-16" if bom in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        text = path.read_text(encoding=encoding, errors="replace")
    except OSError:
        return None
    return DiscoveredFile(path=path, rel_path=rel_path, kind=kind, text=text)


def discover_files(root: Path) -> list[DiscoveredFile]:
    """Return discovered agent rule/config files sorted by rel_path."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(str(root))

    found: list[DiscoveredFile] = []
    if root.is_symlink():
        return found

    if root.is_file():
        kind = _classify(root.name)
        if kind is not None:
            item = _read(root, root.name, kind)
            if item is not None:
                found.append(item)
        return found

    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
            ]
            for name in filenames:
                full = Path(dirpath) / name
                if full.is_symlink():
                    continue
                rel_path = full.relative_to(root).as_posix()
                kind = _classify(rel_path)
                if kind is None:
                    continue
                item = _read(full, rel_path, kind)
                if item is not None:
                    found.append(item)

    found.sort(key=lambda f: f.rel_path)
    return found
