from __future__ import annotations

import os
import pathlib
import pytest

from agentlint.discover import SKIP_DIRS, discover_files
from agentlint.models import DiscoveredFile, FileKind


def _write(root: pathlib.Path, rel: str, content: str = "hello\n", encoding: str = "utf-8") -> pathlib.Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode(encoding))
    return path


def test_empty_directory_returns_empty_list(tmp_path):
    assert discover_files(tmp_path) == []


def test_nonexistent_root_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        discover_files(tmp_path / "does-not-exist")


def test_discovers_all_six_kinds(tmp_path):
    _write(tmp_path, "CLAUDE.md", "# rules\n")
    _write(tmp_path, "AGENTS.md", "# agents\n")
    _write(tmp_path, ".cursorrules", "rules\n")
    _write(tmp_path, ".cursor/rules/python.mdc", "cursor rule\n")
    _write(tmp_path, "nested/skills/release-notes/SKILL.md", "skill\n")
    _write(tmp_path, "mcp.json", "{}\n")
    _write(tmp_path, "sub/.mcp.json", "{}\n")
    _write(tmp_path, ".claude/settings.json", "{}\n")
    _write(tmp_path, "sub/.claude/settings.local.json", "{}\n")
    _write(tmp_path, "README.md", "not a rule file\n")

    found = discover_files(tmp_path)
    got = {f.rel_path: f.kind for f in found}
    assert got == {
        ".claude/settings.json": FileKind.SETTINGS,
        ".cursor/rules/python.mdc": FileKind.RULES,
        ".cursorrules": FileKind.RULES,
        "AGENTS.md": FileKind.RULES,
        "CLAUDE.md": FileKind.RULES,
        "mcp.json": FileKind.MCP,
        "nested/skills/release-notes/SKILL.md": FileKind.SKILL,
        "sub/.claude/settings.local.json": FileKind.SETTINGS,
        "sub/.mcp.json": FileKind.MCP,
    }


def test_skill_pattern_requires_skills_dir_and_skill_md(tmp_path):
    _write(tmp_path, "skills/foo/SKILL.md", "ok\n")
    _write(tmp_path, "skills/foo/README.md", "not a skill\n")
    _write(tmp_path, "skills/foo/bar/SKILL.md", "nested too deep\n")
    _write(tmp_path, "skills/SKILL.md", "missing skill dir\n")
    found = discover_files(tmp_path)
    assert [f.rel_path for f in found] == ["skills/foo/SKILL.md"]
    assert found[0].kind == FileKind.SKILL


def test_results_sorted_by_rel_path(tmp_path):
    _write(tmp_path, "z/CLAUDE.md")
    _write(tmp_path, "a/AGENTS.md")
    _write(tmp_path, "mcp.json")
    _write(tmp_path, "b/.cursorrules")
    rels = [f.rel_path for f in discover_files(tmp_path)]
    assert rels == sorted(rels)
    assert rels == ["a/AGENTS.md", "b/.cursorrules", "mcp.json", "z/CLAUDE.md"]


def test_skips_noise_directories(tmp_path):
    for d in SKIP_DIRS:
        _write(tmp_path, f"{d}/CLAUDE.md", f"in {d}\n")
    _write(tmp_path, "CLAUDE.md", "real\n")
    found = discover_files(tmp_path)
    assert [f.rel_path for f in found] == ["CLAUDE.md"]


def test_paths_use_posix_separators_and_absolute_disk_paths(tmp_path):
    _write(tmp_path, "nested/dir/AGENTS.md")
    (f,) = discover_files(tmp_path)
    assert f.rel_path == "nested/dir/AGENTS.md"
    assert f.path.is_absolute()
    assert f.path == tmp_path / "nested" / "dir" / "AGENTS.md"


def test_single_file_target_uses_filename_as_rel_path(tmp_path):
    target = _write(tmp_path, "some/deep/CLAUDE.md", "# hi\n")
    found = discover_files(target)
    assert len(found) == 1
    assert found[0].rel_path == "CLAUDE.md"
    assert found[0].kind == FileKind.RULES
    assert found[0].text == "# hi\n"


def test_single_file_target_unrecognized_returns_empty(tmp_path):
    target = _write(tmp_path, "notes.txt", "hello\n")
    assert discover_files(target) == []


def test_single_file_target_mcp(tmp_path):
    target = _write(tmp_path, "mcp.json", '{"mcpServers": {}}')
    (f,) = discover_files(target)
    assert f.kind == FileKind.MCP
    assert f.rel_path == "mcp.json"


def test_utf8_bom_is_stripped(tmp_path):
    (tmp_path / "CLAUDE.md").write_bytes("﻿# Title\n".encode("utf-8"))
    (f,) = discover_files(tmp_path)
    assert f.text == "# Title\n"
    assert not f.text.startswith("﻿")


def test_invalid_bytes_are_replaced_not_crashing(tmp_path):
    (tmp_path / "CLAUDE.md").write_bytes(b"ok \xff\xfe bad\n")
    (f,) = discover_files(tmp_path)
    assert "�" in f.text
    assert f.text.startswith("ok ")
    assert f.text.endswith(" bad\n")


def test_oserror_while_reading_is_skipped(tmp_path, monkeypatch):
    _write(tmp_path, "AGENTS.md", "ok\n")
    _write(tmp_path, "CLAUDE.md", "boom\n")
    original = pathlib.Path.read_text

    def flaky_read(self, *args, **kwargs):
        if self.name == "CLAUDE.md":
            raise PermissionError("denied")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "read_text", flaky_read)
    found = discover_files(tmp_path)
    assert [f.rel_path for f in found] == ["AGENTS.md"]


def test_symlinked_files_and_directories_are_skipped(tmp_path, monkeypatch):
    _write(tmp_path, "real/CLAUDE.md", "real\n")
    _write(tmp_path, "linkdir/CLAUDE.md", "linked dir content\n")
    _write(tmp_path, "link.md", "ignore\n")
    _write(tmp_path, "AGENTS.md", "agents\n")

    real_islink = pathlib.Path.is_symlink
    real_os_islink = os.path.islink

    def fake_is_symlink(self):
        if self.name in {"link.md", "linkdir"}:
            return True
        return real_os_islink(self)

    def fake_os_islink(path):
        if os.path.basename(str(path)) == "linkdir":
            return True
        return real_os_islink(path)

    monkeypatch.setattr(pathlib.Path, "is_symlink", fake_is_symlink)
    monkeypatch.setattr(os.path, "islink", fake_os_islink)
    found = discover_files(tmp_path)
    assert [f.rel_path for f in found] == ["AGENTS.md", "real/CLAUDE.md"]


def test_symlinked_root_returns_empty(tmp_path, monkeypatch):
    _write(tmp_path, "CLAUDE.md", "x\n")
    monkeypatch.setattr(pathlib.Path, "is_symlink", lambda self: True)
    assert discover_files(tmp_path) == []


def test_discovered_file_fields(tmp_path):
    p = _write(tmp_path, ".cursorrules", "some rule\n")
    (f,) = discover_files(tmp_path)
    assert isinstance(f, DiscoveredFile)
    assert f.path == p
    assert f.text == "some rule\n"


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_bom_files_are_decoded_cleanly(tmp_path, encoding):
    bom = b"\xff\xfe" if encoding == "utf-16-le" else b"\xfe\xff"
    content = "# 中文规则\nUse spaces.\n"
    (tmp_path / "CLAUDE.md").write_bytes(bom + content.encode(encoding))
    (f,) = discover_files(tmp_path)
    assert f.text == content
    assert "\ufffd" not in f.text


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xef\xbb\xbf",
        b"\xff\xfe",
        b"\xfe\xff",
    ],
)
def test_empty_and_bom_only_files_do_not_crash(tmp_path, raw):
    (tmp_path / "CLAUDE.md").write_bytes(raw)
    (f,) = discover_files(tmp_path)
    assert f.text == ""


def test_unicode_and_spaces_in_directory_path(tmp_path):
    target = tmp_path / "项目 目录 with spaces"
    _write(target, "skills/中文技能/SKILL.md", "# skill\n")
    (f,) = discover_files(target)
    assert f.rel_path == "skills/中文技能/SKILL.md"
    assert f.kind == FileKind.SKILL


def test_basename_case_sensitivity_exact_match(tmp_path):
    _write(tmp_path, "claude.md", "lowercase\n")
    _write(tmp_path, "AGENTS.md", "exact\n")
    found = discover_files(tmp_path)
    assert [f.rel_path for f in found] == ["AGENTS.md"]
