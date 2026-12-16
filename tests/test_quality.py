"""Tests for engineering-quality checks (AL020-AL022)."""

from __future__ import annotations

from pathlib import Path

from agentlint.checks import quality, run_all
from agentlint.models import DiscoveredFile, FileKind, ScanConfig, Severity, estimate_tokens


def _make_file(
    root: Path,
    rel_path: str,
    text: str,
    kind: FileKind = FileKind.RULES,
) -> DiscoveredFile:
    abs_path = root / rel_path
    abs_path.parent.mkdir(parents=True, exist_ok=True)
    abs_path.write_text(text, encoding="utf-8")
    return DiscoveredFile(path=abs_path, rel_path=rel_path, kind=kind, text=text)


def test_checks_exported() -> None:
    assert len(quality.CHECKS) == 3


def test_al020_missing_relative_paths_warn(tmp_path: Path) -> None:
    content = (
        "See [guide](docs/missing.md) for details.\n"
        "Also check `@docs/other.md`, `./nope.py`, and `missing_dir/`.\n"
    )
    f = _make_file(tmp_path, "CLAUDE.md", content, FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_dead_paths([f], cfg)
    assert len(findings) == 4
    assert all(item.rule == "AL020" for item in findings)
    assert all(item.severity == Severity.WARNING for item in findings)
    assert "docs/missing.md" in findings[0].message
    assert findings[0].line == 1
    assert findings[0].column == content.index("docs/missing.md") + 1
    assert "@docs/other.md" in findings[1].message
    assert "./nope.py" in findings[2].message
    assert "missing_dir/" in findings[3].message


def test_al020_existing_paths_relative_to_file_or_root_pass(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "x.md").write_text("# x\n", encoding="utf-8")
    (tmp_path / "skills" / "demo").mkdir(parents=True)
    (tmp_path / "skills" / "demo" / "local.md").write_text("# local\n", encoding="utf-8")

    skill_text = (
        "Read [local](./local.md) and [root-doc](docs/x.md).\n"
        "Inline: `@docs/x.md`, `./local.md`, `docs/`.\n"
    )
    f = _make_file(tmp_path, "skills/demo/SKILL.md", skill_text, FileKind.SKILL)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_dead_paths([f], cfg)
    assert findings == []


def test_al020_anti_examples_do_not_trigger(tmp_path: Path) -> None:
    content = "\n".join(
        [
            "URL link: [site](https://example.com/x.md)",
            "URL inline: `https://example.com/x.md`",
            "Anchor: [x](#anchor)",
            "Command: `npm install`",
            "Glob: `src/**/*.ts`",
            "Code call: `os.path.join(a, b)`",
            "Slash words: `and/or` and `TCP/IP`",
            "Version: `1.2.3`",
            "Abs path: `/etc/hosts` and [hosts](/etc/hosts)",
            "Home path: `~/.ssh/id_rsa` and [key](~/.ssh/id_rsa)",
            "Placeholder: `<your-file>.md` and [p](<your-file>.md)",
            "Env file not in ext set: `.env`",
            "Mailto: [mail](mailto:user@example.com)",
        ]
    )
    f = _make_file(tmp_path, "CLAUDE.md", content, FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_dead_paths([f], cfg)
    assert findings == []


def test_al020_dedup_same_line_and_snippet_limit(tmp_path: Path) -> None:
    long_prefix = "a" * 130
    content = f"{long_prefix} [a](missing.md) and `missing.md`\n"
    f = _make_file(tmp_path, "CLAUDE.md", content, FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_dead_paths([f], cfg)
    assert len(findings) == 1
    assert len(findings[0].snippet) <= 120


def test_al020_ignores_mcp_and_settings(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "mcp.json", '{"note": "`missing.md`"}', FileKind.MCP)
    cfg = ScanConfig(root=tmp_path)
    assert quality.check_dead_paths([f], cfg) == []


def test_al021_cross_file_opposite_polarity_conflicts(tmp_path: Path) -> None:
    f1 = _make_file(tmp_path, "AGENTS.md", "Use npm for all packages.\n", FileKind.RULES)
    f2 = _make_file(tmp_path, "CLAUDE.md", "Never use npm in this repo.\n", FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_conflicting_instructions([f2, f1], cfg)
    assert len(findings) == 1
    item = findings[0]
    assert item.rule == "AL021"
    assert item.severity == Severity.WARNING
    assert item.path == "CLAUDE.md"
    assert item.line == 1
    assert "Conflicting instruction" in item.message
    assert "AGENTS.md:1" in item.message
    assert "Use npm" in item.message
    assert "Never use npm" in item.message


def test_al021_same_file_different_positive_conflicts(tmp_path: Path) -> None:
    content = "Use spaces for formatting.\nAlways use tabs in TS files.\n"
    f = _make_file(tmp_path, "CLAUDE.md", content, FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_conflicting_instructions([f], cfg)
    assert len(findings) == 1
    assert findings[0].line == 2
    assert "CLAUDE.md:1" in findings[0].message


def test_al021_different_files_different_positive_no_conflict(tmp_path: Path) -> None:
    f1 = _make_file(tmp_path, "AGENTS.md", "Use npm here.\n", FileKind.RULES)
    f2 = _make_file(tmp_path, "CLAUDE.md", "Use pnpm here.\n", FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    assert quality.check_conflicting_instructions([f1, f2], cfg) == []


def test_al021_same_value_same_polarity_no_conflict(tmp_path: Path) -> None:
    f1 = _make_file(tmp_path, "AGENTS.md", "Use npm.\n", FileKind.RULES)
    f2 = _make_file(tmp_path, "CLAUDE.md", "Always use npm.\n", FileKind.RULES)
    cfg = ScanConfig(root=tmp_path)

    assert quality.check_conflicting_instructions([f1, f2], cfg) == []


def test_al021_all_groups_and_negation_not_self_conflicting(tmp_path: Path) -> None:
    content = "\n".join(
        [
            "Respond in English.",
            "Do not respond in English.",
            "Use single quotes.",
            "Always use double quotes.",
            "Max line length 80.",
            "Limit line length to 120.",
        ]
    )
    f = _make_file(tmp_path, "skills/s/SKILL.md", content, FileKind.SKILL)
    cfg = ScanConfig(root=tmp_path)

    findings = quality.check_conflicting_instructions([f], cfg)
    assert len(findings) == 3
    assert [item.line for item in findings] == [2, 4, 6]


def test_al022_token_budget_boundary(tmp_path: Path) -> None:
    max_tokens = 10
    exact_text = "x" * (max_tokens * 4)
    over_text = "x" * (max_tokens * 4 + 1)

    assert estimate_tokens(exact_text) == max_tokens
    assert estimate_tokens(over_text) == max_tokens + 1

    f_exact = _make_file(tmp_path, "CLAUDE.md", exact_text, FileKind.RULES)
    cfg = ScanConfig(root=tmp_path, max_tokens=max_tokens)
    assert quality.check_token_budget([f_exact], cfg) == []

    f_over = _make_file(tmp_path, "AGENTS.md", over_text, FileKind.RULES)
    findings = quality.check_token_budget([f_over], cfg)
    assert len(findings) == 1
    item = findings[0]
    assert item.rule == "AL022"
    assert item.severity == Severity.WARNING
    assert item.line == 1
    assert item.column == 1
    assert "token budget" in item.message
    assert str(max_tokens + 1) in item.message
    assert str(max_tokens) in item.message


def test_al022_only_rules_and_skill(tmp_path: Path) -> None:
    big = "x" * 200
    f_mcp = _make_file(tmp_path, "mcp.json", big, FileKind.MCP)
    f_settings = _make_file(tmp_path, ".claude/settings.json", big, FileKind.SETTINGS)
    cfg = ScanConfig(root=tmp_path, max_tokens=10)

    assert quality.check_token_budget([f_mcp, f_settings], cfg) == []


def test_run_all_includes_quality_checks(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "CLAUDE.md", "[bad](nope.md)\n", FileKind.RULES)
    findings = run_all([f], ScanConfig(root=tmp_path))
    assert any(item.rule == "AL020" for item in findings)
