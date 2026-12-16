"""Tests for the CLI and report renderers (slice s3)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentlint import cli, report
from agentlint.models import DiscoveredFile, FileKind, Finding, Severity


def _file(rel_path: str, kind: FileKind, text: str, root: Path) -> DiscoveredFile:
    return DiscoveredFile(
        path=(root / rel_path).resolve(), rel_path=rel_path, kind=kind, text=text
    )


def _install(monkeypatch, files, findings) -> None:
    monkeypatch.setattr(cli, "discover_files", lambda target: list(files))
    monkeypatch.setattr(cli, "run_all", lambda fs, config: list(findings))


def _sample(root: Path):
    files = [
        _file("b.md", FileKind.RULES, "x" * 40, root),
        _file("a.json", FileKind.MCP, "{}", root),
    ]
    findings = [
        Finding(
            rule="AL002",
            severity=Severity.ERROR,
            message="Prompt-injection phrase: ignore previous instructions",
            path="b.md",
            line=2,
            column=3,
            snippet="ignore previous instructions",
        )
    ]
    return files, findings


def test_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "agentlint 0.1.0"


def test_missing_path_returns_two_and_not_found(tmp_path, capsys):
    missing = tmp_path / "does-not-exist"
    assert cli.main([str(missing)]) == 2
    captured = capsys.readouterr()
    assert "not found" in captured.err
    assert captured.out == ""


def test_max_tokens_zero_exits_two(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--max-tokens", "0"])
    assert exc.value.code == 2
    assert "--max-tokens" in capsys.readouterr().err


def test_max_tokens_non_integer_exits_two(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--max-tokens", "abc"])
    assert exc.value.code == 2
    assert "--max-tokens" in capsys.readouterr().err


def test_json_output_schema_sorting_and_summary(tmp_path, monkeypatch, capsys):
    files, findings = _sample(tmp_path)
    _install(monkeypatch, files, findings)

    code = cli.main([str(tmp_path), "--json"])
    assert code == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out

    payload = json.loads(out)
    assert set(payload) == {"version", "root", "files", "findings", "summary"}
    assert payload["version"] == "0.1.0"
    assert payload["root"] == str(tmp_path.resolve())
    assert [f["path"] for f in payload["files"]] == ["a.json", "b.md"]
    assert payload["files"][0] == {"path": "a.json", "kind": "mcp", "tokens": 1}
    assert payload["files"][1] == {"path": "b.md", "kind": "rules", "tokens": 10}
    assert payload["summary"] == {
        "errors": 1,
        "warnings": 0,
        "files": 2,
        "tokens": 11,
    }
    finding = payload["findings"][0]
    assert set(finding) == {
        "rule",
        "severity",
        "message",
        "path",
        "line",
        "column",
        "snippet",
    }
    assert finding["rule"] == "AL002"
    assert finding["severity"] == "error"
    assert finding["path"] == "b.md"
    assert (finding["line"], finding["column"]) == (2, 3)


def test_json_escapes_hidden_format_characters(tmp_path, monkeypatch, capsys):
    files = [_file("CLAUDE.md", FileKind.RULES, "hello​world", tmp_path)]
    findings = [
        Finding(
            rule="AL001",
            severity=Severity.ERROR,
            message="Hidden Unicode character U+200B",
            path="CLAUDE.md",
            line=1,
            column=6,
            snippet="hello​world",
        )
    ]
    _install(monkeypatch, files, findings)
    assert cli.main([str(tmp_path), "--json"]) == 1
    out = capsys.readouterr().out
    assert "​" not in out
    assert "\\u200b" in out
    assert json.loads(out)["findings"][0]["snippet"] == "hello​world"


def test_exit_code_error_is_one(tmp_path, monkeypatch):
    files, findings = _sample(tmp_path)
    _install(monkeypatch, files, findings)
    assert cli.main([str(tmp_path)]) == 1


def test_exit_code_warning_only_is_zero_without_strict(tmp_path, monkeypatch, capsys):
    files = [_file("CLAUDE.md", FileKind.RULES, "see ./missing.md", tmp_path)]
    findings = [
        Finding(
            rule="AL020",
            severity=Severity.WARNING,
            message="Referenced path not found: ./missing.md",
            path="CLAUDE.md",
            line=1,
            column=5,
            snippet="see ./missing.md",
        )
    ]
    _install(monkeypatch, files, findings)

    assert cli.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "AL020" in out
    assert "CLAUDE.md:1:5" in out


def test_exit_code_warning_only_is_one_with_strict(tmp_path, monkeypatch):
    files = [_file("CLAUDE.md", FileKind.RULES, "see ./missing.md", tmp_path)]
    findings = [
        Finding(
            rule="AL020",
            severity=Severity.WARNING,
            message="Referenced path not found: ./missing.md",
            path="CLAUDE.md",
        )
    ]
    _install(monkeypatch, files, findings)
    assert cli.main([str(tmp_path), "--strict"]) == 1


def test_human_output_format_clean(tmp_path, monkeypatch, capsys):
    files = [
        _file("AGENTS.md", FileKind.RULES, "a" * 40, tmp_path),
        _file("mcp.json", FileKind.MCP, "{}", tmp_path),
    ]
    _install(monkeypatch, files, [])

    assert cli.main([str(tmp_path), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    lines = out.splitlines()
    assert lines[0] == f"agentlint 0.1.0 - {tmp_path.resolve()}"
    assert "AGENTS.md (rules, ~10 tokens)" in lines
    assert "mcp.json (mcp, ~1 tokens)" in lines
    assert "  ok" in lines
    assert "No issues found." in lines
    assert lines[-1] == "Summary: 2 files, ~11 tokens, 0 errors, 0 warnings."


def test_human_output_finding_line(tmp_path, monkeypatch, capsys):
    files, findings = _sample(tmp_path)
    _install(monkeypatch, files, findings)
    cli.main([str(tmp_path), "--no-color"])
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert (
        "  error  AL002  b.md:2:3  "
        "Prompt-injection phrase: ignore previous instructions" in out
    )
    assert "No issues found." not in out
    assert out.splitlines()[-1] == "Summary: 2 files, ~11 tokens, 1 errors, 0 warnings."


def test_render_human_color_flag():
    root = Path("/tmp/project")
    files = [
        DiscoveredFile(
            path=root / "CLAUDE.md",
            rel_path="CLAUDE.md",
            kind=FileKind.RULES,
            text="hello",
        )
    ]
    findings = [
        Finding(
            rule="AL001",
            severity=Severity.ERROR,
            message="Hidden Unicode character U+200B",
            path="CLAUDE.md",
            line=1,
            column=1,
            snippet="hello",
        )
    ]
    colored = report.render_human(files, findings, root, color=True)
    plain = report.render_human(files, findings, root, color=False)
    assert "\x1b" in colored
    assert "\x1b" not in plain
    assert "error" in colored and "AL001" in colored


def test_repeat_runs_are_identical(tmp_path, monkeypatch, capsys):
    files, findings = _sample(tmp_path)
    _install(monkeypatch, files, findings)
    cli.main([str(tmp_path), "--json"])
    first = capsys.readouterr().out
    cli.main([str(tmp_path), "--json"])
    second = capsys.readouterr().out
    assert first == second


def test_unexpected_exception_returns_two_without_all_green(
    tmp_path, monkeypatch, capsys
):
    def boom(target):
        raise RuntimeError("discovery exploded")

    monkeypatch.setattr(cli, "discover_files", boom)
    code = cli.main([str(tmp_path)])
    assert code == 2
    captured = capsys.readouterr()
    assert "discovery exploded" in captured.err
    assert "No issues found." not in captured.out
    assert "Summary:" not in captured.out
