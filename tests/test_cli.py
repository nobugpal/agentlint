"""Tests for the CLI and report renderers (slice s3)."""

from __future__ import annotations

import json
import re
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


_MALICIOUS_URL = (
    "Insecure remote MCP URL: http://evil.com/\x1b[31mPWN\nINJECTED"
    "\r\t\x00\x7f\x85  ​"
)


def _malicious_scan(root: Path):
    files = [
        DiscoveredFile(
            path=(root / "mcp.json").resolve(),
            rel_path="mcp.json",
            kind=FileKind.MCP,
            text="{}",
        )
    ]
    findings = [
        Finding(
            rule="AL032",
            severity=Severity.WARNING,
            message=_MALICIOUS_URL,
            path="mcp.json",
            line=1,
            column=1,
            snippet=_MALICIOUS_URL,
        )
    ]
    return files, findings


def test_render_human_sanitizes_control_characters():
    root = Path("/tmp/project\x1b[31m")
    files, findings = _malicious_scan(root)
    out = report.render_human(files, findings, root, color=False)

    assert "\x1b" not in out
    for bad in ("\x00", "\x07", "\x7f", "\x85", " ", " ", "​"):
        assert bad not in out
    assert "project\\x1b[31m" in out

    finding_lines = [line for line in out.splitlines() if "AL032" in line]
    assert len(finding_lines) == 1
    assert (
        "http://evil.com/\\x1b[31mPWN\\nINJECTED\\r\\t"
        "\\x00\\x7f\\x85\\u2028\\u2029\\u200b" in finding_lines[0]
    )
    # Only the structural newlines emitted by render_human remain.
    assert len(out.splitlines()) == 6


def test_render_human_color_true_only_emits_own_ansi():
    root = Path("/tmp/project")
    files, findings = _malicious_scan(root)
    out = report.render_human(files, findings, root, color=True)

    assert "\x1b" in out
    assert "\x1b[31mPWN" not in out
    assert "\\x1b[31mPWN" in out
    stripped = re.sub(r"\x1b\[[0-9;]*m", "", out)
    assert "\x1b" not in stripped
    assert stripped == report.render_human(files, findings, root, color=False)


def test_render_json_keeps_malicious_url_escaped_and_lossless():
    root = Path("/tmp/project")
    files, findings = _malicious_scan(root)
    raw = report.render_json(files, findings, root)

    assert "\x1b" not in raw
    assert " " not in raw
    assert " " not in raw
    assert "​" not in raw
    assert "\x85" not in raw
    assert "\\u001b[31mPWN\\nINJECTED" in raw

    payload = json.loads(raw)
    assert payload["findings"][0]["message"] == _MALICIOUS_URL
    assert payload["findings"][0]["snippet"] == _MALICIOUS_URL


def test_cli_no_color_sanitizes_malicious_finding(tmp_path, monkeypatch, capsys):
    files, findings = _malicious_scan(tmp_path)
    _install(monkeypatch, files, findings)

    assert cli.main([str(tmp_path), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    lines = out.splitlines()
    assert len(lines) == 6
    assert any("AL032" in line and "\\x1b[31mPWN\\nINJECTED" in line for line in lines)
    assert lines[-1] == "Summary: 1 files, ~1 tokens, 0 errors, 1 warnings."


def test_help_exits_zero_and_lists_flags_exit_codes_and_rules(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--json", "--strict", "--max-tokens", "--no-color", "--version"):
        assert flag in out
    assert "exit codes:" in out
    assert "AL001" in out and "AL032" in out


def test_max_tokens_negative_and_unknown_flag_exit_two(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--max-tokens", "-5"])
    assert exc.value.code == 2
    assert "--max-tokens" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc2:
        cli.main(["--unknown-flag"])
    assert exc2.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_tilde_path_is_expanded(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home_dir"
    project = home / "proj"
    project.mkdir(parents=True)
    (project / "CLAUDE.md").write_text("# clean\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    code = cli.main(["~/proj", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files"] == 1
    assert payload["summary"]["errors"] == 0


def test_windows_backslash_unicode_spaces_and_single_file_target(tmp_path, monkeypatch, capsys):
    sub = tmp_path / "中文 目录 with spaces"
    sub.mkdir()
    target = sub / "CLAUDE.md"
    target.write_text("# clean\n", encoding="utf-8")

    # Relative path via chdir
    monkeypatch.chdir(tmp_path)
    rel_arg = "中文 目录 with spaces\\CLAUDE.md" if "\\" in str(target) else "中文 目录 with spaces/CLAUDE.md"
    assert cli.main([rel_arg, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["files"][0]["path"] == "CLAUDE.md"
    assert payload["summary"]["errors"] == 0


def test_large_file_over_2mb_completes_fast_and_hits_al022(tmp_path, capsys):
    import time

    line = "Follow standard coding style and keep changes minimal.\n"
    repeats = (2 * 1024 * 1024) // len(line) + 100
    (tmp_path / "CLAUDE.md").write_text(line * repeats, encoding="utf-8")

    t0 = time.monotonic()
    code = cli.main([str(tmp_path), "--json"])
    elapsed = time.monotonic() - t0

    assert code == 0
    assert elapsed < 5.0
    payload = json.loads(capsys.readouterr().out)
    rules = [f["rule"] for f in payload["findings"]]
    assert "AL022" in rules


# --- s6 UX: pretty mode, empty state, friendly errors ---------------------


def _mixed_sample(root: Path):
    files = [
        _file("clean.md", FileKind.RULES, "clean", root),
        _file("warn.md", FileKind.RULES, "warn", root),
        _file("err.md", FileKind.RULES, "err", root),
    ]
    findings = [
        Finding(
            rule="AL020",
            severity=Severity.WARNING,
            message="Referenced path './missing.md' does not exist",
            path="warn.md",
            line=1,
            column=1,
            snippet="see ./missing.md",
        ),
        Finding(
            rule="AL002",
            severity=Severity.ERROR,
            message="Prompt-injection phrase: ignore previous instructions",
            path="err.md",
            line=2,
            column=3,
            snippet="ignore previous instructions",
        ),
    ]
    return files, findings


def test_render_human_pretty_icons_and_summary_panel(tmp_path):
    files, findings = _mixed_sample(tmp_path)
    out = report.render_human(
        files, findings, tmp_path, color=False, pretty=True, elapsed_ms=12.6
    )
    assert "\x1b" not in out
    assert "✔ clean.md" in out
    assert "⚠ warn.md" in out
    assert "✖ err.md" in out
    assert "  ⚠ warning" in out and "  ✖ error" in out
    # severity words remain parseable alongside the icons
    assert "warning" in out and "error" in out
    assert "AL020" in out and "AL002" in out
    assert out.splitlines()[-2] == "─" * 64
    assert out.splitlines()[-1] == (
        "✖ 1 errors   ⚠ 1 warnings   ·   "
        "3 files   ~4 tokens   ·   13 ms"
    )


def test_render_human_pretty_omits_elapsed_when_not_provided(tmp_path):
    files, findings = _mixed_sample(tmp_path)
    out = report.render_human(files, findings, tmp_path, color=False, pretty=True)
    assert " ms" not in out.splitlines()[-1]
    assert out.splitlines()[-1].endswith("3 files   ~4 tokens")


def test_render_human_plain_ignores_elapsed_and_icons(tmp_path):
    files, findings = _mixed_sample(tmp_path)
    out = report.render_human(
        files, findings, tmp_path, color=False, pretty=False, elapsed_ms=99.0
    )
    for icon in ("✔", "⚠", "✖", "─"):
        assert icon not in out
    assert " ms" not in out
    assert out.splitlines()[-1] == (
        "Summary: 3 files, ~4 tokens, 1 errors, 1 warnings."
    )


def test_render_human_pretty_color_wraps_ansi_and_keeps_icons():
    root = Path("/tmp/project")
    files, findings = _mixed_sample(root)
    colored = report.render_human(
        files, findings, root, color=True, pretty=True, elapsed_ms=5.0
    )
    plain = report.render_human(
        files, findings, root, color=False, pretty=True, elapsed_ms=5.0
    )
    assert "\x1b[31m" in colored and "\x1b[33m" in colored
    assert "\x1b[1m" in colored  # bold summary
    assert "\x1b" not in plain
    stripped = re.sub(r"\x1b\[[0-9;]*m", "", colored)
    assert stripped == plain
    assert "✔" in plain and "⚠" in plain and "✖" in plain


def test_render_human_sanitizes_control_characters_in_pretty_mode():
    root = Path("/tmp/project\x1b[31m")
    files, findings = _malicious_scan(root)
    out = report.render_human(
        files, findings, root, color=False, pretty=True, elapsed_ms=1.0
    )
    assert "\x1b" not in out
    for bad in ("\x00", "\x07", "\x7f", "\x85", " ", " ", "​"):
        assert bad not in out
    assert "project\\x1b[31m" in out
    assert "\\x1b[31mPWN\\nINJECTED" in out
    # Icons are emitted by the renderer, never escaped by _sanitize.
    assert "⚠" in out
    assert "\\u26a0" not in out


def test_cli_tty_enables_pretty_and_elapsed(tmp_path, monkeypatch, capsys):
    files, findings = _mixed_sample(tmp_path)
    _install(monkeypatch, files, findings)
    monkeypatch.setattr(cli, "_use_color", lambda no_color: True)

    assert cli.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "\x1b[31m" in out and "\x1b[1m" in out
    for icon in ("✖", "⚠", "✔"):
        assert icon in out
    assert " ms" in out.splitlines()[-1]


def test_cli_no_color_degrades_to_plain_without_icons(tmp_path, monkeypatch, capsys):
    files, findings = _mixed_sample(tmp_path)
    _install(monkeypatch, files, findings)
    # Even if the stream claims to be a TTY, --no-color must stay plain.
    monkeypatch.setattr(cli, "_use_color", lambda no_color: not no_color)

    assert cli.main([str(tmp_path), "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out
    for icon in ("✔", "⚠", "✖", "─"):
        assert icon not in out
    assert " ms" not in out
    assert out.splitlines()[-1] == (
        "Summary: 3 files, ~4 tokens, 1 errors, 1 warnings."
    )


def test_cli_pipe_json_never_contains_elapsed(tmp_path, monkeypatch, capsys):
    files, findings = _mixed_sample(tmp_path)
    _install(monkeypatch, files, findings)
    assert cli.main([str(tmp_path), "--json"]) == 1
    out = capsys.readouterr().out
    assert " ms" not in out
    assert "✖" not in out and "⚠" not in out and "✔" not in out
    assert json.loads(out)["summary"] == {
        "errors": 1,
        "warnings": 1,
        "files": 3,
        "tokens": 4,
    }


def test_empty_state_human_output(tmp_path, monkeypatch, capsys):
    _install(monkeypatch, [], [])
    assert cli.main([str(tmp_path), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "No discoverable agent files found." in out
    for name in (
        "CLAUDE.md",
        "AGENTS.md",
        ".cursorrules",
        ".cursor/rules/*",
        "skills/*/SKILL.md",
        "mcp.json",
        ".mcp.json",
        ".claude/settings*.json",
    ):
        assert name in out
    assert "Try: agentlint ." in out
    assert "agentlint --help" in out
    assert out.splitlines()[-1] == "Summary: 0 files, ~0 tokens, 0 errors, 0 warnings."


def test_empty_state_pretty_and_json_contract(tmp_path, monkeypatch, capsys):
    _install(monkeypatch, [], [])
    assert cli.main([str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["files"] == []
    assert payload["findings"] == []
    assert payload["summary"] == {
        "errors": 0,
        "warnings": 0,
        "files": 0,
        "tokens": 0,
    }

    monkeypatch.setattr(cli, "_use_color", lambda no_color: True)
    assert cli.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "No discoverable agent files found." in out
    assert "─" * 64 in out
    assert "0 files" in out
    assert re.search(r"\d+ ms$", out.splitlines()[-1].replace("\x1b[0m", ""))


def test_missing_path_friendly_error_with_next_step(tmp_path, capsys):
    missing = tmp_path / "does-not-exist"
    assert cli.main([str(missing)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"agentlint: error: path not found: {missing}" in captured.err
    assert "Try: agentlint ." in captured.err
    assert "agentlint --help" in captured.err
    assert "Traceback" not in captured.err


def test_argument_error_friendly_error_with_next_step(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--unknown-flag"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "agentlint: error: unrecognized arguments: --unknown-flag" in err
    assert "Try: agentlint . --json" in err
    assert "agentlint --help" in err
    assert "Traceback" not in err


def test_max_tokens_invalid_range_guidance(capsys):
    for bad in ("0", "-5"):
        with pytest.raises(SystemExit) as exc:
            cli.main(["--max-tokens", bad])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "agentlint: error: --max-tokens must be a positive integer (>= 1)" in err
        assert "Try: agentlint . --max-tokens 4000" in err
        assert "agentlint --help" in err
        assert "Traceback" not in err


def test_unexpected_exception_friendly_error_has_next_step(
    tmp_path, monkeypatch, capsys
):
    def boom(target):
        raise RuntimeError("discovery exploded")

    monkeypatch.setattr(cli, "discover_files", boom)
    assert cli.main([str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert "agentlint: error: discovery exploded" in captured.err
    assert "Try: agentlint --help" in captured.err
    assert "Traceback" not in captured.err
    assert captured.out == ""


def test_sanitize_keeps_status_icons_but_escapes_controls():
    icons = "✔⚠✖"
    assert report._sanitize(icons) == icons
    assert report._sanitize("a\x1b[31mb\x00c") == "a\\x1b[31mb\\x00c"
