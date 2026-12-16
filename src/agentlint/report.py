"""Report rendering: JSON payload and human-readable output. Owned by slice s3."""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path
from typing import Sequence

from .models import (
    VERSION,
    DiscoveredFile,
    Finding,
    Severity,
    estimate_tokens,
    finding_sort_key,
)

__all__ = ["build_payload", "render_json", "render_human"]

_RESET = "\x1b[0m"
_RED = "\x1b[31m"
_YELLOW = "\x1b[33m"
_GREEN = "\x1b[32m"
_BOLD = "\x1b[1m"

_ICON_CLEAN = "✔"  # ✔
_ICON_WARN = "⚠"   # ⚠
_ICON_ERROR = "✖"  # ✖
_RULE_CHAR = "─"   # ─

_SUPPORTED_FILES = (
    "CLAUDE.md, AGENTS.md, .cursorrules, .cursor/rules/*, "
    "skills/*/SKILL.md, mcp.json, .mcp.json, .claude/settings*.json"
)

_VISIBLE_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _root_str(root: Path | str) -> str:
    return str(Path(root).resolve())


def _sanitize(text: str) -> str:
    """Escape control/invisible characters from scanned content for terminals.

    C0/C1 control characters, DEL, format characters, surrogates, and
    line/paragraph separators are replaced with readable escape sequences so
    a single finding always occupies exactly one output line and scanned
    content can never inject terminal escapes.
    """
    out: list[str] = []
    for ch in text:
        escaped = _VISIBLE_ESCAPES.get(ch)
        if escaped is not None:
            out.append(escaped)
            continue
        category = unicodedata.category(ch)
        if category not in _UNSAFE_CATEGORIES:
            out.append(ch)
            continue
        cp = ord(ch)
        if category == "Cc" and cp <= 0xFF:
            out.append(f"\\x{cp:02x}")
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(f"\\U{cp:08x}")
    return "".join(out)


def _file_sort_key(entry: DiscoveredFile) -> str:
    return entry.rel_path


def build_payload(
    files: Sequence[DiscoveredFile],
    findings: Sequence[Finding],
    root: Path | str,
) -> dict:
    """Build the machine-readable JSON payload described in spec §3."""
    ordered_files = sorted(files, key=_file_sort_key)
    ordered_findings = sorted(findings, key=finding_sort_key)

    file_entries = [
        {
            "path": f.rel_path,
            "kind": f.kind.value,
            "tokens": estimate_tokens(f.text),
        }
        for f in ordered_files
    ]
    finding_entries = [
        {
            "rule": f.rule,
            "severity": f.severity.value,
            "message": f.message,
            "path": f.path,
            "line": f.line,
            "column": f.column,
            "snippet": f.snippet,
        }
        for f in ordered_findings
    ]
    total_tokens = sum(entry["tokens"] for entry in file_entries)
    errors = sum(1 for f in ordered_findings if f.severity == Severity.ERROR)
    warnings = sum(1 for f in ordered_findings if f.severity == Severity.WARNING)

    return {
        "version": VERSION,
        "root": _root_str(root),
        "files": file_entries,
        "findings": finding_entries,
        "summary": {
            "errors": errors,
            "warnings": warnings,
            "files": len(file_entries),
            "tokens": total_tokens,
        },
    }


def _escape_format_chars(text: str) -> str:
    """Escape Unicode format characters (Cf) as JSON \\uXXXX sequences.

    ``json.dumps(..., ensure_ascii=False)`` leaves characters such as U+200B
    raw; escaping them keeps terminal output stable and satisfies the
    hidden-character output invariant.
    """
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if unicodedata.category(ch) not in _UNSAFE_CATEGORIES or cp < 0x7F:
            out.append(ch)
            continue
        if cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            cp -= 0x10000
            out.append(f"\\u{0xD800 + (cp >> 10):04x}\\u{0xDC00 + (cp & 0x3FF):04x}")
    return "".join(out)


def render_json(
    files: Sequence[DiscoveredFile],
    findings: Sequence[Finding],
    root: Path | str,
) -> str:
    """Render the JSON report (UTF-8 text, no ANSI escapes)."""
    payload = build_payload(files, findings, root)
    raw = json.dumps(payload, ensure_ascii=False, indent=2)
    return _escape_format_chars(raw)


def _paint(text: str, code: str, color: bool) -> str:
    if not color:
        return text
    return f"{code}{text}{_RESET}"


def _file_icon(findings: Sequence[Finding]) -> tuple[str, str]:
    if any(f.severity == Severity.ERROR for f in findings):
        return _ICON_ERROR, _RED
    if any(f.severity == Severity.WARNING for f in findings):
        return _ICON_WARN, _YELLOW
    return _ICON_CLEAN, _GREEN


def _empty_state_lines(root: Path | str, color: bool) -> list[str]:
    return [
        "",
        _paint("No discoverable agent files found.", _YELLOW, color),
        f"Looked in: {_sanitize(_root_str(root))}",
        "Supported files: " + _SUPPORTED_FILES,
        "Try: agentlint .    (scan the current directory)",
        "     agentlint --help    (list all flags and rules)",
    ]


def _pretty_summary(
    errors: int,
    warnings: int,
    files: int,
    tokens: int,
    elapsed_ms: float | None,
    color: bool,
) -> list[str]:
    errors_part = _paint(
        f"{_ICON_ERROR} {errors} errors", _RED if errors else _GREEN, color
    )
    warnings_part = _paint(
        f"{_ICON_WARN} {warnings} warnings", _YELLOW if warnings else _GREEN, color
    )
    line = (
        f"{errors_part}   {warnings_part}   ·   "
        f"{files} files   ~{tokens} tokens"
    )
    if elapsed_ms is not None:
        line += f"   ·   {round(elapsed_ms)} ms"
    return ["", _RULE_CHAR * 64, _paint(line, _BOLD, color)]


def render_human(
    files: Sequence[DiscoveredFile],
    findings: Sequence[Finding],
    root: Path | str,
    color: bool = False,
    pretty: bool = False,
    elapsed_ms: float | None = None,
) -> str:
    """Render the human-readable report described in spec §3.

    ``pretty`` enables TTY-oriented decoration (status icons and a summary
    panel); ``elapsed_ms`` is only rendered in pretty mode so piped output
    stays deterministic.
    """
    ordered_files = sorted(files, key=_file_sort_key)
    ordered_findings = sorted(findings, key=finding_sort_key)
    by_path: dict[str, list[Finding]] = {}
    for finding in ordered_findings:
        by_path.setdefault(finding.path, []).append(finding)

    lines: list[str] = [f"agentlint {VERSION} - {_sanitize(_root_str(root))}"]
    total_tokens = 0
    for file in ordered_files:
        tokens = estimate_tokens(file.text)
        total_tokens += tokens
        rel_path = _sanitize(file.rel_path)
        file_findings = by_path.get(file.rel_path, [])
        if pretty:
            icon, icon_code = _file_icon(file_findings)
            lines.append("")
            lines.append(
                f"{_paint(icon, icon_code, color)} "
                f"{rel_path} ({_sanitize(file.kind.value)}, ~{tokens} tokens)"
            )
        else:
            lines.append("")
            lines.append(f"{rel_path} ({_sanitize(file.kind.value)}, ~{tokens} tokens)")
        if not file_findings:
            lines.append("  " + _paint("ok", _GREEN, color))
            continue
        for finding in file_findings:
            sev_code = _RED if finding.severity == Severity.ERROR else _YELLOW
            severity = _sanitize(finding.severity.value)
            if pretty:
                icon = _ICON_ERROR if finding.severity == Severity.ERROR else _ICON_WARN
                # Pad the severity word so rule columns stay aligned.
                severity_field = _paint(f"{severity:<7}", sev_code, color)
                lines.append(
                    f"  {_paint(icon, sev_code, color)} {severity_field}  "
                    f"{_sanitize(finding.rule)}  "
                    f"{_sanitize(finding.path)}:{finding.line}:{finding.column}  "
                    f"{_sanitize(finding.message)}"
                )
            else:
                lines.append(
                    f"  {_paint(severity, sev_code, color)}  "
                    f"{_sanitize(finding.rule)}  "
                    f"{_sanitize(finding.path)}:{finding.line}:{finding.column}  "
                    f"{_sanitize(finding.message)}"
                )

    if not ordered_files:
        lines.extend(_empty_state_lines(root, color))
    elif not ordered_findings:
        lines.append("")
        lines.append(_paint("No issues found.", _GREEN, color))

    errors = sum(1 for f in ordered_findings if f.severity == Severity.ERROR)
    warnings = sum(1 for f in ordered_findings if f.severity == Severity.WARNING)
    if pretty:
        lines.extend(
            _pretty_summary(
                errors, warnings, len(ordered_files), total_tokens, elapsed_ms, color
            )
        )
    else:
        lines.append("")
        lines.append(
            f"Summary: {len(ordered_files)} files, ~{total_tokens} tokens, "
            f"{errors} errors, {warnings} warnings."
        )
    return "\n".join(lines)
