"""Secret and permission checks (AL010-AL012). Owned by slice s1."""

from __future__ import annotations

import json
import re
from typing import Any, Iterator, Sequence

from ..models import CheckFunc, DiscoveredFile, Finding, FileKind, ScanConfig, Severity

__all__ = ["CHECKS", "check_hardcoded_secrets", "check_allowed_commands_wildcard", "check_allowed_commands_dangerous"]


def _lines(text: str):
    for lineno, line in enumerate(text.splitlines(), start=1):
        yield lineno, line


# --- AL010 hardcoded-secret ----------------------------------------------

# (kind, pattern, value_group): value_group is None when the whole match is the secret.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], int | None]] = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), None),
    ("Anthropic", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), None),
    ("OpenAI", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"), None),
    ("GitHub", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), None),
    ("GitHub", re.compile(r"github_pat_[A-Za-z0-9_]{22,}"), None),
    ("AWS", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"), None),
    ("Google API", re.compile(r"AIza[0-9A-Za-z_-]{35}"), None),
    ("Slack", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), None),
    ("Stripe", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{16,}"), None),
    (
        "generic assignment",
        re.compile(
            r"(?i)\b(api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|password|passwd|token)\b\s*[:=]\s*[\"']?"
            r"([A-Za-z0-9_\-./+]{16,})[\"']?"
        ),
        2,
    ),
]

_PLACEHOLDER_TOKENS = (
    "example",
    "your",
    "placeholder",
    "changeme",
    "redacted",
    "dummy",
    "sample",
    "fake",
    "todo",
    "xxxx",
    "****",
    "...",
    "<",
    ">",
    "{",
    "}",
    "$",
)


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in _PLACEHOLDER_TOKENS):
        return True
    return len(set(value)) == 1


def _redact(value: str) -> str:
    if len(value) >= 8:
        return value[:4] + "..." + value[-2:]
    return "***"


def _redacted_line(line: str, hits: list[tuple[int, int, str]]) -> str:
    """Replace every secret span on the line with its redacted form."""
    out = line
    for start, end, redacted in sorted(hits, reverse=True):
        out = out[:start] + redacted + out[end:]
    return out[:120]


def check_hardcoded_secrets(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        for lineno, line in _lines(f.text):
            # (match_start, match_end, value_start, value_end, kind, value)
            hits: list[tuple[int, int, int, int, str, str]] = []
            for kind, pattern, group in _SECRET_PATTERNS:
                for m in pattern.finditer(line):
                    if group is None:
                        value = m.group(0)
                        v_start, v_end = m.span(0)
                    else:
                        value = m.group(group)
                        v_start, v_end = m.span(group)
                    if _is_placeholder(value):
                        continue
                    if any(m.start() < h[1] and h[0] < m.end() for h in hits):
                        continue
                    hits.append((m.start(), m.end(), v_start, v_end, kind, value))
            if not hits:
                continue
            edits = [(v_start, v_end, _redact(value)) for _, _, v_start, v_end, _, value in hits]
            for m_start, _m_end, v_start, v_end, kind, value in hits:
                redacted = _redact(value)
                findings.append(
                    Finding(
                        rule="AL010",
                        severity=Severity.ERROR,
                        message=f"Hardcoded secret ({kind}): {redacted}",
                        path=f.rel_path,
                        line=lineno,
                        column=m_start + 1,
                        snippet=_redacted_line(line, edits),
                    )
                )
    return findings


# --- AL011 / AL012 allowed_commands --------------------------------------

_ALLOWED_LINE = re.compile(r"^\s*(?:[-*]\s*)?allowed_commands\s*:\s*(.*)$")
_LIST_ITEM = re.compile(r"^\s*-\s+(.+?)\s*$")
_WILDCARDS = frozenset({"*", "**", ".*", "*:*"})

_DANGEROUS_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\brm\s+-[a-z]*(rf|fr|r)[a-z]*\b",
        r"\bsudo\b",
        r"\bchmod\s+(-R\s+)?777\b",
        r"\bmkfs(\.\w+)?\b",
        r"\bdd\s+if=",
        r"\b(curl|wget)\b[^\n]*\|\s*(sh|bash|zsh|pwsh|powershell|iex)\b",
        r"\bgit\s+push\b[^\n]*(--force|-f)\b",
        r"\bdrop\s+(table|database)\b",
        r"\b(shutdown|reboot|halt|poweroff)\b",
        r"\bdel\s+/[fsq]\b",
        r"\bformat\s+[a-z]:",
        r"\bkill\s+-9\b",
        r":\(\)\s*\{",
    )
]


def _normalize(entry: str) -> str:
    value = entry.strip()
    while len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    return value.strip("\"'").strip()


def _json_entries(obj: Any) -> Iterator[str]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "allowed_commands":
                if isinstance(value, str):
                    yield value
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, str):
                            yield item
            else:
                yield from _json_entries(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _json_entries(item)


def _extract_json(file: DiscoveredFile) -> list[tuple[int, str]]:
    try:
        doc = json.loads(file.text)
    except (ValueError, TypeError):
        return []
    entries = list(_json_entries(doc))
    if not entries:
        return []
    key_lines = [
        i + 1 for i, line in enumerate(file.text.splitlines()) if '"allowed_commands"' in line
    ]
    out: list[tuple[int, str]] = []
    for idx, entry in enumerate(entries):
        lineno = key_lines[min(idx, len(key_lines) - 1)] if key_lines else 1
        out.append((lineno, entry))
    return out


def _extract_text(file: DiscoveredFile) -> list[tuple[int, str]]:
    lines = file.text.splitlines()
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        m = _ALLOWED_LINE.match(lines[i])
        if m is None:
            i += 1
            continue
        rest = m.group(1).strip()
        if rest:
            if rest.startswith("["):
                parsed: Any = None
                try:
                    parsed = json.loads(rest)
                except ValueError:
                    inner = rest.strip().lstrip("[").rstrip("]")
                    if inner.strip():
                        parsed = [part.strip() for part in inner.split(",")]
                    else:
                        parsed = []
                if isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, str):
                            out.append((i + 1, item))
                elif isinstance(parsed, str):
                    out.append((i + 1, parsed))
            else:
                out.append((i + 1, rest))
            i += 1
        else:
            j = i + 1
            while j < len(lines):
                item = _LIST_ITEM.match(lines[j])
                if item is not None:
                    out.append((j + 1, item.group(1)))
                    j += 1
                elif lines[j].strip() == "":
                    j += 1
                else:
                    break
            i = j
    return out


def _allowed_commands(file: DiscoveredFile) -> list[tuple[int, str]]:
    if file.kind in (FileKind.MCP, FileKind.SETTINGS):
        return _extract_json(file)
    return _extract_text(file)


def check_allowed_commands_wildcard(
    files: Sequence[DiscoveredFile], config: ScanConfig
) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        for lineno, raw in _allowed_commands(f):
            value = _normalize(raw)
            if value in _WILDCARDS:
                findings.append(
                    Finding(
                        rule="AL011",
                        severity=Severity.ERROR,
                        message=f"allowed_commands wildcard entry: {value}",
                        path=f.rel_path,
                        line=lineno,
                        column=1,
                        snippet=value[:120],
                    )
                )
    return findings


def check_allowed_commands_dangerous(
    files: Sequence[DiscoveredFile], config: ScanConfig
) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        for lineno, raw in _allowed_commands(f):
            value = _normalize(raw)
            if any(p.search(value) for p in _DANGEROUS_PATTERNS):
                findings.append(
                    Finding(
                        rule="AL012",
                        severity=Severity.ERROR,
                        message=f"allowed_commands dangerous entry: {value[:80]}",
                        path=f.rel_path,
                        line=lineno,
                        column=1,
                        snippet=value[:120],
                    )
                )
    return findings


CHECKS: list[CheckFunc] = [
    check_hardcoded_secrets,
    check_allowed_commands_wildcard,
    check_allowed_commands_dangerous,
]
