"""Engineering-quality checks (AL020-AL022). Owned by slice s2."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from ..models import (
    CheckFunc,
    DiscoveredFile,
    FileKind,
    Finding,
    ScanConfig,
    Severity,
    estimate_tokens,
)

_QUALITY_KINDS = {FileKind.RULES, FileKind.SKILL}

_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")

_KNOWN_EXTENSIONS = frozenset(
    {
        ".md",
        ".mdc",
        ".markdown",
        ".txt",
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".json",
        ".jsonc",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".sh",
        ".bash",
        ".ps1",
        ".bat",
        ".cmd",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".sql",
        ".xml",
        ".html",
        ".css",
        ".scss",
        ".vue",
        ".svelte",
        ".tf",
        ".proto",
        ".graphql",
    }
)

_MD_SKIP_CHARS = frozenset("<>{}$*?")
_INLINE_SKIP_CHARS = frozenset("=()[]{},;'\"|*?<>$%!")


def _is_drive_path(ref: str) -> bool:
    return len(ref) >= 2 and ref[0].isalpha() and ref[1] == ":"


def _path_exists(base_dir: Path, rel_ref: str, is_dir: bool) -> bool:
    try:
        target = base_dir / rel_ref
        return target.is_dir() if is_dir else target.exists()
    except OSError:
        return False


def _ref_exists(file: DiscoveredFile, config: ScanConfig, rel_ref: str, is_dir: bool) -> bool:
    if _path_exists(file.path.parent, rel_ref, is_dir):
        return True
    try:
        root_is_dir = config.root.is_dir()
    except OSError:
        root_is_dir = False
    if root_is_dir and _path_exists(config.root, rel_ref, is_dir):
        return True
    return False


def check_dead_paths(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    """AL020: Detect broken relative path references in RULES and SKILL files."""
    findings: list[Finding] = []
    for file in files:
        if file.kind not in _QUALITY_KINDS:
            continue
        for line_no, line_text in enumerate(file.text.splitlines(), start=1):
            seen_on_line: set[str] = set()
            snippet = line_text[:120]

            for match in _MD_LINK_RE.finditer(line_text):
                raw_ref = match.group(1).strip()
                if not raw_ref:
                    continue
                lower_ref = raw_ref.lower()
                if (
                    raw_ref.startswith("#")
                    or lower_ref.startswith(("mailto:", "tel:", "data:"))
                    or "://" in raw_ref
                ):
                    continue
                ref = raw_ref.split("#", 1)[0].strip()
                if not ref:
                    continue
                if ref.startswith(("/", "~")) or _is_drive_path(ref):
                    continue
                if any(ch in _MD_SKIP_CHARS for ch in ref):
                    continue
                if raw_ref in seen_on_line:
                    continue
                if not _ref_exists(file, config, ref, is_dir=False):
                    seen_on_line.add(raw_ref)
                    findings.append(
                        Finding(
                            rule="AL020",
                            severity=Severity.WARNING,
                            message=f"Referenced path '{raw_ref}' does not exist",
                            path=file.rel_path,
                            line=line_no,
                            column=match.start(1) + 1,
                            snippet=snippet,
                        )
                    )

            for match in _INLINE_CODE_RE.finditer(line_text):
                token = match.group(1).strip()
                if not token:
                    continue
                if any(ch.isspace() for ch in token) or any(
                    ch in _INLINE_SKIP_CHARS for ch in token
                ):
                    continue
                lower_tok = token.lower()
                if (
                    "://" in token
                    or lower_tok.startswith(("mailto:", "tel:", "data:"))
                    or token.startswith(("-", "/", "~"))
                    or _is_drive_path(token)
                ):
                    continue
                candidate = token[1:] if token.startswith("@") else token
                if not candidate or candidate.startswith(("-", "/", "~")) or _is_drive_path(candidate):
                    continue

                is_dir_ref = candidate.endswith("/") and "/" in candidate
                is_rel_prefix = candidate.startswith(("./", "../")) and "/" in candidate
                is_known_ext = Path(candidate).suffix.lower() in _KNOWN_EXTENSIONS

                if not (is_rel_prefix or is_dir_ref or is_known_ext):
                    continue
                if token in seen_on_line:
                    continue
                if not _ref_exists(file, config, candidate, is_dir=is_dir_ref):
                    seen_on_line.add(token)
                    findings.append(
                        Finding(
                            rule="AL020",
                            severity=Severity.WARNING,
                            message=f"Referenced path '{token}' does not exist",
                            path=file.rel_path,
                            line=line_no,
                            column=match.start(1) + 1,
                            snippet=snippet,
                        )
                    )

    return findings


@dataclass(frozen=True)
class _ConflictAtom:
    group: str
    polarity: str  # "pos" or "neg"
    value: str
    matched: str
    path: str
    line: int
    column: int
    snippet: str


_CONFLICT_GROUPS: tuple[tuple[str, re.Pattern[str], re.Pattern[str] | None], ...] = (
    (
        "package_manager",
        re.compile(r"\b(?:use|prefer|always use)\s+(npm|yarn|pnpm|bun)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:never|do not|don't|must not|should not|avoid)\s+(?:use\s+)?(npm|yarn|pnpm|bun)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "indentation",
        re.compile(r"\b(?:use|prefer|always use)\s+(spaces|tabs)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:never|do not|don't|avoid)\s+use\s+(spaces|tabs)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "response_language",
        re.compile(
            r"\b(?:respond|reply|answer|write|communicate)(?:\s+to the user)?\s+in\s+(English|Chinese)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:never|do not|don't|avoid)\s+(?:respond|reply|answer|write|communicate)(?:\s+to the user)?\s+in\s+(English|Chinese)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "quote_style",
        re.compile(r"\b(?:use|prefer|always use)\s+(single|double)\s+quotes?\b", re.IGNORECASE),
        re.compile(
            r"\b(?:never|do not|don't|avoid)\s+use\s+(single|double)\s+quotes?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "line_length",
        re.compile(
            r"\b(?:max(?:imum)?|limit)\s+line\s+length\s*(?:to|of|:|=)?\s*(\d+)\b",
            re.IGNORECASE,
        ),
        None,
    ),
)


def _spans_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def check_conflicting_instructions(
    files: Sequence[DiscoveredFile], config: ScanConfig
) -> list[Finding]:
    """AL021: Detect conflicting instructions within and across RULES/SKILL files."""
    ordered_files = sorted(
        (f for f in files if f.kind in _QUALITY_KINDS),
        key=lambda f: f.rel_path,
    )
    atoms_by_group: dict[str, list[_ConflictAtom]] = {g[0]: [] for g in _CONFLICT_GROUPS}

    for file in ordered_files:
        for line_no, line_text in enumerate(file.text.splitlines(), start=1):
            snippet = line_text[:120]
            for group_name, pos_re, neg_re in _CONFLICT_GROUPS:
                line_atoms: list[_ConflictAtom] = []
                neg_spans: list[tuple[int, int]] = []

                if neg_re is not None:
                    for match in neg_re.finditer(line_text):
                        neg_spans.append((match.start(), match.end()))
                        line_atoms.append(
                            _ConflictAtom(
                                group=group_name,
                                polarity="neg",
                                value=match.group(1).lower(),
                                matched=match.group(0),
                                path=file.rel_path,
                                line=line_no,
                                column=match.start() + 1,
                                snippet=snippet,
                            )
                        )

                for match in pos_re.finditer(line_text):
                    span = (match.start(), match.end())
                    if any(_spans_overlap(span, ns) for ns in neg_spans):
                        continue
                    val = match.group(1).lower()
                    if group_name == "line_length":
                        val = str(int(val))
                    line_atoms.append(
                        _ConflictAtom(
                            group=group_name,
                            polarity="pos",
                            value=val,
                            matched=match.group(0),
                            path=file.rel_path,
                            line=line_no,
                            column=match.start() + 1,
                            snippet=snippet,
                        )
                    )

                line_atoms.sort(key=lambda a: a.column)
                atoms_by_group[group_name].extend(line_atoms)

    findings: list[Finding] = []
    for group_name, atoms in atoms_by_group.items():
        for i in range(len(atoms)):
            earlier = atoms[i]
            for j in range(i + 1, len(atoms)):
                later = atoms[j]
                is_opposite = (
                    earlier.polarity != later.polarity and earlier.value == later.value
                )
                is_diff_pos = (
                    earlier.polarity == "pos"
                    and later.polarity == "pos"
                    and earlier.value != later.value
                    and earlier.path == later.path
                )
                if is_opposite or is_diff_pos:
                    findings.append(
                        Finding(
                            rule="AL021",
                            severity=Severity.WARNING,
                            message=(
                                f"Conflicting instruction ({group_name}): "
                                f"'{later.matched}' conflicts with '{earlier.matched}' "
                                f"at {earlier.path}:{earlier.line}"
                            ),
                            path=later.path,
                            line=later.line,
                            column=later.column,
                            snippet=later.snippet,
                        )
                    )

    return findings


def check_token_budget(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    """AL022: Warn when a RULES or SKILL file exceeds the token budget."""
    findings: list[Finding] = []
    for file in files:
        if file.kind not in _QUALITY_KINDS:
            continue
        tokens = estimate_tokens(file.text)
        if tokens > config.max_tokens:
            lines = file.text.splitlines()
            snippet = lines[0][:120] if lines else ""
            findings.append(
                Finding(
                    rule="AL022",
                    severity=Severity.WARNING,
                    message=(
                        f"File exceeds token budget (~{tokens} tokens > {config.max_tokens} max)"
                    ),
                    path=file.rel_path,
                    line=1,
                    column=1,
                    snippet=snippet,
                )
            )
    return findings


CHECKS: list[CheckFunc] = [
    check_dead_paths,
    check_conflicting_instructions,
    check_token_budget,
]
