"""Command line interface. Owned by slice s3.

Module-level names ``discover_files``, ``run_all``, ``ScanConfig``,
``render_json`` and ``render_human`` are intentionally kept importable so
tests can monkeypatch them.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .checks import run_all
from .discover import discover_files
from .models import DEFAULT_MAX_TOKENS, ScanConfig, Severity
from .report import render_human, render_json


def _reconfigure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8")
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentlint",
        description="Lint and security-scan AI agent rule files and MCP configs.",
    )
    parser.add_argument("path", nargs="?", default=".", help="directory or file to scan (default: .)")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--strict", action="store_true", help="exit 1 on warnings as well as errors")
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        metavar="N",
        help=f"warn when a rule/skill file exceeds N estimated tokens (default: {DEFAULT_MAX_TOKENS})",
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI color output")
    parser.add_argument("--version", action="version", version=f"agentlint {__version__}")
    return parser


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def main(argv: Sequence[str] | None = None) -> int:
    _reconfigure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_tokens <= 0:
        parser.error("--max-tokens must be a positive integer")

    target = Path(args.path)
    if not target.exists():
        print(f"agentlint: path not found: {target}", file=sys.stderr)
        return 2

    try:
        files = discover_files(target)
        config = ScanConfig(root=target, max_tokens=args.max_tokens)
        findings = run_all(files, config)
        if args.json:
            output = render_json(files, findings, target)
        else:
            output = render_human(
                files, findings, target, color=_use_color(args.no_color)
            )
    except Exception as exc:  # noqa: BLE001 - never report a false all-clear
        print(f"agentlint: error: {exc}", file=sys.stderr)
        return 2

    print(output)

    has_errors = any(f.severity == Severity.ERROR for f in findings)
    has_warnings = any(f.severity == Severity.WARNING for f in findings)
    if has_errors:
        return 1
    if args.strict and has_warnings:
        return 1
    return 0
