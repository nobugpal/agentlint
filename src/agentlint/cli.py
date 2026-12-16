"""Command line interface. Owned by slice s3.

Module-level names ``discover_files``, ``run_all``, ``ScanConfig``,
``render_json`` and ``render_human`` are intentionally kept importable so
tests can monkeypatch them.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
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


_HELP_EPILOG = """exit codes:
  0  No error-severity findings (warnings allowed unless --strict)
  1  At least one error (or warning when --strict is set)
  2  Usage error, missing path, or unexpected scan failure

rules:
  AL001  error    hidden-unicode              Hidden/bidi/tag Unicode characters
  AL002  error    prompt-injection            Prompt-injection phrases (EN/ZH)
  AL003  error    suspicious-exec             Remote exec / exfiltration patterns
  AL010  error    hardcoded-secret            API keys, tokens, private keys
  AL011  error    allowed-commands-wildcard   Wildcard entries in allowed_commands
  AL012  error    allowed-commands-dangerous  Dangerous commands in allowed_commands
  AL020  warning  dead-path                   Broken relative paths (rules/skill)
  AL021  warning  conflicting-instructions    Contradictory rules (rules/skill)
  AL022  warning  token-budget                File exceeds --max-tokens (rules/skill)
  AL030  error    invalid-config              Invalid JSON in MCP/settings
  AL031  error    mcp-suspicious-command      Suspicious command in MCP server
  AL032  warning  mcp-insecure-remote         Cleartext http:// remote MCP URL"""


class _ArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that prints friendly errors with a copy-paste next step."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        if "--max-tokens" in message:
            suggestion = "agentlint . --max-tokens 4000"
        else:
            suggestion = "agentlint . --json"
        self.exit(
            2,
            f"{self.prog}: error: {message}\n"
            f"Try: {suggestion}\n"
            f"     agentlint --help\n",
        )


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="agentlint",
        description="Lint and security-scan AI agent rule files and MCP configs.",
        epilog=_HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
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
        parser.error(
            f"--max-tokens must be a positive integer (>= 1), got {args.max_tokens}"
        )

    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"agentlint: error: path not found: {target}", file=sys.stderr)
        print(
            "Try: agentlint .    (scan the current directory)", file=sys.stderr
        )
        print("     agentlint --help", file=sys.stderr)
        return 2

    started = time.perf_counter()
    try:
        files = discover_files(target)
        config = ScanConfig(root=target, max_tokens=args.max_tokens)
        findings = run_all(files, config)
        if args.json:
            output = render_json(files, findings, target)
        else:
            color = _use_color(args.no_color)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            output = render_human(
                files,
                findings,
                target,
                color=color,
                pretty=color,
                elapsed_ms=elapsed_ms,
            )
    except Exception as exc:  # noqa: BLE001 - never report a false all-clear
        print(f"agentlint: error: {exc}", file=sys.stderr)
        print(
            "Try: agentlint --help    (or report this issue with the command you ran)",
            file=sys.stderr,
        )
        return 2

    print(output)

    has_errors = any(f.severity == Severity.ERROR for f in findings)
    has_warnings = any(f.severity == Severity.WARNING for f in findings)
    if has_errors:
        return 1
    if args.strict and has_warnings:
        return 1
    return 0
