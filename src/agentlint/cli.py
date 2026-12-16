"""Command line interface. Owned by slice s3 (stub here so the package imports).

Frozen interface names imported by tests: main, build_parser, discover_files,
run_all, ScanConfig, render_json, render_human (the latter three added by s3).
"""

from __future__ import annotations

import argparse
from typing import Sequence

from . import __version__
from .checks import run_all
from .discover import discover_files
from .models import DEFAULT_MAX_TOKENS, ScanConfig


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


def main(argv: Sequence[str] | None = None) -> int:
    build_parser().parse_args(argv)
    _ = (run_all, discover_files, ScanConfig)
    return 0
