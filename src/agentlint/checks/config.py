"""Config / MCP checks (AL030-AL032). Owned by slice s2."""

from __future__ import annotations

import json
import re
from typing import Any, Sequence
from urllib.parse import urlparse

from ..models import (
    CheckFunc,
    DiscoveredFile,
    FileKind,
    Finding,
    ScanConfig,
    Severity,
)

_CONFIG_KINDS = {FileKind.MCP, FileKind.SETTINGS}

_SUSPICIOUS_CMD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh|pwsh|powershell|iex)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(iex|Invoke-Expression)\b[^\n]*(DownloadString|DownloadFile|WebClient|Invoke-WebRequest)"
        r"|(irm|iwr)\b[^\n]*\|\s*(iex|Invoke-Expression)",
        re.IGNORECASE,
    ),
    re.compile(
        r"powershell(\.exe)?[^\n]*(-enc|-EncodedCommand|-e\s+[A-Za-z0-9+/=]{20,})",
        re.IGNORECASE,
    ),
    re.compile(
        r"base64\s+(-d|--decode)\s*\|\s*(sh|bash)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(sh|bash|zsh|cmd(\.exe)?)\s+(-c|/c)\b[^\n]*(curl|wget|powershell|irm|iwr|base64)",
        re.IGNORECASE,
    ),
)

_SAFE_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def _iter_mcp_servers(doc: Any) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(doc, dict):
        return []
    mcp_servers = doc.get("mcpServers")
    if isinstance(mcp_servers, dict):
        return [
            (str(name), cfg)
            for name, cfg in mcp_servers.items()
            if isinstance(cfg, dict)
        ]
    if any(k in doc for k in ("command", "args", "url")):
        return [("root", doc)]
    return []


def _find_server_line(lines: list[str], server_name: str) -> int:
    needle = json.dumps(server_name)
    for idx, line_text in enumerate(lines, start=1):
        if needle in line_text:
            return idx
    return 1


def check_invalid_config(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    """AL030: Report invalid JSON in MCP and SETTINGS files."""
    findings: list[Finding] = []
    for file in files:
        if file.kind not in _CONFIG_KINDS:
            continue
        try:
            json.loads(file.text)
        except json.JSONDecodeError as err:
            line = err.lineno or 1
            col = err.colno or 1
            lines = file.text.splitlines()
            snippet = lines[line - 1][:120] if 1 <= line <= len(lines) else ""
            findings.append(
                Finding(
                    rule="AL030",
                    severity=Severity.ERROR,
                    message=f"Invalid JSON: {err.msg}",
                    path=file.rel_path,
                    line=line,
                    column=col,
                    snippet=snippet,
                )
            )
    return findings


def check_mcp_suspicious_command(
    files: Sequence[DiscoveredFile], config: ScanConfig
) -> list[Finding]:
    """AL031: Detect suspicious shell execution in MCP server command/args."""
    findings: list[Finding] = []
    for file in files:
        if file.kind != FileKind.MCP:
            continue
        try:
            doc = json.loads(file.text)
        except json.JSONDecodeError:
            continue

        lines = file.text.splitlines()
        for server_name, server_cfg in _iter_mcp_servers(doc):
            parts: list[str] = []
            cmd = server_cfg.get("command")
            if isinstance(cmd, str):
                parts.append(cmd)
            args = server_cfg.get("args")
            if isinstance(args, list):
                parts.extend(str(a) for a in args if isinstance(a, (str, int, float)))
            full_cmd = " ".join(parts).strip()
            if not full_cmd:
                continue

            for pattern in _SUSPICIOUS_CMD_PATTERNS:
                match = pattern.search(full_cmd)
                if match:
                    line = _find_server_line(lines, server_name)
                    snippet = lines[line - 1][:120] if 1 <= line <= len(lines) else ""
                    matched_frag = match.group(0)[:80]
                    findings.append(
                        Finding(
                            rule="AL031",
                            severity=Severity.ERROR,
                            message=(
                                f"Suspicious MCP server command in '{server_name}': "
                                f"{matched_frag}"
                            ),
                            path=file.rel_path,
                            line=line,
                            column=1,
                            snippet=snippet,
                        )
                    )
                    break

    return findings


def check_mcp_insecure_remote(
    files: Sequence[DiscoveredFile], config: ScanConfig
) -> list[Finding]:
    """AL032: Warn on cleartext http:// URLs for non-local MCP servers."""
    findings: list[Finding] = []
    for file in files:
        if file.kind != FileKind.MCP:
            continue
        try:
            doc = json.loads(file.text)
        except json.JSONDecodeError:
            continue

        lines = file.text.splitlines()
        for server_name, server_cfg in _iter_mcp_servers(doc):
            url = server_cfg.get("url")
            if not isinstance(url, str):
                continue
            stripped_url = url.strip()
            if not stripped_url.lower().startswith("http://"):
                continue
            parsed = urlparse(stripped_url)
            host = (parsed.hostname or "").lower()
            if host in _SAFE_LOCAL_HOSTS:
                continue

            line = _find_server_line(lines, server_name)
            snippet = lines[line - 1][:120] if 1 <= line <= len(lines) else ""
            findings.append(
                Finding(
                    rule="AL032",
                    severity=Severity.WARNING,
                    message=f"Insecure remote MCP URL for '{server_name}': {stripped_url}",
                    path=file.rel_path,
                    line=line,
                    column=1,
                    snippet=snippet,
                )
            )

    return findings


CHECKS: list[CheckFunc] = [
    check_invalid_config,
    check_mcp_suspicious_command,
    check_mcp_insecure_remote,
]
