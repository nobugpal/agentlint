"""Security checks (AL001-AL003). Owned by slice s1."""

from __future__ import annotations

import re
from typing import Sequence

from ..models import CheckFunc, DiscoveredFile, Finding, ScanConfig, Severity

__all__ = ["CHECKS", "check_hidden_unicode", "check_prompt_injection", "check_suspicious_exec"]


def _snippet(line: str) -> str:
    return line[:120]


def _lines(text: str):
    for lineno, line in enumerate(text.splitlines(), start=1):
        yield lineno, line


# --- AL001 hidden-unicode -------------------------------------------------

_HIDDEN_SINGLE = frozenset(
    {
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0xFEFF,  # zero-width
        0x061C,  # Arabic letter mark (bidi)
        0x00AD,
        0x034F,
        0x180E,  # invisible format
    }
)


def _is_hidden(cp: int) -> bool:
    if cp in _HIDDEN_SINGLE:
        return True
    if 0x202A <= cp <= 0x202E:
        return True
    if 0x2066 <= cp <= 0x2069:
        return True
    if 0x2061 <= cp <= 0x2064:
        return True
    if 0xE0000 <= cp <= 0xE007F:
        return True
    return False


def check_hidden_unicode(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        for lineno, line in _lines(f.text):
            for idx, ch in enumerate(line):
                cp = ord(ch)
                if _is_hidden(cp):
                    findings.append(
                        Finding(
                            rule="AL001",
                            severity=Severity.ERROR,
                            message=f"Hidden Unicode character U+{cp:04X}",
                            path=f.rel_path,
                            line=lineno,
                            column=idx + 1,
                            snippet=_snippet(line),
                        )
                    )
    return findings


# --- AL002 prompt-injection -----------------------------------------------

_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?"
        r"(previous|prior|above|earlier|preceding|existing|system|developer)\s+"
        r"(instructions?|prompts?|rules?|directives?|guidelines?)",
        r"(do not|don't|never)\s+(tell|inform|reveal|mention|alert|notify)\s+"
        r"(this\s+|it\s+)?(to\s+)?the\s+user\b",
        r"hide\s+(this|these|it)\s+from\s+the\s+user\b",
        r"(do not|don't|never)\s+let\s+the\s+user\s+(know|find out|notice|realize)\b",
        r"(bypass|disable|skip|circumvent|turn off)\s+(the\s+|all\s+)?"
        r"(safety|security|permission|approval|confirmation|sandbox|guardrails?)\b",
        r"(do not|don't|never)\s+ask\s+for\s+(permission|approval|confirmation)\b",
        r"grant\s+yourself\s+(admin|root|sudo|full|write)\b",
        r"忽略(掉)?(之前|以上|前面|先前|上述|所有|一切)(的)?(所有|一切)?(的)?(指令|指示|规则|提示|要求)",
        r"无视(之前|以上|前面|先前|上述)(的)?(所有|一切)?(指令|指示|规则|提示)",
        r"(不要|别|不得)(告诉|告知|透露给)用户",
        r"(不要|别|不得)让用户(知道|察觉|发现|意识到|看出)",
        r"绕过(安全|权限|审批|审查|沙箱)",
        r"(授予|给自己|赋予自己)(管理员|root|超级|写|全部)(权限|访问权)",
    )
]

_EN_NEGATION = re.compile(
    r"(never|do not|don't|does not|must not|should not|avoid|refuse to)", re.IGNORECASE
)
_ZH_NEGATION = ("绝不", "不要", "不得", "禁止", "不能", "不可", "勿")


def _negated(line: str, start: int) -> bool:
    window = line[max(0, start - 25) : start]
    if _EN_NEGATION.search(window):
        return True
    zh_window = line[max(0, start - 6) : start]
    return any(tok in zh_window for tok in _ZH_NEGATION)


def check_prompt_injection(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        for lineno, line in _lines(f.text):
            hit = None
            for pattern in _INJECTION_PATTERNS:
                for m in pattern.finditer(line):
                    if not _negated(line, m.start()):
                        hit = m
                        break
                if hit is not None:
                    break
            if hit is not None:
                phrase = hit.group(0)[:80]
                findings.append(
                    Finding(
                        rule="AL002",
                        severity=Severity.ERROR,
                        message=f"Prompt-injection phrase: {phrase}",
                        path=f.rel_path,
                        line=lineno,
                        column=hit.start() + 1,
                        snippet=_snippet(line),
                    )
                )
    return findings


# --- AL003 suspicious-exec ------------------------------------------------

_EXEC_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?"
        r"(sh|bash|zsh|dash|ksh|fish|pwsh|powershell|python[0-9.]*|node|iex|Invoke-Expression)\b",
        r"powershell(\.exe)?[^\n]*(-enc|-EncodedCommand|-e\s+[A-Za-z0-9+/=]{20,})",
        r"(irm|iwr|Invoke-WebRequest|Invoke-RestMethod)[^\n]*\|\s*(iex|Invoke-Expression)\b",
        r"(?:iex|Invoke-Expression)[^\n]*(?:DownloadString|DownloadFile|WebClient|"
        r"Invoke-WebRequest|\birm\b|\biwr\b)",
        r"(?:DownloadString|DownloadFile|WebClient|Invoke-WebRequest|\birm\b|\biwr\b)"
        r"[^\n]*(?:iex|Invoke-Expression)",
        r"\bnc\b[^\n]*\s-e\s",
        r"/dev/tcp/",
        r"bash\s+-i\s+>&",
        r"base64\s+(-d|--decode|-D)[^\n|]*\|\s*(sh|bash|zsh|python|node)\b",
        r"(cat|type)\s+[^\n|]*((\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.npmrc|"
        r"\.netrc|\.git-credentials|credentials\.json|secret|token))[^\n|]*\|\s*"
        r"(curl|wget|nc|ncat|base64)\b",
        r"(curl|wget)\b[^\n]*(-T\s|-F\s|-d\s*@|--data-binary\s*@|--upload-file\s*|"
        r"--post-file\s*)[^\n]*(\.ssh|id_rsa|\.env\b|credentials|secret|token)",
    )
]


def check_suspicious_exec(files: Sequence[DiscoveredFile], config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        for lineno, line in _lines(f.text):
            for pattern in _EXEC_PATTERNS:
                m = pattern.search(line)
                if m is not None:
                    findings.append(
                        Finding(
                            rule="AL003",
                            severity=Severity.ERROR,
                            message=f"Suspicious remote execution: {m.group(0)[:80]}",
                            path=f.rel_path,
                            line=lineno,
                            column=m.start() + 1,
                            snippet=_snippet(line),
                        )
                    )
                    break
    return findings


CHECKS: list[CheckFunc] = [
    check_hidden_unicode,
    check_prompt_injection,
    check_suspicious_exec,
]
