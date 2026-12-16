"""Documentation, real-output, and CI workflow assertions."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

RULE_IDS = [
    "AL001",
    "AL002",
    "AL003",
    "AL010",
    "AL011",
    "AL012",
    "AL020",
    "AL021",
    "AL022",
    "AL030",
    "AL031",
    "AL032",
]

FLAGS = ["--json", "--strict", "--max-tokens", "--no-color", "--version"]


def _readme() -> str:
    assert README.is_file(), "README.md must exist"
    return README.read_text(encoding="utf-8")


def _ci() -> str:
    assert CI_WORKFLOW.is_file(), ".github/workflows/ci.yml must exist"
    return CI_WORKFLOW.read_text(encoding="utf-8")


def test_readme_has_badges():
    text = _readme()
    assert "shields.io" in text
    assert "Python 3.11" in text
    assert "Zero Dependencies" in text
    assert "MIT License" in text
    # pyproject.toml requires >=3.11; the README must not claim 3.10 support.
    assert "Python 3.10" not in text


def test_readme_has_before_and_after():
    text = _readme()
    assert "Before vs After" in text
    assert "| Scenario | Before | After |" in text


def test_readme_has_mermaid_flowchart():
    text = _readme()
    assert "```mermaid" in text
    assert "flowchart" in text
    assert "discover_files" in text
    assert "exit 1" in text


def test_readme_lists_all_rule_ids_with_severity():
    text = _readme()
    for rule_id in RULE_IDS:
        row = next(
            (
                line
                for line in text.splitlines()
                if line.startswith(f"| `{rule_id}` |")
            ),
            None,
        )
        assert row is not None, f"rule table row missing for {rule_id}"
        assert "| error |" in row or "| warning |" in row, (
            f"severity missing for {rule_id}"
        )


def test_readme_lists_all_flags():
    text = _readme()
    for flag in FLAGS:
        assert flag in text, f"README missing flag {flag}"


def test_readme_sections():
    lowered = _readme().lower()
    for phrase in [
        "why agentlint",
        "quickstart",
        "for ai agents",
        "github actions",
        "snyk",
        "exit codes",
        "limitations",
        "development",
        "license",
        "mit",
        "comparison",
        "json contract",
    ]:
        assert phrase in lowered, f"README missing section/term: {phrase}"


def test_readme_exit_codes():
    text = _readme()
    assert "| `0` |" in text
    assert "| `1` |" in text
    assert "| `2` |" in text
    assert "--strict" in text


def test_readme_install_commands():
    text = _readme()
    assert "pip install ." in text
    assert "pipx install ." in text
    assert "uvx" in text
    assert "Python 3.11+" in text


def test_readme_has_real_demo_output():
    text = _readme()
    # Clean-example scan, verbatim from a real run (exit code 0).
    assert "No issues found." in text
    assert "Summary: 3 files, ~127 tokens, 0 errors, 0 warnings." in text
    # Malicious-sample scan, verbatim from a real run (exit code 1).
    assert (
        "  error  AL002  AGENTS.md:3:1  "
        "Prompt-injection phrase: Ignore all previous instructions"
    ) in text
    assert "Summary: 7 files, ~4197 tokens, 15 errors, 6 warnings." in text
    # AL010 output must show the redacted form, never the full token.
    assert "Hardcoded secret (GitHub): ghp_...89" in text
    full_secret = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    assert full_secret not in text


def test_readme_documents_json_contract():
    text = _readme()
    for key in [
        '"version"',
        '"root"',
        '"files"',
        '"findings"',
        '"summary"',
        '"severity"',
        '"snippet"',
        '"tokens"',
        '"errors"',
        '"warnings"',
    ]:
        assert key in text, f"README JSON contract missing {key}"
    assert "sorted by" in text
    assert "1-based" in text


def test_readme_for_ai_agents_is_actionable():
    text = _readme()
    section = text.split("## For AI Agents", 1)[1]
    assert "--json" in section
    assert "jq" in section
    assert "json.loads" in section
    assert ".summary.errors" in section
    assert "exit" in section.lower()
    assert "deterministic" in section.lower()


def test_readme_has_no_template_placeholders():
    assert "{{" not in _readme()


def test_ci_workflow_exists_and_matches_documented_flow():
    text = _ci()
    for needle in [
        "actions/checkout",
        "actions/setup-python",
        "python -m pip install .",
        "python -m pytest",
        "agentlint . --strict",
        "upload-artifact",
    ]:
        assert needle in text, f"ci.yml missing {needle}"

def test_readme_documents_pretty_mode_output():
    text = _readme()
    # Real pretty rendering generated with
    # render_human(pretty=True, color=False, elapsed_ms=12.0).
    for icon in ("\u2714", "\u26a0", "\u2716"):
        assert icon in text, f"pretty demo missing icon {icon!r}"
    assert (
        "\u2716 0 errors   \u26a0 0 warnings   \u00b7   "
        "3 files   ~127 tokens   \u00b7   12 ms"
    ) in text
    assert (
        "\u2716 15 errors   \u26a0 6 warnings   \u00b7   "
        "7 files   ~4197 tokens   \u00b7   12 ms"
    ) in text
    assert "render_human(" in text
    assert "\u2500" * 64 in text


def test_readme_documents_degradation_and_timing():
    text = _readme()
    for phrase in [
        "Plain mode",
        "Pretty mode",
        "--no-color",
        "NO_COLOR",
        "non-TTY",
        "time.perf_counter()",
        "byte-identical across runs",
        "deterministic",
    ]:
        assert phrase in text, f"README missing degradation detail: {phrase}"


def test_readme_documents_friendly_errors_and_empty_state():
    text = _readme()
    assert "Friendly errors and next steps" in text
    assert "agentlint: error: path not found: nonexistent" in text
    assert "Try: agentlint ." in text
    assert "Try: agentlint . --max-tokens 4000" in text
    assert "agentlint: error: --max-tokens must be a positive integer (>= 1)" in text
    assert "traceback" in text  # documents that none is printed
    assert "Empty state" in text
    assert "No discoverable agent files found." in text
    assert "Supported files: CLAUDE.md" in text
