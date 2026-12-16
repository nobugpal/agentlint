"""Documentation and CI workflow assertions (slice s3)."""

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


def test_readme_lists_all_rule_ids():
    text = _readme()
    for rule_id in RULE_IDS:
        assert re.search(rf"\b{rule_id}\b", text), f"README missing rule {rule_id}"


def test_readme_rule_table_has_severities():
    text = _readme()
    for rule_id in RULE_IDS:
        line = next(
            (line for line in text.splitlines() if f"`{rule_id}`" in line), None
        )
        assert line is not None, f"rule table row missing for {rule_id}"
        assert "error" in line or "warning" in line, f"severity missing for {rule_id}"


def test_readme_lists_all_flags():
    text = _readme()
    for flag in FLAGS:
        assert flag in text, f"README missing flag {flag}"


def test_readme_covers_required_sections():
    text = _readme()
    lowered = text.lower()
    for phrase in [
        "why agentlint",
        "install",
        "quick start",
        "github actions",
        "snyk",
        "exit code",
        "limitations",
        "development",
        "license",
        "mit",
    ]:
        assert phrase in lowered, f"README missing section/term: {phrase}"


def test_readme_install_commands():
    text = _readme()
    assert "pip install ." in text
    assert "pipx install ." in text
    assert "uvx" in text


def test_readme_documents_json_and_demo_output():
    text = _readme()
    assert '"summary"' in text
    assert "No issues found." in text
    assert "Summary: 3 files, ~127 tokens, 0 errors, 0 warnings." in text
    assert "  error  AL002  AGENTS.md:4:3  " in text
    assert "  ok" in text


def test_ci_workflow_exists_and_mentions_pytest_and_agentlint():
    assert CI_WORKFLOW.is_file(), ".github/workflows/ci.yml must exist"
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "pytest" in text
    assert "agentlint" in text
    assert "setup-python" in text
    assert "pip install ." in text
    assert "upload-artifact" in text
