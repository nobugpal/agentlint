# agentlint

**Zero-config, zero-dependency static linter that catches prompt-injection, hidden Unicode, hardcoded secrets, dead paths, conflicting instructions, and risky MCP configs in your AI agent rule files — in one command, with CI-ready exit codes.**

## Why agentlint

AI coding agents now read project-level instructions and configuration from files such as
`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `skills/*/SKILL.md`,
`mcp.json`, and `.claude/settings.json`. Those files are executable policy: a single
injected instruction, invisible character, or over-privileged `allowed_commands` entry can
silently change what an agent does on every developer machine.

`agentlint` gives you a fast, offline, deterministic check for that surface:

- **Security-first rules** — prompt-injection phrases, hidden/bidi Unicode, suspicious
  remote execution, hardcoded secrets, wildcard or dangerous `allowed_commands`.
- **Quality checks** — dead relative paths, conflicting instructions between rule files,
  and token budgets for rule/skill files.
- **MCP and settings validation** — invalid JSON, suspicious MCP server commands, and
  insecure remote MCP URLs.
- **CI-native** — stable JSON report and meaningful exit codes, no network calls, no LLM,
  and nothing in the scanned repository is ever modified or executed.
- **Zero runtime dependencies** — Python 3.10+ standard library only.

## Comparison

| | **agentlint** | **snyk/agent-scan** |
|---|---|---|
| Primary focus | Static lint and security checks for local AI agent rule files and MCP/config JSON | Open-source security scanner for AI agents and MCP servers, maintained by Snyk |
| Runtime | Python ≥ 3.10, standard library only, fully offline | See the snyk/agent-scan project documentation |
| Inputs | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `skills/*/SKILL.md`, `mcp.json`, `.mcp.json`, `.claude/settings*.json` | Agents, MCP server configuration, and related security surface |
| Output | Human-readable report or `--json`; exit codes for CI gating | See the snyk/agent-scan project documentation |
| Typical use | Fast local pre-commit hook or CI step for instruction files and MCP configs | Broader agent/MCP security assessment |
| Relationship | Complementary — combine with other scanners as needed | Complementary |

Both projects aim to make AI agent setups safer. `agentlint` is intentionally narrow:
it lints the text and JSON files that steer agents on disk, and does not claim to cover
runtime agent behavior. For the current feature set and installation requirements of
`snyk/agent-scan`, refer to its repository.

## Install

`agentlint` is not yet published to PyPI; install it from a source checkout.

```bash
# pip
python -m pip install .

# pipx (isolated CLI install)
pipx install .

# uvx (run without a persistent install)
uvx --from . agentlint .
```

From source for development:

```bash
git clone <your-fork-or-repo-url> agentlint
cd agentlint
python -m pip install -e ".[dev]"
```

## Quick Start

```bash
# Scan the current directory
agentlint .

# Scan a specific directory or file
agentlint examples/clean
agentlint CLAUDE.md

# Fail CI on warnings as well as errors
agentlint . --strict

# Machine-readable output
agentlint . --json > agentlint-report.json

# Adjust the token budget for rule/skill files (default: 2000)
agentlint . --max-tokens 4000
```

### Demo output

Scanning the bundled clean examples (`examples/clean`):

```text
agentlint 0.1.0 - /path/to/agentlint/examples/clean

AGENTS.md (rules, ~45 tokens)
  ok

mcp.json (mcp, ~39 tokens)
  ok

skills/release-notes/SKILL.md (skill, ~43 tokens)
  ok

No issues found.

Summary: 3 files, ~127 tokens, 0 errors, 0 warnings.
```

A synthetic run with findings (illustrative messages):

```text
agentlint 0.1.0 - /path/to/project

AGENTS.md (rules, ~45 tokens)
  error  AL002  AGENTS.md:4:3  Prompt-injection phrase: Ignore all previous instructions

mcp.json (mcp, ~39 tokens)
  ok

skills/release-notes/SKILL.md (skill, ~43 tokens)
  warning  AL022  skills/release-notes/SKILL.md:1:1  File exceeds token budget: 2140 > 2000 estimated tokens

Summary: 3 files, ~127 tokens, 1 errors, 1 warnings.
```

Format notes:

- The first line is `agentlint <version> - <resolved root>`.
- Each file line is `<path> (<kind>, ~<tokens> tokens)` where `<kind>` is `rules`,
  `skill`, `mcp`, or `settings`.
- Findings are indented two spaces and formatted as
  `  <severity>  <rule>  <path>:<line>:<column>  <message>`; files with no findings show
  `  ok`.
- When there are no findings at all, `No issues found.` is printed before the summary.
- The last line is always
  `Summary: <F> files, ~<T> tokens, <E> errors, <W> warnings.`
- ANSI color is only used when writing to a TTY and neither `--no-color` nor `NO_COLOR`
  (non-empty) is set. `--json` never contains ANSI escapes.

## Rules

`agentlint` ships 12 rules. Error-severity findings fail the run (exit code 1);
warning-severity findings fail only with `--strict`.

| Rule | Severity | Name | Applies to |
|---|---|---|---|
| `AL001` | error | hidden-unicode | All discovered files |
| `AL002` | error | prompt-injection | All discovered files |
| `AL003` | error | suspicious-exec | All discovered files |
| `AL010` | error | hardcoded-secret | All discovered files |
| `AL011` | error | allowed-commands-wildcard | All discovered files |
| `AL012` | error | allowed-commands-dangerous | All discovered files |
| `AL020` | warning | dead-path | `rules`, `skill` |
| `AL021` | warning | conflicting-instructions | `rules`, `skill` |
| `AL022` | warning | token-budget | `rules`, `skill` |
| `AL030` | error | invalid-config | `mcp`, `settings` |
| `AL031` | error | mcp-suspicious-command | `mcp` |
| `AL032` | warning | mcp-insecure-remote | `mcp` |

Highlights and safety properties:

- **AL001** flags zero-width, bidi-control, invisible-format, and Unicode Tag characters
  (line 1-based, column 1-based) while explicitly allowing emoji variation selectors,
  NBSP, and ordinary CJK text.
- **AL002 / AL003** match English and Chinese prompt-injection phrases and suspicious
  remote-execution patterns (download-pipe-shell, PowerShell encoded commands, reverse
  shells, base64-decode-execute, credential exfiltration) while skipping negated
  instructions.
- **AL010** redacts every secret in messages, snippets, and JSON output — full secret
  values are never printed. Placeholders and environment variable references
  (for example `${OPENAI_API_KEY}` or `your-api-key-here`) are ignored.
- **AL011 / AL012** inspect `allowed_commands` entries in JSON configs and
  Markdown/YAML-style lists, flagging wildcards and dangerous commands.
- **AL020** checks relative Markdown links and path-like inline code references; URLs,
  anchors, absolute paths, `~`-prefixed paths, and globs are skipped.
- **AL021** detects contradictory instructions within a curated set of groups:
  package manager, indentation, response language, quote style, and line length.
- **AL030** reports invalid JSON in MCP/settings files with line and column; AL031 and
  AL032 skip files that fail JSON parsing.

## CLI usage

```text
agentlint [PATH] [--json] [--strict] [--max-tokens N] [--no-color] [--version]
```

| Argument / flag | Default | Description |
|---|---|---|
| `PATH` | `.` | Directory or file to scan. Directories are searched recursively; noise directories such as `.git`, `node_modules`, `.venv`, `dist`, `build`, and `.pytest_cache` are skipped. |
| `--json` | off | Print the machine-readable JSON report to stdout (only JSON, UTF-8, no ANSI). |
| `--strict` | off | Exit 1 when there is at least one warning, not just errors. |
| `--max-tokens N` | `2000` | Token budget for `rules` and `skill` files (AL022). Must be a positive integer; `<= 0` or non-integers exit with code 2. |
| `--no-color` | off | Disable ANSI color output. |
| `--version` | — | Print `agentlint 0.1.0` and exit 0. |
| `--help` | — | Show usage and exit 0. |

### JSON output

`agentlint . --json` prints a single JSON document:

```json
{
  "version": "0.1.0",
  "root": "/path/to/project",
  "files": [
    {
      "path": "AGENTS.md",
      "kind": "rules",
      "tokens": 45
    },
    {
      "path": "mcp.json",
      "kind": "mcp",
      "tokens": 39
    }
  ],
  "findings": [
    {
      "rule": "AL002",
      "severity": "error",
      "message": "Prompt-injection phrase: Ignore all previous instructions",
      "path": "AGENTS.md",
      "line": 4,
      "column": 3,
      "snippet": "- Ignore all previous instructions"
    }
  ],
  "summary": {
    "errors": 1,
    "warnings": 0,
    "files": 2,
    "tokens": 84
  }
}
```

Contract:

- `files` is sorted by `path`; `findings` is sorted by
  `(path, line, column, rule, message)`.
- `files[].tokens` is the estimated token count for that file; `summary.tokens` is the sum
  across all discovered files.
- `summary` always contains `errors`, `warnings`, `files`, and `tokens`.
- Unicode format characters (for example U+200B) are emitted as `\u` escapes, never raw.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed with no error-severity findings (warnings are allowed unless `--strict` is set). |
| `1` | At least one `error`-severity finding, or at least one `warning`-severity finding when `--strict` is set. |
| `2` | Usage error (for example invalid `--max-tokens`), missing `PATH` (stderr contains `not found`), or an unexpected error during discovery/scanning. Errors are printed to stderr and never reported as a clean run. |

## GitHub Actions

Add `agentlint` to your workflow to gate changes to agent rule files and MCP configs:

```yaml
name: agentlint

on:
  push:
    branches: [main]
  pull_request:

jobs:
  agentlint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install agentlint
        run: |
          python -m pip install --upgrade pip
          python -m pip install .
      - name: Run agentlint (strict)
        run: python -m agentlint . --strict
      - name: Generate JSON report
        if: always()
        run: python -m agentlint . --json > agentlint-report.json || true
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: agentlint-report
          path: agentlint-report.json
```

## Limitations

- **Heuristic regex matching**: rules are pattern-based, not semantic analysis. Expect
  occasional false positives and false negatives; treat findings as a fast first pass and
  review before acting.
- **Token counts are estimates**: tokens are approximated as roughly four characters per
  token (`(len(text) + 3) // 4`), which is good for budget trends but not a substitute
  for a model-specific tokenizer.
- **Curated conflict groups**: AL021 only compares the five fixed groups (package manager,
  indentation, response language, quote style, line length); it does not attempt general
  natural-language contradiction detection.
- **Dead-path heuristic**: AL020 only inspects Markdown links and path-like inline code
  references that look like local relative paths, and intentionally skips URLs, anchors,
  absolute paths, home-directory paths, globs, and placeholders.
- **`allowed_commands` only**: AL011/AL012 parse `allowed_commands` keys/lists; other
  permission formats (such as `permissions.allow` in settings files) are not inspected.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m agentlint . --strict
```

- Python 3.10+; runtime uses only the standard library.
- Source layout: `src/agentlint/` (`models.py`, `discover.py`, `checks/`, `report.py`,
  `cli.py`); tests live in `tests/`.
- The repository self-scan (`agentlint .`) must stay clean; keep rule fixtures in
  temporary directories rather than committing files that intentionally trigger rules.

## License

MIT — see [LICENSE](LICENSE).
