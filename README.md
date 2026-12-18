# agent-preflight

[![Tests and Preflight](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy strict](https://img.shields.io/badge/typing-mypy%20--strict-blue)
![SARIF 2.1.0](https://img.shields.io/badge/reporting-SARIF%202.1.0-informational)
![MIT License](https://img.shields.io/badge/license-MIT-green)

**Zero-dependency polyglot security, cross-file taint, codemod, and runtime MCP/agent firewall for AI codebases.**

`agent-preflight` audits **Python**, **TypeScript/TSX/JavaScript**, **Go**, **Rust**, **MCP/Agent Skill manifests**, and **GitHub Actions CI workflows**—catching cross-language source-to-sink taint exploits, MCP tool poisoning & rug pulls, CI script injection, and breaking **OpenAI** + **Anthropic** API deprecations—with deterministic `--fix` codemods, **SARIF 2.1.0 `codeFlows`**, **`openai/codex-security`** CSV/JSON exports, native **Codex CLI Skill**, **`pre-commit`** hooks, and a fail-closed runtime stream & MCP tool firewall.

---

## Core Capabilities

1. **Cross-Language Taint & Cross-File Import Resolution (`APF201`–`APF204`, `import_graph.py`):**
   - Tracks untrusted inputs across **Python, TypeScript/JS, Go, and Rust** to command injection (`CWE-78`), dynamic `eval`/SQLi (`CWE-94`/`CWE-89`), path traversal (`CWE-22`), and SSRF (`CWE-918`) with SARIF `codeFlows` traces.
   - Resolves imported model/configuration constants across modules (`from config import MODEL`, `import { MODEL } from "./config"`).
2. **MCP Server, Agent Skill & GitHub Actions Supply-Chain Auditing (`APF301`–`APF305`):**
   - Audits `.mcp.json` / `mcp.json` / `codex.toml`, `SKILL.md` / `AGENTS.md` / `CLAUDE.md`, and `.github/workflows/*.yml` for unpinned `npx`/`uvx` rug-pull vectors, hidden Unicode & HTML comment tool poisoning, credential/shell exfiltration directives, `pull_request_target` unsafe checkouts, script injection, and unpinned third-party actions.
3. **Date-Aware OpenAI & Anthropic Lifecycle Engine (`APF001`–`APF008`, `APF101`–`APF104`):**
   - Dynamically computes active vs. `imminent` vs. `shutdown` status against the current UTC date (covering OpenAI `o3`/`o3-pro`/`gpt-5*` Dec 11, 2026 shutdowns, `gpt-4o`/`gpt-4.1` Jan 2027, `gpt-5.1`/`gpt-5.3-codex` Apr 2027, and retired Anthropic `claude-3-*` models plus `output_format` / required `max_tokens` contracts).
   - Extensible per repository via `.preflight.json` (`custom_retirements`, `disable`, `exclude`, `fail_on`, `baseline`).
4. **Deterministic Codemods (`--fix` / `--fix-dry-run`) & PR Diff Mode (`--diff` / `--staged`):**
   - Previews unified diffs or applies GPT-6.2 upgrades (`response_format` -> `text.format`, `max_tokens` -> `max_output_tokens`, `none`/`minimal` -> `low`, `prompt_cache_retention` -> `prompt_cache_options`).
   - Supports scanning only changed files in a PR (`--diff origin/main`) and emitting collapsible PR summaries (`--format markdown-pr`).
5. **Runtime Fail-Closed Stream Gate & `McpToolFirewall`:**
   - Buffers OpenAI Chat, OpenAI Responses, Anthropic, and MCP streams until complete valid JSON, locks SHA-256 `tools/list` schemas against rug pulls, screens live tool descriptions for poisoning, and blocks argument path-traversal/shell-injection.
6. **Zero Runtime Dependencies (`dependencies = []`):** Pure Python 3.10+ Standard Library (`ast`, `tokenize`, `json`, `csv`, `difflib`, `hashlib`, `re`). Zero outbound network requests and zero telemetry.

---

## GitHub Action, Pre-commit & CLI Quickstart

```yaml
name: Agent Pre-Flight

on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: preflight
        uses: dev-stratum/agent-preflight@v0.2.1
        with:
          path: "."
          format: "github"
          sarif-file: "agent-preflight.sarif"
          fail-on: "error"
      - if: always() && steps.preflight.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.preflight.outputs.sarif-file }}
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.2.1
    hooks:
      - id: agent-preflight
```

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git

agent-preflight .
agent-preflight . --diff origin/main --format markdown-pr
agent-preflight src/ --fix-dry-run
agent-preflight . --format codex-csv --output codex-findings.csv --sarif-out preflight.sarif
python benchmarks/evaluate.py --strict
```
