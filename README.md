# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy --strict](https://img.shields.io/badge/mypy-strict-informational)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**agent-preflight** is a zero-dependency, 100% offline security, cross-file taint, AI-BOM inventory, MCP `2026-07-28`, and LLM migration verification suite for **Python, TypeScript/TSX/JavaScript, Go, Rust**, MCP configs (`.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `cline_mcp_settings.json`, `opencode.json`, `codex.toml`), Agent Skills (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`), and GitHub Actions workflows.

It ships zero runtime dependencies (`dependencies = []`, strictly Python 3.10+ standard library), zero telemetry, and zero outbound network imports inside `src/`.

## What It Checks (23 Rules)

| Range | Focus |
| :--- | :--- |
| `APF001`–`APF009` | Date-aware OpenAI (2025–2027, incl. `dall-e-2`/`3`, `ft:<base>:...` fine-tunes, `gpt-6.3-astra`, `gpt-6.2-*`, Dec 11 `o3`/`gpt-5` shutdowns, Jan 14 `gpt-4o`/`gpt-4.1`, Jun 1 `gpt-realtime-2`/`gpt-live-1`) and Anthropic (`claude-sonnet-4-5` retired Nov 30, `claude-opus-4-5` Jan 22, API `2026-10-21` removal of `temperature`/`top_p`/`top_k`, assistant prefill, `output_format` → `output_config.format`), GPT-6.2/6.3 uncached `instructions` cache trap, `ultrafast` 3x→6x cliff (`2027-03-01`), >272K context cliff, `gpt-6.3-astra` persistent-mode bounds, Agents SDK / `codex_tool` / `claude-agent-sdk` sandboxing |
| `APF101`–`APF104` | Missing/caller-outliving HTTP timeouts, swallowed exceptions/errors, non-abstract stubs, unbounded agent loops, and Rust `.unwrap()`/`.expect()` outside `#[cfg(test)]` |
| `APF201`–`APF204` | Polyglot cross-file & intra-procedural taint analysis (Python, TS/JS, Go, Rust) for CWE-78 command injection, CWE-94/89 eval/SQLi, CWE-22 path traversal, and CWE-918 SSRF with multi-file SARIF `codeFlows` |
| `APF301`–`APF306` | Unpinned `npx`/`uvx` MCP servers, hardcoded secrets (`sk-`, `sk-ant-`, `ghp_`, `AKIA`), over-broad roots & STDIO shell wrappers, GitHub Actions `pull_request_target`/script injection/mutable refs, Skill/AGENTS/CLAUDE.md prompt injection & hidden Unicode, and **MCP `2026-07-28`** stateless/OAuth compliance (legacy `Mcp-Session-Id`/SSE, deprecated `Roots`/`Sampling`/`Logging`, DCR without CIMD, missing RFC 9207 `iss` validation, unverified `requestState`, token passthrough) |

## Subcommands & Key Capabilities

- **`agent-preflight [scan] [paths...]`** — Default scanner with `.gitignore` + `.preflightignore` awareness, `.preflight.json` parent-walk discovery, `--only-rules`, `--max-findings`, hunk-level `--diff`/`--staged`, `--baseline`/`--write-baseline`, and **early-return sanitizer narrowing** + **Python dict-unpack propagation**.
- **`agent-preflight inventory [paths...]`** — Generates an offline **AI-BOM** (JSON or Markdown) listing models, `ft:` fine-tunes, endpoints, MCP servers, Agent Skills, and the earliest upcoming retirement date.
- **`agent-preflight audit-mcp <snapshot1.json> [snapshot2.json ...]`** — Verifies single- or multi-turn captured `tools/list` JSON snapshots for nested schema/description prompt poisoning and delayed rug-pull drift across turns (outputs JSON or Markdown trust grade).
- **`agent-preflight doctor`** — Runs local offline self-diagnostics (Python version, stdlib-only invariants, rule count, live Codex Security CSV/JSON schema round-trip checks).
- **Offline HTML reports** (`--format html` or `--html-out report.html`) — Self-contained, zero-CDN, zero-script HTML audit report with AI-BOM retirement table and taint `codeFlows` breadcrumbs.
- **Span-accurate codemods** (`--fix-dry-run` / `--fix`) — Python AST-span and C-like token-span rewrites that never modify comments or string literals, plus opt-in `--allow-model-migrations` (strictly disabled by default).
- **Runtime guardrails** (`stream_gate.py`) — Fail-closed `StreamToolCallGate` / `guard_tool_stream` plus `McpToolFirewall` with turn-by-turn delayed rug-pull detection, DLP, and HMAC-SHA256 state-handle binding.

## Installation

Install directly from GitHub (no third-party package registries required):

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git@v0.4.0
```

Or run as a GitHub Composite Action:

```yaml
- uses: dev-stratum/agent-preflight@v0.4.0
  with:
    paths: "."
    format: "sarif"
    sarif-out: "agent-preflight.sarif"
    html-out: "agent-preflight.html"
    diff-ref: "origin/main"
    fail-on: "error"

- uses: github/codeql-action/upload-sarif@v4
  if: ${{ !cancelled() }}
  with:
    sarif_file: "agent-preflight.sarif"
```

## Codex Security Workflows

```bash
# Export and self-validate live Codex Security CSV / JSON formats
agent-preflight --format codex-csv --verify-codex-schema . > codex-findings.csv
agent-preflight --format codex-json --verify-codex-schema . > codex-findings.json

# Import directly into openai/codex-security
codex-security scan import codex-findings.csv
codex-security scan import codex-findings.json --json
codex-security publish scan --to cloud --csv codex-findings.csv --dry-run
# Note: external vendor evidence imports (publish findings) require CODEX_SECURITY_ENABLE_EXTERNAL_IMPORTS=1.

# Or ingest SARIF 2.1.0 uploaded to GitHub Code Scanning
npx @openai/codex-security import github
```

## Common CLI Workflows

```bash
agent-preflight inventory --format markdown .
agent-preflight audit-mcp --format markdown turn1.json turn2.json
agent-preflight --format html --html-out report.html --fail-on none .
agent-preflight --staged --format text
agent-preflight --diff origin/main --format markdown-pr
agent-preflight --only-rules APF001,APF201 --max-findings 25 .
agent-preflight --fix-dry-run src/
agent-preflight doctor
```

## Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.4.0
    hooks:
      - id: agent-preflight
```

## Reference Integrations

Clean, zero-finding reference adapters live under:

- `integrations/typescript/safe_agent_client.ts` (GPT-6.3 Responses API, leading `developer` message, Claude 5.5 safe call, abort timeout)
- `integrations/go/safe_mcp_gateway.go` (MCP `2026-07-28` stateless OAuth `iss` validation, HMAC state handle, bounded `http.Client` timeout)
- `integrations/rust/safe_tool_sandbox.rs` (Safe path canonicalization, bounded command args, zero `.unwrap()`/`.expect()`)

## License

MIT — Copyright (c) 2026 dev-stratum.
