# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy --strict](https://img.shields.io/badge/mypy-strict-informational)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**agent-preflight** is a zero-dependency, 100% offline security, taint, codemod, MCP `2026-07-28`, and LLM migration verification suite for **Python, TypeScript/TSX/JavaScript, Go, Rust**, MCP configs, `codex.toml`, Agent Skills (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`), and GitHub Actions workflows.

It ships zero runtime dependencies (`dependencies = []`, strictly Python 3.10+ standard library — no `tomli` workaround needed on Python 3.10), zero telemetry, and zero outbound network imports inside `src/`.

## What It Checks (23 Rules)

| Range | Focus |
| :--- | :--- |
| `APF001`–`APF009` | Date-aware OpenAI (2025–2027, incl. `gpt-6.3-astra`, `gpt-6.2-*`, Dec 11 `o3`/`gpt-5` shutdowns, Jan 14 `gpt-4o`/`gpt-4.1`, Jun 1 `gpt-realtime-2`/`gpt-live-1`) and Anthropic (`claude-sonnet-4-5` retired Nov 30, `claude-opus-4-5` Jan 22, API `2026-10-21` removal of `temperature`/`top_p`/`top_k`, assistant prefill, `output_format` -> `output_config.format`), GPT-6.2/6.3 uncached `instructions` prompt-cache trap, `ultrafast` 3x->6x pricing cliff (2027-03-01), >272K context cliff, Agents SDK / `codex_tool` / `claude-agent-sdk` sandboxing |
| `APF101`–`APF104` | Missing/caller-outliving HTTP timeouts, swallowed exceptions/errors, non-abstract stubs, unbounded agent loops, and Rust `.unwrap()`/`.expect()` outside `#[cfg(test)]` |
| `APF201`–`APF204` | Cross-file & intra-procedural taint analysis (CWE-78 command injection, CWE-94/89 eval/SQLi, CWE-22 path traversal, CWE-918 SSRF) with multi-file SARIF `codeFlows` |
| `APF301`–`APF306` | Unpinned `npx`/`uvx` MCP servers, hardcoded secrets (`sk-`, `sk-ant-`, `ghp_`, `AKIA`), over-broad roots & STDIO shell wrappers, GitHub Actions `pull_request_target`/script injection/mutable refs, Skill/AGENTS/CLAUDE.md prompt injection & hidden Unicode, and **MCP `2026-07-28`** stateless/OAuth security (legacy `Mcp-Session-Id`/SSE, deprecated `Roots`/`Sampling`/`Logging`, DCR without CIMD, missing RFC 9207 `iss` validation, unverified `requestState`, token passthrough) |

## Key Capabilities

- **Cross-file symbol & taint graph** (`import_graph.py`): Resolves imported constants and inter-procedural function taint summaries across Python, JS/TS, Go, and Rust files.
- **Span-accurate codemods** (`--fix-dry-run` / `--fix`): Uses Python AST spans and C-like token spans (never touches comments or string literals) for GPT-6.2/6.3, Anthropic `2026-10-21` / `output_config.format`, and Go `http.Client` timeout migrations.
- **True stdlib TOML & YAML parsers** (`structured_data.py`): Multi-line TOML arrays/inline tables and line-aware YAML blocks on Python 3.10+ without third-party dependencies.
- **Hunk-level git diff scanning**: `--diff origin/main` and `--staged` filter findings down to exact changed line hunks (`git diff -U0`) rather than noisy whole files.
- **Runtime guardrails** (`stream_gate.py`): Fail-closed `StreamToolCallGate` / `guard_tool_stream` plus `McpToolFirewall` with turn-by-turn delayed rug-pull detection (catching benign-then-poisoned metadata shifts across calls), metadata poisoning scanning, argument DLP, and HMAC-SHA256 state-handle binding.
- **Live Codex Security interoperability**:
  - Verified 13-column Cloud CSV (`--format codex-csv`) with headers `occurrence_id,finding_id,title,summary,severity,confidence,status,close_reason,note,remediation,path,start_line,end_line`.
  - Verified `codex-security.findings` v1.0 JSON (`--format codex-json`) with `csf_`/`occ_` 24-hex IDs, `codex-security/v1:sha256:...` fingerprints, and built-in `--verify-codex-schema` self-validation.

## Installation

Install directly from GitHub (no third-party package registries required):

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git@v0.3.1
```

Or run as a GitHub Composite Action:

```yaml
- uses: dev-stratum/agent-preflight@v0.3.1
  with:
    paths: "."
    format: "sarif"
    sarif-out: "agent-preflight.sarif"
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

## Local Verification & CLI Examples

```bash
agent-preflight --staged --format text
agent-preflight --diff origin/main --format markdown-pr
agent-preflight --fix-dry-run src/
agent-preflight --write-baseline .preflight-baseline.json .
agent-preflight --baseline .preflight-baseline.json --fail-on warning .
```

Configuration is loaded automatically by walking up from the current directory to find `.preflight.json` (stopping at `.git` or filesystem root).

## Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.3.1
    hooks:
      - id: agent-preflight
```

## Reference Integrations

Clean, zero-finding reference adapters live under:

- `integrations/typescript/safe_agent_client.ts` (GPT-6.3 Responses API, leading `developer` message, Claude 5.5 safe call, timeout/abort handling)
- `integrations/go/safe_mcp_gateway.go` (MCP `2026-07-28` stateless OAuth `iss` validation, HMAC state handle, bounded `http.Client` timeout)
- `integrations/rust/safe_tool_sandbox.rs` (Safe path canonicalization, bounded command args, zero `.unwrap()`/`.expect()`)

## License

MIT — Copyright (c) 2026 dev-stratum.
