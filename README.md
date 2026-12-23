# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy --strict](https://img.shields.io/badge/mypy-strict-informational)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**agent-preflight** is a unified, zero-dependency, 100% offline AI/MCP security, coding-agent lockfile, cross-file taint, AI-BOM, AST codemod, and OpenAI/Anthropic migration verification platform — shipped with **native zero-dependency runtime guardrail SDKs** for **Python, TypeScript, Go, and Rust**.

It scans **8 languages** (**Python, TypeScript/TSX/JavaScript, Go, Rust, Shell/Bash, Dockerfile, Java, and C#**) plus MCP configs (`.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `cline_mcp_settings.json`, `opencode.json`, `openclaw.json`, `codex.toml`), coding-agent state (`.claude/settings.json`, `.claude/settings.local.json`, `.cursor/rules/*`), Agent Skills (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.agents/skills/*`, `.claude/skills/*`), and GitHub Actions workflows.

Zero runtime dependencies (`dependencies = []`, Python 3.10+ stdlib only), zero third-party registries, zero telemetry, and zero outbound network imports inside `src/`.

## What It Checks (25 Rules)

| Range | Focus |
| :--- | :--- |
| `APF001`–`APF009` | Date-aware OpenAI (2025–2027, incl. `dall-e-2`/`3`, `ft:<base>:...` fine-tunes, `gpt-6.3-astra`, `gpt-6.2-cyber`, `gpt-6.2-*`, Dec 11 `o3`/`gpt-5` shutdowns, Jan 14 `gpt-4o`/`gpt-4.1`, Jun 1 `gpt-realtime-2`/`gpt-live-1` → `gpt-live-1.2`) and Anthropic (`claude-sonnet-4-5` retired Nov 30, `claude-opus-4-5` Jan 22 → `claude-opus-5-6`/`claude-sonnet-5-6`, `claude-fable-5-2`, `claude-haiku-5-5` 100K 5x cliff, always-on thinking, stale beta headers, API `2026-10-21` removal of `temperature`/`top_p`/`top_k`, assistant prefill, `output_format` → `output_config.format`), GPT-6.2/6.3 uncached `instructions` cache trap, `ultrafast` 3x→6x cliff (`2027-03-01`), >272K context cliff, `gpt-6.3-astra` persistent-mode bounds, Agents SDK / `codex_tool` / `claude-agent-sdk` sandboxing |
| `APF101`–`APF104` | Missing/caller-outliving HTTP timeouts, swallowed exceptions/errors, non-abstract stubs, unbounded agent loops, and Rust `.unwrap()`/`.expect()` outside `#[cfg(test)]` |
| `APF201`–`APF204` | Polyglot cross-file & intra-procedural taint analysis (Python, TS/JS, Go, Rust) + Java/C# command sinks for CWE-78 command injection, CWE-94/89 eval/SQLi, CWE-22 path traversal, and CWE-918 SSRF with multi-file SARIF `codeFlows` |
| `APF301`–`APF308` | Unpinned `npx`/`uvx` MCP servers, hardcoded secrets (`sk-`, `sk-ant-`, `ghp_`, `AKIA`), over-broad roots & STDIO shell wrappers, GitHub Actions `pull_request_target`/script injection/mutable refs, Skill/AGENTS/CLAUDE.md prompt injection & hidden Unicode, **MCP `2026-07-28`** stateless/OAuth compliance, **coding-agent state & Skill shield** (`APF307`: `.claude/settings.local.json` inline secrets, wildcard `Bash(*)` / missing `deny` rules, hidden HTML comments `<!-- ... -->`, **Unicode Tag smuggling `U+E0000`–`U+E007F`**, risky YAML frontmatter `allowed-tools`), and **Skill scripts / Dockerfiles** (`APF308`: `curl \| sh`, `eval "$var"`, `USER root`, leaked `ENV` keys, unpinned `:latest`) |

## Key Capabilities & Subcommands

- **`agent-preflight [scan] [paths...]`** — Default scanner with `.gitignore` + `.preflightignore`, parent-walk `.preflight.json`, `--only-rules`, `--max-findings`, hunk-level `--diff`/`--staged`, `--baseline`/`--write-baseline`, **expiring owner suppressions** (`# preflight: ignore[APF001] owner=@team expires=2027-01-14`), **evidence/reachability/verify_command** metadata, `--verify-deny-diff <git-ref>`, and **`--bundle-out <dir>`** (exports HTML + SARIF + Codex CSV/JSON + AI-BOM Markdown in one shot).
- **`agent-preflight lock` / `verify-lock`** — Generates and verifies a SHA-256 lockfile (`.agent-preflight.lock.json`) pinning every `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, bundled script, `.claude/settings*.json`, and MCP config to catch silent tampering.
- **`agent-preflight diff-reports <old.json> <new.json>`** — Compares two JSON scans and prints only **new**, **resolved**, and **persistent** findings.
- **`agent-preflight inventory [paths...]`** — Offline **AI-BOM** listing models, `ft:` fine-tunes, retired endpoints, MCP servers, Agent Skills, and earliest upcoming retirement countdown.
- **`agent-preflight audit-mcp <turn1.json> [turn2.json ...]`** — Verifies captured MCP `tools/list` snapshots for nested schema/description poisoning and cross-turn delayed rug-pull drift.
- **`agent-preflight doctor`** — Local offline self-diagnostics (Python version, `py.typed`, rule count, live Codex Security CSV/JSON schema round-trip checks).
- **Span-accurate codemods** (`--fix-dry-run` / `--fix`, optional `--allow-model-migrations`) and self-contained zero-script **HTML reports** (`--format html` / `--html-out`).

## Native Zero-Dependency Runtime SDKs

All 4 runtimes ship clean, tested, zero-external-dependency implementations of **`StreamToolCallGate`** and **`McpToolFirewall`** (turn-by-turn delayed rug-pull detection, prompt-poisoning & Unicode Tag scanning, argument DLP, workspace path containment, RFC 9207 `iss` validation, and HMAC-SHA256 state-handle binding):

- **Python**: `src/agent_preflight/stream_gate.py`
- **TypeScript**: `sdks/typescript/` (erasable strict TypeScript, runs natively via `node --test`)
- **Go**: `sdks/go/` (pure Go stdlib, zero `require` lines, verified via `go vet` + `go test`)
- **Rust**: `sdks/rust/` (pure Rust stdlib with FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 verified against NIST vectors, zero crates.io deps, verified via `cargo test --offline`)

## Installation

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git@v0.5.2
```

Or run as a GitHub Composite Action:

```yaml
- uses: dev-stratum/agent-preflight@v0.5.2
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
agent-preflight --format codex-csv --verify-codex-schema . > codex-findings.csv
agent-preflight --format codex-json --verify-codex-schema . > codex-findings.json

codex-security scan import codex-findings.csv
codex-security scan import codex-findings.json --json
codex-security publish scan --to cloud --csv codex-findings.csv --dry-run
# External vendor evidence imports (publish findings) require CODEX_SECURITY_ENABLE_EXTERNAL_IMPORTS=1.

npx @openai/codex-security import github
```

## Common CLI Workflows

```bash
agent-preflight lock .
agent-preflight verify-lock .
agent-preflight --verify-deny-diff origin/main .
agent-preflight diff-reports old.json new.json --format markdown
agent-preflight --bundle-out audit-bundle --fail-on none .
agent-preflight inventory --format markdown .
agent-preflight audit-mcp --format markdown turn1.json turn2.json
agent-preflight doctor
```

## Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.5.2
    hooks:
      - id: agent-preflight
```

## License

MIT — Copyright (c) 2026 dev-stratum.
