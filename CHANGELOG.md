# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - Unreleased

### Added
- **Polyglot Static + Taint Engine:** Added native Go (`.go`) and Rust (`.rs`) scanning alongside Python and TypeScript/TSX/JavaScript, plus intra-procedural source-to-sink taint tracking (`APF201`–`APF204`: command injection, dynamic eval/SQLi, path traversal, SSRF) with SARIF 2.1.0 `codeFlows`.
- **MCP, Agent Skill & CI Security Scanner:** Added `manifest_scanner.py` (`APF301`–`APF305`) auditing `.mcp.json`/`codex.toml`, `SKILL.md`/`AGENTS.md`/`CLAUDE.md`, and `.github/workflows/*.yml` for tool poisoning, hidden Unicode/HTML injections, unpinned MCP servers, secrets, `pull_request_target` exploits, and workflow script injection.
- **OpenAI Agents SDK & Reliability Expansion:** Added `APF008` (Agents SDK / `codex_tool` sandbox checks) and `APF104` (unbounded agent loops and Rust `.unwrap()`/`.expect()` panics).
- **Deterministic Codemods (`codemod.py`):** Added `--fix` and `--fix-dry-run` unified-diff migration patching for GPT-6.2 parameters.
- **Runtime `McpToolFirewall`:** Added live SHA-256 tool-definition rug-pull pinning, metadata poisoning scanning, and argument path/shell/exfiltration enforcement in `stream_gate.py`.
- **Codex Ecosystem Integrations:** Added `--format codex-csv`, `--format codex-json`, `--baseline`/`--write-baseline`, `AGENTS.md`, and `.codex/skills/agent-preflight/SKILL.md`.

## [0.1.0] - 2026-11-23

### Added
- Initial zero-dependency Python/TS/JS scanner (`APF001`–`APF007`, `APF101`–`APF103`), `StreamToolCallGate`, SARIF 2.1.0 output, and cross-OS Composite GitHub Action.
