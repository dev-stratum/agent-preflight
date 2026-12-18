# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - Unreleased

### Added
- **Date-Aware & Extensible Lifecycle Registry:** Automatic status/severity resolution against current date (`shutdown` vs `imminent` vs `deprecated`), Anthropic Claude 3.x retirements and Messages API checks (`output_format`, required `max_tokens`), plus user-extensible `custom_retirements` in `.preflight.json`.
- **Cross-File Import & Symbol Graph (`import_graph.py`):** Resolves exported model and timeout constants across Python and TS/JS module imports.
- **Standalone Polyglot Benchmark Suite (`benchmarks/` + `benchmarks/evaluate.py`):** Verifiable vulnerable and clean corpus across Python, TypeScript, Go, Rust, MCP configs, `SKILL.md`, and GitHub Actions workflows.
- **Git Diff PR Mode & Governance:** Added `--diff <base-ref>`, `--staged`, `--format markdown-pr`, `.pre-commit-hooks.yaml`, `.preflight.json`, `SECURITY.md`, and `CONTRIBUTING.md`.

## [0.2.0] - 2026-12-09

### Added
- Polyglot taint engine (Python, TS/JS, Go, Rust), MCP/GHA manifest scanner (`APF301`–`APF305`), deterministic `--fix` codemods, `McpToolFirewall`, Codex Security CSV/JSON export, `AGENTS.md`, and `.codex/skills/agent-preflight/SKILL.md`.

## [0.1.0] - 2026-11-23

### Added
- Initial zero-dependency Python/TS/JS scanner, `StreamToolCallGate`, SARIF 2.1.0 output, and cross-OS Composite GitHub Action.
