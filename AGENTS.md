# Repository Guidance for Coding Agents

This repository hosts `agent-preflight`, a zero-dependency, offline Python 3.10+ security, cross-file taint, AI-BOM inventory, MCP `2026-07-28`, and LLM migration verification suite.

## Core Engineering Invariants

1. **Zero runtime dependencies**: `dependencies = []` in `pyproject.toml`. Use only the Python 3.10+ standard library inside `src/agent_preflight/`. Do not use Python 3.11+ only APIs (`tomllib`, `StrEnum`, `Self`, `datetime.UTC`).
2. **Offline and zero telemetry**: Never import `urllib`, `http`, `socket`, `ftplib`, `smtplib`, `requests`, `httpx`, or `aiohttp` anywhere inside `src/`.
3. **Strict typing**: Keep `mypy --strict src` passing with 0 errors targeting `python_version = "3.10"`.
4. **Anonymity and LF endings**: Never commit real names, personal emails, OS usernames, hostnames, absolute drive/home paths, or live API key strings. Keep all text files and `src/agent_preflight/py.typed` (exact single `\n` byte) on LF endings.
5. **No third-party registries**: Do not add PyPI, npm, or crates.io publishing workflows.
6. **Zero-finding dogfooding**: Every file in `src/`, `integrations/`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.codex/`, and `.github/workflows/` must pass `agent-preflight` with 0 findings and 0 inline suppressions.

## Architecture Overview

- `models.py` — Core dataclasses, enums, rule metadata, and `FunctionSummary`.
- `rules.py` — 23 rules (`APF001`–`APF009`, `APF101`–`APF104`, `APF201`–`APF204`, `APF301`–`APF306`), date-aware OpenAI (incl. `dall-e-2`/`3`, `ft:` fine-tunes, GPT-6.2/6.3 Astra) and Anthropic (Claude 4.x/4.5 retirements & API `2026-10-21`) schedules, and opt-in safe model migration map.
- `structured_data.py` — Zero-dependency Python 3.10+ TOML and line-aware YAML parsers.
- `clike_lexer.py` — Shared tokenizer for TypeScript, TSX, JavaScript, Go, and Rust.
- `import_graph.py` — Cross-file constant resolution and inter-procedural function taint summaries for Python, TS/JS, Go, and Rust.
- `py_scanner.py` — Python AST scanner with dict-unpack propagation, early-return sanitizer narrowing, and cross-file taint.
- `polyglot_scanner.py` — TS/TSX/JS/Go/Rust structural, rule, and cross-file taint scanner.
- `js_scanner.py` — Thin compatibility shim delegating to `polyglot_scanner.py`.
- `manifest_scanner.py` — MCP configs (incl. Cursor, VS Code, Cline, OpenCode, `codex.toml`), Agent Skills, and GitHub Actions YAML scanner.
- `codemod.py` — AST/token-span codemods (never rewrites comments or strings; model migrations require explicit opt-in).
- `inventory.py` — Offline AI-BOM inventory & earliest-retirement countdown.
- `mcp_audit.py` — Offline single- and multi-turn MCP `tools/list` snapshot verifier (poisoning + drift).
- `html_report.py` — Self-contained, zero-CDN, zero-script HTML audit report renderer.
- `sarif.py` — SARIF 2.1.0, live `openai/codex-security` 13-col CSV & `codex-security.findings` v1.0 JSON (`scanId`, line-independent `identity.anchor`, `informational` enum) + validators, and `markdown-pr`.
- `stream_gate.py` — Runtime `StreamToolCallGate`, `guard_tool_stream`, and `McpToolFirewall`.
- `cli.py` — CLI entry point supporting default `scan`, `inventory`, `audit-mcp`, and `doctor` subcommands.

## Verification Commands

```bash
pytest -v
mypy --strict src
python benchmarks/evaluate.py --strict
python -m agent_preflight --fail-on note src integrations AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
python -m agent_preflight doctor
```

## Codex Security Interoperability

- Upload SARIF 2.1.0 via `github/codeql-action/upload-sarif@v4` and pull via `npx @openai/codex-security import github`.
- Import CSV/JSON directly with `codex-security scan import codex-findings.csv`, `codex-security scan import codex-findings.json --json`, or `codex-security publish scan --to cloud --csv codex-findings.csv --dry-run`.
