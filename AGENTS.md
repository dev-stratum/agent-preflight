# Repository Guidance for Coding Agents

This repository hosts `agent-preflight`, a zero-dependency, offline Python 3.10+ static analysis, taint, codemod, MCP 2026-07-28, and migration verification suite for AI/agent codebases.

## Core Engineering Invariants

1. **Zero runtime dependencies**: `dependencies = []` in `pyproject.toml`. Use only the Python 3.10+ standard library inside `src/agent_preflight/`. Do not use Python 3.11+ only APIs (`tomllib`, `StrEnum`, `Self`, `datetime.UTC`).
2. **Offline and zero telemetry**: Never import `urllib`, `http`, `socket`, `ftplib`, `smtplib`, `requests`, `httpx`, or `aiohttp` anywhere inside `src/`.
3. **Strict typing**: Keep `mypy --strict src` passing with 0 errors targeting `python_version = "3.10"`.
4. **Anonymity and LF endings**: Never commit real names, personal emails, OS usernames, hostnames, absolute drive/home paths, or live API key strings. Keep all text files and `src/agent_preflight/py.typed` (exact single `\n` byte) on LF endings.
5. **No third-party registries**: Do not add PyPI, npm, or crates.io publishing workflows.
6. **Zero-finding dogfooding**: Every file in `src/`, `integrations/`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.codex/`, and `.github/workflows/` must pass `agent-preflight` with 0 findings and 0 inline suppressions.

## Architecture Overview

- `src/agent_preflight/models.py` — Core dataclasses, enums, rule metadata, and `FunctionSummary`.
- `src/agent_preflight/rules.py` — 23 rules (`APF001`–`APF009`, `APF101`–`APF104`, `APF201`–`APF204`, `APF301`–`APF306`), date-aware OpenAI (incl. GPT-6.2/6.3 Astra) and Anthropic (incl. Claude 4.x/4.5 retirements & API `2026-10-21`) schedules.
- `src/agent_preflight/structured_data.py` — Zero-dependency Python 3.10+ TOML and line-aware YAML parsers.
- `src/agent_preflight/import_graph.py` — Cross-file constant resolution and inter-procedural function taint summaries for Python, JS/TS, Go, and Rust.
- `src/agent_preflight/clike_lexer.py` — Shared tokenizer for TypeScript, TSX, JavaScript, Go, and Rust.
- `src/agent_preflight/py_scanner.py` — Python `ast` + `tokenize` scanner with cross-file taint propagation.
- `src/agent_preflight/polyglot_scanner.py` — TS/TSX/JS/Go/Rust structural, rule, and taint scanner.
- `src/agent_preflight/js_scanner.py` — Compatibility shim delegating to `polyglot_scanner.py`.
- `src/agent_preflight/manifest_scanner.py` — MCP config, `codex.toml`, `SKILL.md`/`AGENTS.md`/`CLAUDE.md`, and GitHub Actions YAML security scanner.
- `src/agent_preflight/codemod.py` — AST/token-span codemods (comments and string literals are never rewritten).
- `src/agent_preflight/sarif.py` — SARIF 2.1.0, live `openai/codex-security` 13-column CSV & `codex-security.findings` v1.0 JSON exporters (`scanId`, line-independent `identity.anchor`, `informational` enum) + schema validators, and `markdown-pr` formatter.
- `src/agent_preflight/stream_gate.py` — Runtime `StreamToolCallGate`, `guard_tool_stream`, and `McpToolFirewall` (turn-by-turn delayed rug-pull detection + HMAC state-handle binding).
- `src/agent_preflight/cli.py` — CLI entry point with parent-walk `.preflight.json`, hunk-level `--diff`/`--staged`, `--baseline`, `--fix`, and `--verify-codex-schema`.

## Verification Commands

```bash
pytest -v
mypy --strict src
python benchmarks/evaluate.py --strict
python -m agent_preflight --fail-on note src integrations AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
python -m agent_preflight --format codex-json --verify-codex-schema --fail-on none benchmarks/vulnerable
```

## Codex Security Interoperability

- Upload SARIF 2.1.0 to GitHub Code Scanning via `github/codeql-action/upload-sarif@v4` and pull via `npx @openai/codex-security import github`.
- Import `agent-preflight --format codex-csv` or `--format codex-json` directly with `codex-security scan import codex-findings.csv`, `codex-security scan import codex-findings.json --json`, or `codex-security publish scan --to cloud --csv codex-findings.csv --dry-run`.
