# Repository Guidance for Coding Agents

This repository hosts `agent-preflight`, a zero-dependency, offline Python 3.10+ AI/MCP security, OWASP Agentic Top 10 (2026) posture, attack-chain correlation, CycloneDX 1.6 AI-BOM, coding-agent lockfile, cross-file taint, and migration verification suite with native zero-dependency runtime SDKs in TypeScript, Go, and Rust.

## Core Engineering Invariants

1. **Zero runtime dependencies**: `dependencies = []` in `pyproject.toml`. Python 3.10+ stdlib only inside `src/agent_preflight/` (no `tomllib`, `StrEnum`, `Self`, `datetime.UTC`). Zero external deps in `sdks/typescript`, `sdks/go`, and `sdks/rust`.
2. **Offline and zero telemetry**: Never import `urllib`, `http`, `socket`, `ftplib`, `smtplib`, `requests`, `httpx`, or `aiohttp` anywhere inside `src/`.
3. **Strict typing**: Keep `mypy --strict src` passing with 0 errors targeting `python_version = "3.10"`.
4. **Anonymity and LF endings**: Never commit real names, personal emails, OS usernames, hostnames, absolute drive/home paths, or live API key strings. Keep all text files and `src/agent_preflight/py.typed` (exact single `\n` byte) on LF endings.
5. **No third-party registries**: Do not add PyPI, npm, or crates.io publishing workflows.
6. **Zero-finding dogfooding**: Every file in `src/`, `integrations/`, `sdks/`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.codex/`, and `.github/workflows/` must pass `agent-preflight` with 0 findings and 0 inline suppressions.

## Architecture Overview

- `src/agent_preflight/` — Core Python 3.10+ engine (25 rules `APF001`–`APF308`): `models.py`, `rules.py`, `owasp_asi.py`, `attack_chains.py`, `cyclonedx.py`, `structured_data.py`, `clike_lexer.py`, `import_graph.py`, `py_scanner.py`, `polyglot_scanner.py`, `extra_lang_scanner.py`, `manifest_scanner.py`, `agent_lock.py`, `report_diff.py`, `codemod.py`, `inventory.py`, `mcp_audit.py`, `html_report.py`, `sarif.py`, `stream_gate.py`, `js_scanner.py`, and `cli.py`.
- `sdks/typescript/` — Zero-dep erasable TypeScript `StreamToolCallGate` & `McpToolFirewall` (`node --test`).
- `sdks/go/` — Zero-dep Go `StreamToolCallGate` & `McpToolFirewall` (`go vet` + `go test`).
- `sdks/rust/` — Zero-dep Rust FIPS 180-4 SHA-256 / HMAC-SHA256, `StreamToolCallGate`, & `McpToolFirewall` (`cargo test --offline`).
- `integrations/` — Clean reference adapters for TypeScript, Go, and Rust.

## Verification Commands

```bash
pytest -v
mypy --strict src
python benchmarks/evaluate.py --strict
python -m agent_preflight --fail-on note src integrations sdks AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
python -m agent_preflight doctor
python -m agent_preflight posture --format markdown .
```
