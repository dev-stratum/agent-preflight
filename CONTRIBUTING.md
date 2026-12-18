# Contributing to `agent-preflight`

Thank you for helping strengthen open-source AI and MCP security tooling.

## Core Design Constraints
- **Zero Runtime Dependencies:** `src/agent_preflight/` must use strictly the Python 3.10+ Standard Library (`dependencies = []`).
- **Zero Network / Telemetry:** Do not add outbound HTTP clients, update checkers, or analytics.
- **Cross-OS Determinism:** All paths in findings, SARIF 2.1.0, and exports must normalize to POSIX `/`, and all code must pass on Ubuntu, macOS, and Windows across Python 3.10–3.13.

## Pull Request Checklist
```bash
python -m pip install -e ".[dev]" mypy
python -m pytest -v
python -m mypy --strict src
python benchmarks/evaluate.py --strict
python -m agent_preflight.cli src AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows --fail-on warning
```
