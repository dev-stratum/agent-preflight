# AGENTS.md — Repository Engineering Guidelines for `agent-preflight`

## Architecture & Invariants
- Zero runtime dependencies (`dependencies = []` in `pyproject.toml`); use strictly the Python 3.10+ Standard Library inside `src/agent_preflight/`.
- Zero outbound HTTP requests, analytics, or update checks anywhere in `src/` or `tests/`.
- Keep all findings deterministic (sorted by `file_path`, `line`, `column`, `rule_id`) and POSIX-relative (`/`).
- Every public module in `src/agent_preflight/` must pass `mypy --strict src`, `pytest -v`, and self-dogfooding via `python -m agent_preflight.cli src .codex AGENTS.md .github/workflows --fail-on warning`.

## Local Verification Commands
```bash
python -m pytest -v
python -m mypy --strict src
python -m agent_preflight.cli src .codex AGENTS.md .github/workflows --fail-on warning
```
