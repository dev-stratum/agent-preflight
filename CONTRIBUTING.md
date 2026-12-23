# Contributing

Contributions that improve detection accuracy, eliminate false positives, strengthen zero-dependency parsers, or add real-world benchmark cases are welcome.

## Local Setup

```bash
git clone https://github.com/dev-stratum/agent-preflight.git
cd agent-preflight
python -m pip install -e ".[dev]" mypy
```

## Required Checks Before Opening a Pull Request

```bash
pytest -v
mypy --strict src
python benchmarks/evaluate.py --strict
python -m agent_preflight --fail-on note src integrations sdks AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
python -m agent_preflight doctor
```

## Engineering Rules

1. **Zero runtime dependencies**: Python 3.10+ standard library only inside `src/agent_preflight/` (no `tomllib`, `StrEnum`, `Self`, or `datetime.UTC`). Zero external dependencies inside `sdks/typescript`, `sdks/go`, and `sdks/rust`.
2. **Zero network/telemetry imports**: Offline-only execution is enforced by AST tests in `tests/test_cli_sarif_and_privacy.py`.
3. **Rule stability**: Keep existing rule IDs (`APF001`–`APF308`, 25 rules) stable. Every new check needs both vulnerable and clean benchmark coverage proving false-positive resistance.
4. **Privacy hygiene**: Never commit real names, personal emails, local absolute paths, or live API keys. Use RFC 2606 `@example.com` addresses and synthetic dummy tokens.
5. **Line endings**: Keep LF line endings across all files (enforced via `.gitattributes`). `src/agent_preflight/py.typed` must remain a single `\n` byte.

## Reporting False Positives or Stale Dates

Open an issue with the rule ID, minimal sanitized snippet, language version, and primary vendor documentation reference so the rule and benchmark suite can be updated together.
