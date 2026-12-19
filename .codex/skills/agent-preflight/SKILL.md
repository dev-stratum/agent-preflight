---
name: agent-preflight
description: Verify AI/LLM API migrations, MCP 2026-07-28 compliance, taint flows, agent manifests, and CI workflows using agent-preflight.
---

# agent-preflight Skill

Use this skill when modifying LLM integrations, MCP server configs, agent tool loops, or GitHub Actions workflows in this repository.

## Workflow

1. Run the scoped scanner against modified files or git diff:
   ```bash
   python -m agent_preflight --staged --format text
   ```
2. Preview safe AST/token-span codemods before editing:
   ```bash
   python -m agent_preflight --fix-dry-run .
   ```
3. Run the full verification suite after edits:
   ```bash
   pytest -v
   mypy --strict src
   python benchmarks/evaluate.py --strict
   python -m agent_preflight --fail-on note src integrations AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
   ```
4. Export findings for Codex Security when requested:
   ```bash
   python -m agent_preflight --format codex-csv --verify-codex-schema . > codex-findings.csv
   python -m agent_preflight --format codex-json --verify-codex-schema . > codex-findings.json
   ```

## Standards

- Keep all runtime code strictly on Python 3.10+ standard library modules with zero network imports.
- Do not add inline suppressions to files checked by the dogfooding step.
- Verify that `benchmarks/evaluate.py --strict` passes with zero false positives on `benchmarks/clean/`.
