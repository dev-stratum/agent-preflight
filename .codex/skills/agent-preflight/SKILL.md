---
name: agent-preflight
description: Verify AI/LLM API migrations, AI-BOM inventories, MCP 2026-07-28 configs and snapshots, cross-file taint flows, agent manifests, and CI workflows using agent-preflight.
---

# agent-preflight Skill

Use this skill when modifying LLM integrations, MCP server configs, agent tool loops, or GitHub Actions workflows in this repository.

## Workflow

1. Scan staged changes or generate an AI-BOM countdown:
   ```bash
   python -m agent_preflight --staged --format text
   python -m agent_preflight inventory --format markdown .
   ```
2. Preview safe AST/token-span codemods before editing:
   ```bash
   python -m agent_preflight --fix-dry-run .
   ```
3. Audit captured MCP `tools/list` snapshots when reviewing MCP integrations:
   ```bash
   python -m agent_preflight audit-mcp --format markdown turn1.json turn2.json
   ```
4. Run the full verification suite after edits:
   ```bash
   pytest -v
   mypy --strict src
   python benchmarks/evaluate.py --strict
   python -m agent_preflight --fail-on note src integrations AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
   python -m agent_preflight doctor
   ```

## Standards

- Keep all runtime code strictly on Python 3.10+ standard library modules with zero network imports.
- Do not add inline suppressions to files checked by the dogfooding step.
- Verify `benchmarks/evaluate.py --strict` passes with zero false positives on `benchmarks/clean/`.
