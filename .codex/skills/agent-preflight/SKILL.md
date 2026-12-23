---
name: agent-preflight
description: Verify AI/LLM API migrations, coding-agent lockfiles, .claude/settings.local.json, MCP 2026-07-28 configs/snapshots, cross-file taint flows, and CI workflows using agent-preflight.
---

# agent-preflight Skill

Use this skill when modifying LLM integrations, MCP configs, coding-agent settings, Agent Skills, runtime SDKs, or CI workflows in this repository.

## Workflow

1. Scan staged changes and verify the agent lockfile:
   ```bash
   python -m agent_preflight --staged --format text
   python -m agent_preflight verify-lock .
   ```
2. Generate an AI-BOM or offline audit bundle:
   ```bash
   python -m agent_preflight posture --format markdown .
   python -m agent_preflight inventory --format cyclonedx . > aibom.cdx.json
   python -m agent_preflight --bundle-out audit-bundle --fail-on none .
   ```
3. Run the full verification suite after edits:
   ```bash
   pytest -v
   mypy --strict src
   python benchmarks/evaluate.py --strict
   python -m agent_preflight --fail-on note src integrations sdks AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
   python -m agent_preflight doctor
   ```

## Standards

- Keep Python runtime code strictly on Python 3.10+ stdlib with zero network imports, and keep TS/Go/Rust SDKs strictly dependency-free.
- Do not add inline suppressions to files checked by the dogfooding step.
- Verify `benchmarks/evaluate.py --strict` passes with zero false positives on `benchmarks/clean/`.
