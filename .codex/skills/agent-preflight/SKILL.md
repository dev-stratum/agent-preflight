---
name: agent-preflight
description: Audit OpenAI API migrations, cross-language taint paths (Python, TS/JS, Go, Rust), MCP tool poisoning/rug-pulls, and GitHub Actions CI security before merging changes.
---

# agent-preflight Codex Skill

Use this skill whenever reviewing pull requests, migrating OpenAI SDK workloads to GPT-6.2/Responses API, auditing MCP servers, or hardening CI workflows.

## Standard Audit Commands
- Scan repository and emit SARIF 2.1.0 + Codex Security Cloud CSV:
  ```bash
  python -m agent_preflight.cli . --format text --sarif-out agent-preflight.sarif
  python -m agent_preflight.cli . --format codex-csv --output codex-findings.csv --fail-on none
  ```
- Preview deterministic GPT-6.2 migration patches without modifying disk:
  ```bash
  python -m agent_preflight.cli . --fix-dry-run
  ```
- Review high-confidence `APF2xx` taint traces and `APF3xx` MCP/CI findings first, verify source-to-sink reachability, and confirm tests and `mypy --strict` pass after applying fixes.
