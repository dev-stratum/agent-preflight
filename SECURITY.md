# Security Policy

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

https://github.com/dev-stratum/agent-preflight/security/advisories/new

Include:

- Affected version or commit SHA
- Minimal offline reproduction input (no live API keys or personal data)
- Expected behavior vs. observed behavior
- Impact assessment (for example, false negative in a security rule, codemod corruption, or firewall bypass)

## Scope & Guarantees

- `agent-preflight` performs 100% offline local analysis with zero runtime dependencies and zero network imports inside `src/agent_preflight/`.
- Reports are generated locally; no code, prompts, or telemetry leave your machine.
- Security fixes are targeted for the next minor or patch release with regression tests added under `tests/` and `benchmarks/`.
