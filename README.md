# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy --strict](https://img.shields.io/badge/mypy-strict-informational)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Zero-dependency security, migration, and runtime verification for AI and MCP codebases.

Runs 100% offline on the Python 3.10+ standard library, with matching zero-dependency runtime SDKs in TypeScript, Go, and Rust. No telemetry, no outbound network imports in `src/`, and no third-party package registries.

## At a Glance

| Area | Coverage |
| :--- | :--- |
| **Source languages** | Python, TypeScript/TSX/JavaScript, Go, Rust, Shell/Bash, Dockerfile, Java, C# |
| **Configs & manifests** | MCP `2026-07-28` configs (`.mcp.json`, Cursor, VS Code, Cline, OpenCode, OpenClaw), `codex.toml`, `requirements.toml`, `.claude/settings*.json`, Agent Skills (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`), GitHub Actions YAML |
| **Standards & exports** | SARIF 2.1.0, live `openai/codex-security` 13-col CSV & v1.0 JSON, CycloneDX 1.6 AI-BOM, OWASP Agentic Top 10 (2026) `ASI01`–`ASI10`, offline HTML, Markdown PR |
| **Runtime guardrails** | `StreamToolCallGate` & `McpToolFirewall` across Python, TypeScript, Go, and Rust (see [`sdks/`](sdks/README.md)) |

## Quickstart

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git@v0.5.8

agent-preflight doctor                                     # Verify runtime, rules, parity & schemas
agent-preflight posture --format markdown .                # OWASP ASI01-ASI10 score + attack chains
agent-preflight inventory --format cyclonedx .             # CycloneDX 1.6 AI-BOM
agent-preflight --bundle-out audit-bundle --fail-on none . # All 7 offline audit artifacts
```

## What It Checks (25 Rules)

| Range | OWASP ASI (2026) | Focus |
| :--- | :--- | :--- |
| `APF001`–`APF009` | `ASI02`, `ASI03`, `ASI04`, `ASI06`, `ASI08`, `ASI10` | Date-aware OpenAI (2025–2027: `dall-e-2`/`3`, `ft:` fine-tunes, `/v1/fine_tuning/jobs`, `/v1/audio/translations`, Jan 14 `gpt-4o`/`4.1`, Jan 20 audio/realtime batch, `gpt-6.3-astra` persistent reasoning + `clock` tool, `gpt-6.2-cyber`, `gpt-live-1.2`) and Anthropic (`claude-sonnet-4-5`, `claude-opus-4-5`, `claude-opus-5-6` / `claude-sonnet-5-6` always-on thinking, `between_tools` / `budget_tokens` 400s, `schema_enforcement_failed`, `thinking_delta` keepalives, `claude-haiku-5-5` 100K 5x cliff, stale `anthropic-beta` headers, API `2026-10-21`), GPT-6.2/6.3 uncached `instructions`, `ultrafast` doubling (`2027-03-01`), >272K context cliff, Agents SDK / `codex_tool` / `claude-agent-sdk` |
| `APF101`–`APF104` | `ASI08`, `ASI09`, `ASI10` | Missing or unbounded HTTP timeouts, swallowed errors, non-abstract stubs, unbounded agent loops, Rust `.unwrap()`/`.expect()` outside `#[cfg(test)]` |
| `APF201`–`APF204` | `ASI02`, `ASI05`, `ASI07` | Polyglot cross-file and intra-procedural taint (Python, TS/JS, Go, Rust) + Java/C# sinks for CWE-78, CWE-94/89, CWE-22, and CWE-918 with multi-file SARIF `codeFlows` |
| `APF301`–`APF308` | `ASI01`–`ASI07`, `ASI09` | Unpinned `npx`/`uvx` MCP servers, hardcoded secrets, over-broad roots & shell wrappers, GitHub Actions `pull_request_target` / script injection / mutable refs, Skill prompt injection & hidden Unicode, MCP `2026-07-28` (removed RPCs, `Mcp-Session-Id`/SSE, DCR without CIMD, missing RFC 9207 `iss`, unverified `requestState`, token passthrough), coding-agent state & policy shield (`.claude/settings.local.json`, `codex.toml` / `requirements.toml` `deny_read`, `CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1`, HTML comments, Unicode Tag `U+E0000`–`U+E007F`, frontmatter `allowed-tools`), and Skill scripts / Dockerfiles |

## Key Capabilities

- **Attack-chain correlation**: Links isolated findings across files into 5 compound exploit chains (`CHAIN-001`–`CHAIN-005`), covering hijack → shell → secret exfil, MCP rug pull → auth flaw → RCE, unbounded autonomy without `deny_read`, CI escalation, and the local-exec + egress + credential trifecta.
- **OWASP Agentic Top 10 (2026) posture**: Maps all 25 rules to `ASI01`–`ASI10` with a deterministic 0–100 score and letter grade (`A`–`F`).
- **CycloneDX 1.6 AI-BOM**: Generates reproducible, schema-validated `aibom.cdx.json` without reading secret values.
- **7-artifact offline bundle**: `--bundle-out` writes `report.html` (zero-CDN, zero-script, XSS-escaped), `report.sarif`, `codex-findings.csv`, `codex-findings.json`, `ai-bom.md`, `aibom.cdx.json`, and `owasp-asi-scorecard.md`.
- **Low-noise triage**: Expiring owner suppressions (`# preflight: ignore[APF001] owner=@team expires=2027-01-14`), early-return sanitizer narrowing, dict-unpack propagation, `.gitignore` + `.preflightignore`, `--only-rules`, `--max-findings`, hunk-level `--diff`/`--staged`, `--baseline`, and `diff-reports`.
- **Integrity & migrations**: SHA-256 LF-normalized lockfiles (`lock`/`verify-lock`), `--verify-deny-diff`, multi-turn `audit-mcp` snapshot verifier, and span-accurate AST/token codemods (`--fix-dry-run` / `--fix`, opt-in `--allow-model-migrations`).

## Native Zero-Dependency Runtime SDKs

See [`sdks/README.md`](sdks/README.md) for usage and test commands. All 4 runtimes implement **`StreamToolCallGate`** and **`McpToolFirewall`** (turn-by-turn delayed rug-pull pinning, prompt-poisoning and Unicode Tag `U+E0000`–`U+E007F` scanning, DLP, workspace containment, RFC 9207 `iss` validation, and HMAC-SHA256 state handles):

- **Python**: `src/agent_preflight/stream_gate.py`
- **TypeScript**: `sdks/typescript/` (strict erasable TS, `node --test`, zero npm deps)
- **Go**: `sdks/go/` (pure Go stdlib, zero `require` lines, `go vet` + `go test`)
- **Rust**: `sdks/rust/` (pure Rust stdlib with NIST/RFC-4231 verified FIPS 180-4 SHA-256 + HMAC-SHA256, zero crates.io deps, `cargo test --offline`)

## GitHub Action & Codex Security Interoperability

```yaml
- uses: dev-stratum/agent-preflight@v0.5.8
  with:
    paths: "."
    format: "sarif"
    sarif-out: "agent-preflight.sarif"
    html-out: "agent-preflight.html"
    diff-ref: "origin/main"
    fail-on: "error"

- uses: github/codeql-action/upload-sarif@v4
  if: ${{ !cancelled() }}
  with:
    sarif_file: "agent-preflight.sarif"
```

```bash
agent-preflight --format codex-csv --verify-codex-schema . > codex-findings.csv
agent-preflight --format codex-json --verify-codex-schema . > codex-findings.json

codex-security scan import codex-findings.csv
codex-security scan import codex-findings.json --json
codex-security publish scan --to cloud --csv codex-findings.csv --dry-run
# External vendor evidence imports (publish findings) require CODEX_SECURITY_ENABLE_EXTERNAL_IMPORTS=1.

npx @openai/codex-security import github
```

`openai/codex-security` 0.15.0 (plus `0.14+`'s `cs dependency alerts`) provides multi-pass patching, attack chains, dependency reachability, and OSV package-vulnerability matching alongside model-assisted security scans. `agent-preflight` complements it with deterministic, offline checks requiring zero model calls or API keys: OpenAI/Anthropic retirements, `ft:` fine-tunes, `requirements.toml` / `codex.toml` `deny_read`, `.claude/settings.local.json`, SHA-256 Skill lockfiles, MCP `2026-07-28`, OWASP `ASI01`–`ASI10`, attack chains, CycloneDX 1.6 AI-BOMs, and native runtime firewalls.

## Common CLI Workflows

```bash
agent-preflight posture --format markdown .
agent-preflight inventory --format cyclonedx . > aibom.cdx.json
agent-preflight --bundle-out audit-bundle --fail-on none .
agent-preflight lock .
agent-preflight verify-lock .
agent-preflight --verify-deny-diff origin/main .
agent-preflight diff-reports old.json new.json --format markdown
agent-preflight audit-mcp --format markdown turn1.json turn2.json
agent-preflight --fix-dry-run src/
agent-preflight doctor
```

## Reference Integrations

- `integrations/typescript/safe_agent_client.ts` — GPT-6.3 Responses API, leading `developer` message, Claude 5.5, abort timeout
- `integrations/go/safe_mcp_gateway.go` — MCP `2026-07-28` OAuth `iss` validation, HMAC state handle, bounded `http.Client`
- `integrations/rust/safe_tool_sandbox.rs` — Path canonicalization, bounded args, zero `.unwrap()`/`.expect()`

## Verification & Benchmarks

- **Offline tests**: `pytest -v` (zero network access, zero runtime dependencies).
- **Strict typing**: `mypy --strict src` targeting Python 3.10 (CI matrix: Python 3.10–3.13 on Linux & Windows).
- **Benchmark corpus**: `python benchmarks/evaluate.py --strict` checks 40 files across 8 languages, MCP configs, Agent Skills, `settings.local.json`, and GitHub Actions YAML (20 vulnerable + 20 clean hard negatives, including Python & TypeScript cross-file taint hops).
- **Native SDK tests**: `sdk-tests` CI job runs `node --test` (TypeScript), `go vet` + `go test` (Go), and `cargo test --offline` (Rust).
- **Dogfooding**: CI enforces 0 findings and 0 inline suppressions across `src/`, `integrations/`, `sdks/`, docs, and workflows.
- **Release assets**: Tagged releases attach deterministic `aibom.cdx.json`, `owasp-asi-scorecard.md`, and `SHA256SUMS.txt`.

## Limitations & Non-Goals

- Static taint uses bounded AST and token summaries — not whole-program SSA, pointer alias analysis, or symbolic execution.
- CycloneDX 1.6 validation checks structural invariants offline without querying external registries or vulnerability feeds.
- Vendor retirement dates reflect point-in-time snapshots (updated through Dec 2026); layer org overrides via `.preflight.json`.
- Runtime SDKs guard calls and metadata in-process; they do not replace OS-level sandboxes or network proxies.
- Not published to PyPI, npm, or crates.io by design — install directly from GitHub tags or use the Composite Action.

## Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.5.8
    hooks:
      - id: agent-preflight
```

## License

MIT — Copyright (c) 2026 dev-stratum.
