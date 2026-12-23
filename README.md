# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy --strict](https://img.shields.io/badge/mypy-strict-informational)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**agent-preflight** is a zero-dependency, 100% offline **AI/MCP security, OWASP Agentic Top 10 (2026) posture, multi-file attack-chain, CycloneDX 1.6 AI-BOM, coding-agent lockfile, AST codemod, and LLM migration verification platform** — paired with **native zero-dependency runtime guardrail SDKs** for **Python, TypeScript, Go, and Rust**.

It bridges the exact gap between traditional SAST scanners and real-world agentic apps: **8 languages** (**Python, TypeScript/TSX/JavaScript, Go, Rust, Shell/Bash, Dockerfile, Java, and C#**), **MCP `2026-07-28`** configs and multi-turn snapshots, **OpenAI Codex `codex.toml` / `requirements.toml` `deny_read` policies**, **`.claude/settings*.json`** state leaks, **Agent Skills** (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`), and **GitHub Actions YAML** — all with **zero runtime dependencies**, **zero telemetry**, **zero outbound network imports in `src/`**, and **zero third-party package registries**.

## 30-Second Quickstart

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git@v0.5.7

agent-preflight doctor                                     # Verify runtime, rules, parity & schemas
agent-preflight posture --format markdown .                # OWASP ASI01-ASI10 score + Attack Chains
agent-preflight inventory --format cyclonedx .             # Standards-native CycloneDX 1.6 AI-BOM
agent-preflight --bundle-out audit-bundle --fail-on none . # All 7 offline audit artifacts in 1 step
```

## What It Checks (25 Rules)

| Range | OWASP ASI (2026) | Focus |
| :--- | :--- | :--- |
| `APF001`–`APF009` | `ASI02`, `ASI03`, `ASI04`, `ASI06`, `ASI08`, `ASI10` | Date-aware OpenAI (2025–2027, incl. `dall-e-2`/`3`, `ft:<base>:...` fine-tunes, `/v1/fine_tuning/jobs`, `/v1/audio/translations`, `gpt-4o-transcribe-diarize`, `gpt-6.3-astra` official `reasoning.experimental.persistent.deadline="24h"` + `clock` tool, `gpt-6.2-cyber`, `gpt-live-1.2`) and Anthropic (`claude-sonnet-4-5`, `claude-opus-4-5`, `claude-opus-5-6` / `claude-sonnet-5-6` always-on thinking & legacy `budget_tokens` HTTP 400s, `claude-fable-5-2`, `claude-haiku-5-5` 100K 5x cliff, stale `anthropic-beta` headers, API `2026-10-21` removals, `output_format`, `X-Api-Key` & `bedrock-mantle` notes), GPT-6.2/6.3 uncached `instructions` cache trap, `ultrafast` 3x→6x cliff (`2027-03-01`), >272K context cliff, Agents SDK / `codex_tool` / `claude-agent-sdk` |
| `APF101`–`APF104` | `ASI08`, `ASI09`, `ASI10` | Missing/unbounded HTTP timeouts, swallowed exceptions/errors, non-abstract stubs, unbounded agent loops, and Rust `.unwrap()`/`.expect()` outside `#[cfg(test)]` |
| `APF201`–`APF204` | `ASI02`, `ASI05`, `ASI07` | Polyglot cross-file & intra-procedural taint (Python, TS/JS, Go, Rust) + Java/C# sinks for CWE-78 command injection, CWE-94/89 eval/SQLi, CWE-22 path traversal, and CWE-918 SSRF with multi-file SARIF `codeFlows` |
| `APF301`–`APF308` | `ASI01`, `ASI02`, `ASI03`, `ASI04`, `ASI05`, `ASI06`, `ASI07`, `ASI09` | Unpinned `npx`/`uvx` MCP servers, hardcoded secrets (`sk-`, `sk-ant-`, `ghp_`, `AKIA`), over-broad roots & STDIO shell wrappers, GitHub Actions `pull_request_target` / script injection / mutable refs, Skill/AGENTS/CLAUDE.md prompt injection & hidden Unicode, **MCP `2026-07-28`** (removed RPCs, `Mcp-Session-Id`/SSE, DCR without CIMD, missing RFC 9207 `iss`, unverified `requestState`, token passthrough), **coding-agent state & policy shield** (`.claude/settings.local.json`, **`codex.toml` / `requirements.toml` missing `deny_read`**, `CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1`, hidden HTML comments, **Unicode Tag `U+E0000`–`U+E007F`**, frontmatter `allowed-tools`), and **Skill scripts / Dockerfiles** (`curl \| sh`, `eval "$var"`, `USER root`, `ENV` secrets, `:latest`) |

## Why Teams Use It

- **Attack-Chain / Lethal-Trifecta Correlation (`attack_chains.py`)**: Connects isolated findings across files into **5 high-signal multi-step exploit chains** (`CHAIN-001`–`CHAIN-005`) covering hijack→shell→secret exfil, MCP rug-pull→auth flaw→RCE, unbounded autonomous loops without `deny_read`, CI privilege escalation, and the local-exec + egress + credential trifecta.
- **OWASP Agentic Top 10 (2026) Posture (`agent-preflight posture`)**: Maps all 25 rules to `ASI01`–`ASI10` and computes a deterministic 0–100 score and letter grade (`A`–`F`).
- **Standards-Native CycloneDX 1.6 AI-BOM (`inventory --format cyclonedx`)**: Outputs reproducible, schema-validated `aibom.cdx.json` with `machine-learning-model`, MCP `service`, and Agent Skill `file` components — never reading secret values.
- **One-Command Audit Bundle (`--bundle-out audit-bundle`)**: Writes **7 offline artifacts** together: `report.html` (zero-CDN, zero-script, XSS-escaped with Attack Chains & ASI Scorecard), `report.sarif`, `codex-findings.csv`, `codex-findings.json`, `ai-bom.md`, `aibom.cdx.json`, and `owasp-asi-scorecard.md`.
- **Noise Reduction Built In**: Expiring owner suppressions (`# preflight: ignore[APF001] owner=@team expires=2027-01-14`), early-return sanitizer narrowing, dict-unpack propagation, `.gitignore` + `.preflightignore`, `--only-rules`, `--max-findings`, hunk-level `--diff`/`--staged`, `--baseline`, and `diff-reports`.
- **Supply-Chain Integrity & Safe Migration**: `lock`/`verify-lock` (SHA-256 LF-normalized `.agent-preflight.lock.json`), `--verify-deny-diff`, `audit-mcp` multi-turn `tools/list` rug-pull verifier, and span-accurate AST/token codemods (`--fix-dry-run` / `--fix`, opt-in `--allow-model-migrations`).

## Native Zero-Dependency Runtime SDKs (4-Runtime Parity)

All 4 runtimes ship clean, tested, zero-external-dependency implementations of **`StreamToolCallGate`** and **`McpToolFirewall`** (turn-by-turn delayed rug-pull detection, prompt-poisoning & **Unicode Tag `U+E0000`–`U+E007F`** scanning, argument DLP, workspace path containment, **RFC 9207 `iss` validation**, and HMAC-SHA256 state-handle binding):

- **Python**: `src/agent_preflight/stream_gate.py`
- **TypeScript**: `sdks/typescript/` (strict erasable TS, runs natively via `node --test`, zero npm deps)
- **Go**: `sdks/go/` (pure Go stdlib, zero `require` lines, `go vet` + `go test`)
- **Rust**: `sdks/rust/` (pure Rust stdlib with NIST/RFC-4231 verified FIPS 180-4 SHA-256 + HMAC-SHA256, zero crates.io deps, `cargo test --offline`)

## GitHub Composite Action & Codex Security Interoperability

```yaml
- uses: dev-stratum/agent-preflight@v0.5.7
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

Clean, zero-finding adapters live under:

- `integrations/typescript/safe_agent_client.ts` (GPT-6.3 Responses API, leading `developer` message, Claude 5.5 safe call, abort timeout)
- `integrations/go/safe_mcp_gateway.go` (MCP `2026-07-28` stateless OAuth `iss` validation, HMAC state handle, bounded `http.Client` timeout)
- `integrations/rust/safe_tool_sandbox.rs` (Safe path canonicalization, bounded command args, zero `.unwrap()`/`.expect()`)

## Pairing With OpenAI Codex Security

`openai/codex-security` 0.15.0 (plus `0.14+`'s `cs dependency alerts`) provides multi-pass patching, attack chains, dependency reachability, and OSV package-vulnerability matching alongside model-assisted security scans. `agent-preflight` complements it with deterministic, offline checks that require zero model calls or API keys: OpenAI/Anthropic model and endpoint retirements, `ft:` fine-tune tracking, `requirements.toml` / `codex.toml` `deny_read` policies, `.claude/settings.local.json` state leaks, SHA-256 Agent Skill lockfiles, MCP `2026-07-28` compliance, OWASP `ASI01`–`ASI10` posture scoring, cross-file attack chains, CycloneDX 1.6 AI-BOM exports, and zero-dependency TS/Go/Rust runtime firewalls.

## Verification & Benchmarks

- **Offline test suite**: `pytest -v` (zero network access, zero third-party runtime dependencies).
- **Strict typing**: `mypy --strict src` targeting `python_version = "3.10"` (tested across Python 3.10–3.13 on Linux & Windows).
- **Polyglot benchmark corpus**: `python benchmarks/evaluate.py --strict` evaluates 40 files across 8 languages, MCP configs, Agent Skills, `settings.local.json`, and GitHub Actions YAML (20 vulnerable + 20 clean hard negatives, verifying Python and TypeScript cross-file taint hops).
- **Native SDK verification**: `sdk-tests` CI job runs `node --test` (TypeScript), `go vet` + `go test` (Go), and `cargo test --offline` (Rust FIPS 180-4 SHA-256 / HMAC-SHA256).
- **Self-dogfooding**: CI enforces 0 findings and 0 inline suppressions across `src/`, `integrations/`, `sdks/`, docs, and workflows.
- **Release artifacts**: Tagged releases attach deterministic `aibom.cdx.json`, `owasp-asi-scorecard.md`, and `SHA256SUMS.txt`.

## Limitations & Non-Goals

- Static taint analysis uses bounded AST and token-pattern summaries — it does not perform full whole-program SSA, pointer alias analysis, or symbolic execution.
- CycloneDX 1.6 validation checks structural invariants offline; it does not resolve external PURLs or contact vulnerability feeds.
- Vendor model retirement dates and API rules reflect point-in-time snapshots (updated through Dec 23, 2026); custom org policies can be layered via `.preflight.json`.
- Runtime SDKs guard tool calls and metadata in-process; they do not act as OS-level container sandboxes or network proxies.
- Not published to PyPI, npm, or crates.io by design — install directly from GitHub tags or run via the Composite Action.

## Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.5.7
    hooks:
      - id: agent-preflight
```

## License

MIT — Copyright (c) 2026 dev-stratum.
