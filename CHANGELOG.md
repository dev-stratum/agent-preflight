# Changelog

All notable changes to `agent-preflight` are documented in this file.

## [0.3.1] - 2026-12-19

### Fixed
- Added required `identity.anchor` (line-number-independent slug) and deterministic `scanId` (`cs_<24 hex>`) to `codex-json` output to match live `openai/codex-security` `findings.schema.json` v1.0.
- Aligned `codex-json` / `codex-csv` primary fingerprint identity to exclude line numbers so moving an unchanged finding line preserves `findingId`, `identity.anchor`, and `fingerprints.primary` while updating `occurrenceId`.
- Corrected validator severity enum from `"info"` to `"informational"` to match the live Codex Security schema.
- Fixed `codex-security scan import` CLI syntax in `README.md` and `AGENTS.md` to use positional filenames (`codex-security scan import codex-findings.csv` and `codex-security scan import codex-findings.json --json`).
- Updated `README.md` SARIF upload Action snippet to use `if: ${{ !cancelled() }}`, updated install/action/pre-commit tags to `v0.3.1`, and made the rule catalog heading anchor timeless (`#what-it-checks-23-rules`).

### Added
- `.github/workflows/release.yml`: Automated, zero-third-party-action GitHub Release workflow on `v*` tags that runs tests, `mypy --strict`, benchmarks, and dogfooding before publishing release notes directly from `CHANGELOG.md`.

## [0.3.0] - 2026-12-19

### Breaking Fixes
- Fixed `codex-csv` export headers to match live `openai/codex-security` (`occurrence_id,finding_id,title,summary,severity,confidence,status,close_reason,note,remediation,path,start_line,end_line`).
- Rebuilt `codex-json` export to strictly match `codex-security.findings` v1.0 (`csf_`/`occ_` 24-hex IDs, lowercase `ruleId`, `codex-security/v1:sha256:...` fingerprints, structured `severity`/`confidence`/`taxonomy`/`locations`).

### Added
- **Rule `APF009`**: Anthropic API `2026-10-21` removals (`temperature`, `top_p`, `top_k` hard HTTP 400s), assistant prefill rejection, assistant `document` / user `citations` block checks, retired `claude-opus-4-8` `speed="fast"`, and `claude-agent-sdk` permission hooks.
- **Rule `APF306`**: MCP `2026-07-28` stateless/OAuth compliance (`Mcp-Session-Id`, legacy HTTP+SSE transport, deprecated `Roots`/`Sampling`/`Logging`, DCR without CIMD, missing RFC 9207 `iss` check, unverified `requestState`, token passthrough).
- **OpenAI Dec 2026 updates**: `gpt-6.3-astra` drops (`reasoning.mode="pro"`, `service_tier="ultrafast"`, Chat Completions `reasoning_effort="max"`), GPT-6.2/6.3 uncached top-level `instructions` cache bug (`APF006`), `ultrafast` 3x->6x pricing cliff on `2027-03-01` (`APF007`), `gpt-6-luna` conditional Chat Completions tools, EU data residency fast/priority notice (`2027-01-11`), `gpt-realtime-2`/`gpt-live-1` (`2027-06-01`), self-serve fine-tuning cutoff (`2026-12-15`), non-drop-in `tts-1` warning.
- **Anthropic Dec 2026 updates**: Retired `claude-opus-4` / `claude-sonnet-4` (`2026-06-15`), `claude-opus-4-1` (`2026-08-05`), `claude-sonnet-4-5` (`2026-11-30`), and upcoming `claude-opus-4-5` (`2027-01-22`).
- **True stdlib structured parsers** (`structured_data.py`): Multi-line TOML and indented YAML parsers with 1-based line tracking on Python 3.10+.
- **Cross-file inter-procedural taint** (`import_graph.py`): Constant resolution across Python, JS/TS, Go, and Rust plus multi-file function taint summaries emitting multi-hop SARIF `codeFlows`.
- **Span-accurate codemods** (`codemod.py`): Python AST-span and C-like token-span rewrites that never alter comments or string literals, plus Anthropic `output_format` / `2026-10-21` sampling removals, GPT-6.2/6.3 `instructions` -> leading `developer` message, `ultrafast` -> `fast`, and Go `http.Client{Timeout: ...}`.
- **Shared lexer module** (`clike_lexer.py`) extracted from `polyglot_scanner.py` (removing unreachable dead code).
- **Hardened `McpToolFirewall`**: Turn-by-turn delayed rug-pull detection plus HMAC-SHA256 state-handle binding helpers.
- **Hunk-level `--diff` / `--staged`**, parent-directory `.preflight.json` discovery, and `--verify-codex-schema`.
- Expanded 20-file polyglot benchmark suite with hard negatives (including `gpt-6-luna` + `reasoning_effort="none"` and clean MCP `2026-07-28` handlers).
- Reference zero-finding adapters under `integrations/` (`typescript`, `go`, `rust`) with Linguist attributes.

### Changed
- Stabilized `.github/workflows/tests.yml` with `concurrency` cancel-in-progress and explicit job timeouts.
- Fixed `.egg-info` suffix check in privacy test suite.

## [0.2.1] - 2026-12-17
- Added date-aware `resolve_retirement_status()`, 2025–2027 OpenAI and Claude 3.x schedules, cross-file literal `ProjectSymbolGraph`, standalone `benchmarks/` (34/34), `.pre-commit-hooks.yaml`, `.preflight.json`, `--diff`/`--staged`, `--format markdown-pr`, `SECURITY.md`, and `CONTRIBUTING.md`.

## [0.2.0] - 2026-11-30
- Expanded to 21 rules across Python, TS/TSX/JS, Go, Rust, MCP configs, Agent Skills, and GitHub Actions YAML; intra-procedural taint + SARIF `codeFlows`, codemods, `McpToolFirewall`, Codex exports, baselines, and `AGENTS.md`.

## [0.1.0] - 2026-11-24
- Initial release: zero-dependency Python/TS/JS scanner, `StreamToolCallGate`, SARIF 2.1.0, and cross-OS Composite GitHub Action.
