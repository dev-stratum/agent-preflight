# Changelog

All notable changes to `agent-preflight` are documented in this file.

## [0.5.4] - 2026-12-23

### Added
- **MCP `2026-07-28` removed RPC checks (`APF306`, Python + TS/JS)**: Added `DEPRECATED_MCP_METHODS` flagging `logging/setLevel`, `notifications/roots/list_changed`, `notifications/initialized`, `resources/subscribe`, and `resources/unsubscribe` (skipping equality comparisons so defensive middleware never false-positives).
- **OpenAI self-serve fine-tuning cutoff (`APF001`)**: Added `/v1/fine_tuning/jobs` (`2026-12-15`) and `fine_tuning.jobs.create()` detection (existing `ft:` models stay usable for inference until their base model retires).
- **Anthropic API `2026-10-21` & Dec 22 notes (`APF009`)**: Flags legacy `X-Api-Key` headers only in Anthropic-scoped files (recommending `Authorization: Bearer`) and emits a `NOTE` when `claude-opus-5-6` / `claude-sonnet-5-6` are paired with `bedrock-mantle`.
- Added regression tests in `tests/test_v054_dec23_mcp_and_ft.py`.

## [0.5.3] - 2026-12-23

### Added
- Added `gpt-4o-transcribe-diarize` (with `diarized_json` parity note) and `/v1/audio/translations` (`2027-02-26`) to OpenAI retirement tracking.
- Added `ce-plugins-2026-09-01` (left beta Dec 14, 2026, noting `content_scan.reason` hyphen-to-underscore change) to `DEPRECATED_ANTHROPIC_BETAS`.
- Extended `claude-opus-5-6` / `claude-sonnet-5-6` checks (`APF009`) in Python and TS/JS to catch legacy `thinking: {"type": "enabled", "budget_tokens": ...}` HTTP 400s and emit a `NOTE` when `output_config` is used (validate parsed JSON server-side).
- Updated `APF304` `pull_request_target` remediation to note GitHub's Dec 2, 2026 default restriction on public repositories.
- Added targeted regression tests in `tests/test_v053_dec23_updates.py`.

## [0.5.2] - 2026-12-21

### Fixed
- **Full 4-runtime `McpToolFirewall` parity**: Added invisible Unicode Tag smuggling (`U+E0000`–`U+E007F`) scanning and RFC 9207 `validate_oauth_issuer()` (`allowed_issuer`) to Python `src/agent_preflight/stream_gate.py`, matching the TypeScript, Go, and Rust SDKs.
- Corrected `claude-3-haiku-20240307` / `claude-3-haiku` retirement date to `2026-04-20` (matching official Anthropic docs).
- Corrected `tts-1-hd` recommended replacement to `gpt-realtime-2.1-mini` (matching official OpenAI deprecations table).
- Clarified why opt-in `SAFE_AUTO_MODEL_MIGRATIONS` targets `claude-*-5-5` (stricter ZDR retention) while advisory notices mention `claude-opus-5-6` / `claude-sonnet-5-6`.
- Restored the `Pre-commit Hook` section in `README.md` matching `.pre-commit-hooks.yaml`, synchronized `0.5.2` across Python, TypeScript, Rust, and `README.md`, and eliminated the `APF307` self-hit in `manifest_scanner.py` / `py_scanner.py`.

### Added
- **Official `gpt-6.3-astra` `reasoning.experimental.persistent` checks (Python + TS/JS)**: Validates `deadline="24h"`, warns when the hosted `clock` tool is missing, flags conflicting `effort`/`reasoning_effort`, and checks turn/time/approval bounds (`APF003` / `APF008`).
- Expanded `agent-preflight doctor` to self-verify Unicode Tag smuggling and RFC 9207 issuer parity.
- Added cross-repo version-synchronization and parity regression tests (`tests/test_v052_parity_and_fixes.py`).

## [0.5.1] - 2026-12-21

### Fixed
- Updated official OpenAI retirement replacements (`gpt-5-pro`/`o3-pro` → `gpt-6.2-sol` with `reasoning.mode='pro'`, `gpt-5-mini` → `gpt-6.1-terra`, `gpt-audio` → `gpt-audio-1.5`, `whisper-1`/`gpt-4o-transcribe` → `gpt-live-transcribe`, `gpt-4o-mini-transcribe` → `gpt-transcribe`, `gpt-image-1-mini`/`1.5`/`chatgpt-image-latest` → `gpt-image-2.5-sunburst`).
- Updated official Anthropic retirement replacements (`claude-sonnet-4-5` → `claude-sonnet-5-6`, `claude-opus-4-5` → `claude-opus-5-6` with 30-day retention / ZDR note).
- Moved `macos-latest` Action smoke test into a dedicated `action-smoke-macos` job (`push: tags: ["v*"]` and `workflow_dispatch`, `timeout-minutes: 10`) so GitHub's Dec 2026 macOS runner queue shortage stops randomly flaking routine `main` pushes while still verifying macOS on every release.

### Added
- **Claude Opus 5.6 / Sonnet 5.6 always-on thinking check (`APF009`)**: Flags `thinking={"type": "disabled"}` (and JS/TS `thinking: { type: "disabled" }`) on `claude-opus-5-6` and `claude-sonnet-5-6`.
- **`gpt-6.3-astra` persistent-mode conflict check (`APF003`)**: Flags setting `reasoning_effort` or `reasoning.effort` when `reasoning.mode="persistent"`.
- **`claude-haiku-5-5` 100K-token 5x pricing cliff (`APF007`)**: Warns when token budgets exceed 100,000 tokens (`$0.10/$0.50` → `$0.50/$2.50` per MTok).
- **Stale `anthropic-beta` header detection (`APF009`)**: Flags `files-api-2025-04-14` and `skills-2025-10-02` (left beta Aug 19, 2026).
- **Claude Code fail-open opt-out (`APF307`)**: Flags `CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1` in `.claude/settings*.json`, GitHub Actions workflows, shell scripts, Dockerfiles, and Python code.

## [0.5.0] - 2026-12-21

### Added
- **Rule `APF307` — Coding-Agent State & Skill Shield** (`manifest_scanner.py`):
  - Scans `.claude/settings.json` and `.claude/settings.local.json` for leaked inline secrets inside `permissions.allow` shell commands, wildcard `Bash(*)` / shell allow rules, and missing protective `deny` rules.
  - Scans `.cursor/rules/*`, `.agents/skills/*`, `.claude/skills/*`, `openclaw.json`, and `.openclaw.json`.
  - Upgrades `SKILL.md` / `AGENTS.md` / `CLAUDE.md` scanning to detect hidden **HTML comments (`<!-- ... -->`)**, **Unicode Tag smuggling (`U+E0000`–`U+E007F`)**, risky YAML frontmatter `allowed-tools` grants, and named MCP tool hijack patterns.
- **Coding-Agent Lockfile** (`agent_lock.py`): New `agent-preflight lock` and `agent-preflight verify-lock` subcommands pinning SHA-256 digests of Skills, `AGENTS.md`, `CLAUDE.md`, bundled scripts, agent settings, and MCP configs in `.agent-preflight.lock.json`, plus `--verify-deny-diff <git-ref>` to catch quietly deleted `deny` rules.
- **Rule `APF308` & 4 New Scanner Languages** (`extra_lang_scanner.py`): Added **Shell/Bash** (`.sh`, `.bash`, skill scripts), **Dockerfile** (`Dockerfile`, `*.Dockerfile`), **Java** (`.java`), and **C#** (`.cs`) security and migration scanning (bringing total coverage to 8 languages + configs/skills/CI).
- **Expiring Owner Suppressions & Evidence Metadata**: Supports `owner=@team expires=YYYY-MM-DD reason="..."` on inline suppressions (expired suppressions automatically re-fire as errors) and adds `reachability`, `uncertainty`, `evidence`, and `verify_command` across JSON, SARIF properties, and HTML reports.
- **Report Diff & Offline Audit Bundle**: Added `agent-preflight diff-reports <old.json> <new.json>` and `--bundle-out <dir>` (exports HTML + SARIF + Codex CSV/JSON + AI-BOM Markdown in one command).
- **Native Zero-Dependency Runtime SDKs**:
  - `sdks/typescript/` — Erasable strict TypeScript `StreamToolCallGate` & `McpToolFirewall` (`node --test`).
  - `sdks/go/` — Pure Go stdlib `StreamToolCallGate` & `McpToolFirewall` (`go vet` + `go test`).
  - `sdks/rust/` — Pure Rust stdlib FIPS 180-4 SHA-256 / RFC 2104 HMAC-SHA256, `StreamToolCallGate`, & `McpToolFirewall` (`cargo test --offline`).
- Added `sdk-tests` CI job running native TypeScript, Go, and Rust test suites on `ubuntu-latest`.
- Updated `gpt-live-1` replacement guidance to `gpt-live-1.2` (launched Dec 18, 2026).

### Changed
- Expanded `benchmarks/` with Shell, Dockerfile, Java, C#, `.claude/settings.local.json`, and HTML-comment/Unicode-Tag `SKILL.md` fixtures plus clean counterparts.
- Updated dogfooding across CI and tests to cover `sdks/` with zero findings.

## [0.4.0] - 2026-12-20
- Added `inventory` (AI-BOM + retirement countdown), `audit-mcp` (multi-turn snapshot verifier), `doctor`, offline HTML reports, polyglot cross-file taint summaries, `ft:` fine-tunes, `dall-e-2`/`3`, `gpt-6.3-astra` persistent mode, editor MCP config paths, `.gitignore`/`.preflightignore`, `--only-rules`, `--max-findings`, and opt-in `--allow-model-migrations`.

## [0.3.1] - 2026-12-19
- Added `identity.anchor` + `scanId` + `informational` enum to `codex-json`, fixed `codex-security scan import` positional syntax, and added `.github/workflows/release.yml`.

## [0.3.0] - 2026-12-19
- Fixed `codex-csv` 13-col headers, added `APF009`, `APF306`, `gpt-6.3-astra`, `structured_data.py`, `clike_lexer.py`, AST/token-span codemods, delayed rug-pull `McpToolFirewall`, hunk-level `--diff`/`--staged`, and `integrations/`.

## [0.2.1] - 2026-12-17
- Date-aware retirement status, cross-file literal constants, benchmarks, `.pre-commit-hooks.yaml`, `.preflight.json`, and `markdown-pr`.

## [0.2.0] - 2026-11-30
- Expanded to 21 rules across Python, TS/TSX/JS, Go, Rust, MCP configs, Skills, and GitHub Actions YAML.

## [0.1.0] - 2026-11-24
- Initial zero-dependency release.
