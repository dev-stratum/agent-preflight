# Changelog

All notable changes to `agent-preflight` are documented in this file.

## [0.5.8] - 2026-12-24

### Changed
- Cleaned up GitHub Languages detection in `.gitattributes` by excluding `sdks/**/*.json`, `sdks/**/*.toml`, and `sdks/**/*.mod` so the sidebar reflects only Python, Rust, TypeScript, and Go.
- Redesigned the `README.md` hero section for readability (concise tagline + scannable `At a Glance` table, removing dense bold paragraph walls).
- Added `sdks/README.md` documenting offline test commands and parity guarantees for the TypeScript, Go, and Rust runtime SDKs.
- Synced version `0.5.8` across `pyproject.toml`, `models.py`, `sdks/typescript/package.json`, `sdks/rust/Cargo.toml`, and `README.md`.
- Added `tests/test_v058_polish.py` guarding Linguist exclusions, `sdks/README.md`, and README hero cleanliness.

## [0.5.7] - 2026-12-23

### Fixed
- Fixed `action.yml` failing with exit code 2 when `command: "posture"` or `command: "inventory"` runs without overriding default `format: "github"` (maps `"github"`/`"text"` → `"markdown"` automatically).
- Fixed `gpt-4o-2024-05-13` (and `ft:gpt-4o-2024-05-13:...`) shutdown date to **`2026-10-23`** instead of matching the later `2027-01-14` generic `gpt-4o` rule.
- Updated `gpt-image-1` → `gpt-image-2.5-sunburst`/`flare`, `gpt-image-1-mini`/`1.5` → `gpt-image-2.6-sunburst`/`flare`, `gpt-4o`/`gpt-4.1` notices → official `gpt-6-luna` (with tool/fine-tune caveats for `gpt-6.2-astra`), and `gpt-5.1` → `gpt-6.2-sol`.
- Updated `README.md` to reference `openai/codex-security` `0.15.0`.

### Added
- Completed all 9 models in OpenAI's Jan 20, 2027 audio/realtime retirement batch (`gpt-audio-mini`, `gpt-4o-audio`, `gpt-4o-mini-audio`, `gpt-4o-realtime`, `gpt-realtime-mini`, `gpt-4o-mini-realtime`).
- Added `thinking: {"type": "between_tools"}` HTTP 400 detection on `claude-opus-5-6`, `claude-sonnet-5-6`, and `claude-opus-5-5` (`APF009`, Python + TS/JS).
- Upgraded Claude 5.6 `output_config` `NOTE` to flag silent HTTP 200 `stop_reason='schema_enforcement_failed'` and added `thinking_delta` keepalive / non-streaming summary `NOTE` (no false positives on `5-5`).
- Added regression tests in `tests/test_v057_audit_fixes.py`.

## [0.5.6] - 2026-12-23

### Fixed
- Upgraded `action.yml` from the `v0.4.0` input set to full `v0.5.6` parity (`command` supporting `scan`/`posture`/`inventory`/`verify-lock`/`doctor`, `bundle-out`, `verify-deny-diff`, `no-config`, and outputs `owasp-asi-score` / `owasp-asi-grade`).
- Updated `cli.py` so `--github-output` always computes and emits `owasp_asi_score` and `owasp_asi_grade`.
- Fixed stale `APF001`–`APF306` rule range and missing `sdks` dogfood path in `CONTRIBUTING.md`.
- Synced `.codex/skills/agent-preflight/SKILL.md` with `posture` and `inventory --format cyclonedx`.
- Added `Changelog` URL to `pyproject.toml` and synced `0.5.6` across Python, TypeScript, Rust, and `README.md`.

### Added
- `.github/workflows/release.yml` now attaches deterministic `aibom.cdx.json`, `owasp-asi-scorecard.md`, and `SHA256SUMS.txt` artifacts to every published GitHub Release.
- Added `Pairing With OpenAI Codex Security`, `Verification & Benchmarks`, and `Limitations & Non-Goals` sections to `README.md`.
- Added `tests/test_v056_polish.py` guarding all fixes above.

## [0.5.5] - 2026-12-23

### Added
- **OWASP Top 10 for Agentic Applications (2026) Engine (`owasp_asi.py`)**: Maps all 25 rules (`APF001`–`APF308`) to `ASI01`–`ASI10`, computes deterministic 0–100 posture scores and grades (`A`–`F`), adds **`agent-preflight posture`**, and embeds `owasp_asi` tags in SARIF 2.1.0, JSON, and HTML reports.
- **Cross-File Attack-Chain / Lethal-Trifecta Correlator (`attack_chains.py`)**: Synthesizes 5 deterministic multi-step exploit paths (`CHAIN-001`–`CHAIN-005`) across code, Skills, MCP configs, `codex.toml`, and CI workflows — rendered in JSON, Markdown, `posture`, and offline HTML reports.
- **Standards-Native CycloneDX 1.6 AI-BOM (`cyclonedx.py`)**: Added `agent-preflight inventory --format cyclonedx` and built-in schema validation outputting reproducible `aibom.cdx.json` (models, MCP services, Agent Skills — never reading secret values).
- **OpenAI Codex `requirements.toml` / `codex.toml` `deny_read` policy check (`APF307`)**: Aligns with OpenAI's Codex Security Cookbook by flagging missing `deny_read` protections (`**/.env*`, `**/id_*`, `**/.aws/**`, `**/.kube/**`) on `requirements.toml` and on `read-only`/`workspace-write` `codex.toml` profiles.
- Expanded `--bundle-out` to write 7 offline artifacts (`report.html`, `report.sarif`, `codex-findings.csv`, `codex-findings.json`, `ai-bom.md`, `aibom.cdx.json`, `owasp-asi-scorecard.md`).
- Upgraded `agent-preflight doctor` to verify CycloneDX 1.6 AI-BOM schema validity and 100% OWASP ASI rule mapping coverage.
- Refreshed `README.md` with 30-second Quickstart, OWASP ASI rule table, Attack Chains, and CycloneDX docs.
- Added comprehensive regression tests in `tests/test_v055_flagship.py`.

## [0.5.4] - 2026-12-23
- Added MCP `2026-07-28` removed RPC checks (`DEPRECATED_MCP_METHODS`), OpenAI self-serve fine-tuning cutoff (`/v1/fine_tuning/jobs`, `fine_tuning.jobs.create()`), Anthropic `X-Api-Key` scoping & `bedrock-mantle` notes.

## [0.5.3] - 2026-12-23
- Added `gpt-4o-transcribe-diarize` & `/v1/audio/translations` (`2027-02-26`), `ce-plugins-2026-09-01` stale beta, Claude 5.6 legacy `thinking.budget_tokens` HTTP 400 checks, `output_config` note, and GitHub Dec 2 `pull_request_target` note.

## [0.5.2] - 2026-12-21
- Achieved full 4-runtime `McpToolFirewall` parity (Unicode Tag smuggling + RFC 9207 `validate_oauth_issuer`), official `gpt-6.3-astra` `reasoning.experimental.persistent` checks (Python + TS/JS), `claude-3-haiku` / `tts-1-hd` corrections, restored Pre-commit docs, and added version-sync guard tests.

## [0.5.1] - 2026-12-21
- Added Dec 21 Claude 5.6 always-on thinking, `claude-haiku-5-5` 100K 5x cliff, stale betas, `CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1`, official replacements, and dedicated release/manual macOS smoke job.

## [0.5.0] - 2026-12-21
- Unified platform: coding-agent lockfile, `APF307`/`APF308`, 8 languages, expiring owner suppressions, report diff, audit bundle, and native zero-dep TS/Go/Rust SDKs.

## [0.4.0] - 2026-12-20
- Added `inventory`, `audit-mcp`, `doctor`, offline HTML reports, polyglot cross-file taint, `ft:` fine-tunes, `dall-e-2`/`3`, editor MCP configs, and `.gitignore`/`.preflightignore`.

## [0.3.1] - 2026-12-19
- Added `identity.anchor`, `scanId`, `informational` enum, positional `codex-security scan import` docs, and automated `release.yml`.

## [0.3.0] - 2026-12-19
- Fixed `codex-csv` 13-col headers, added `APF009`, `APF306`, `structured_data.py`, `clike_lexer.py`, AST codemods, delayed rug-pull `McpToolFirewall`, hunk-level `--diff`, and `integrations/`.

## [0.2.1] - 2026-12-17
- Date-aware retirement status, cross-file literal constants, benchmarks, `.pre-commit-hooks.yaml`, `.preflight.json`, and `markdown-pr`.

## [0.2.0] - 2026-11-30
- Expanded to 21 rules across Python, TS/TSX/JS, Go, Rust, MCP configs, Skills, and GitHub Actions YAML.

## [0.1.0] - 2026-11-24
- Initial zero-dependency release.
