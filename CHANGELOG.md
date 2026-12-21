# Changelog

All notable changes to `agent-preflight` are documented in this file.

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
