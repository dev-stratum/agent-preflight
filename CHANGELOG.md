# Changelog

All notable changes to `agent-preflight` are documented in this file.

## [0.4.0] - 2026-12-20

### Added
- **`agent-preflight inventory`**: Offline AI-BOM (Bill of AI Materials) generator in JSON or Markdown listing every model, `ft:` fine-tune, retired endpoint, MCP server, Agent Skill, and the earliest upcoming retirement countdown.
- **`agent-preflight audit-mcp`**: Offline single- and multi-turn `tools/list` JSON snapshot verifier detecting nested schema/description prompt poisoning and delayed rug-pull drift across turns.
- **`agent-preflight doctor`**: Self-diagnostics verifying Python version, zero-dependency invariants, rule catalog count, and live Codex Security CSV/JSON schema round-trip checks.
- **Offline HTML reports** (`--format html` / `--html-out`): Self-contained, zero-CDN, zero-script, strictly escaped HTML report with AI-BOM retirement table and multi-file taint `codeFlows`.
- **Polyglot cross-file taint summaries** (`import_graph.py`): Extended inter-procedural `FunctionSummary` extraction from Python-only to TypeScript/TSX/JS, Go, and Rust, emitting multi-file `TaintHop` chains.
- **Fine-tune & image retirements**: Added `ft:<base>:<org>:<suffix>:<id>` base-model resolution and `dall-e-2`/`dall-e-3` (`2026-05-12`) in `rules.py`, plus updated official replacement guidance (`gpt-6.2-sol`, `gpt-6.3-astra`).
- **`gpt-6.3-astra` persistent-mode guardrail** (`APF008`): Flags unbounded autonomous `persistent` mode calls missing `max_turns`/`max_steps`/`timeout`/`approval_policy`.
- **Real editor MCP config paths** (`manifest_scanner.py`): Added `.cursor/mcp.json`, `.vscode/mcp.json`, `cline_mcp_settings.json`, `opencode.json` (`"mcp"` key), `.mcp.yaml`, and `.mcp.yml`.
- **Adoption ergonomics** (`cli.py`): `.gitignore` + `.preflightignore` support, `--only-rules`, `--max-findings`, backward-compatible `scan` subcommand, and opt-in `--allow-model-migrations` for codemods (off by default).
- Expanded benchmark suite with TS/JS cross-file taint, `ft:` fine-tune, `dall-e-3`, persistent-mode, and real-world hard-negative clean fixtures.

### Fixed
- Fixed `import_graph.py` Python summary extractor so a source call assigned to an unused variable no longer marks a constant-returning helper as tainted.
- Added Python in-function dict-literal & `**cfg` unpack propagation plus early-return/raise sanitizer narrowing to cut false positives on real-world repositories.
- Updated `action.yml` with `html-out`, `only-rules`, and `max-findings` inputs.
- Corrected `match_retired_model` return-tuple docstring in `rules.py`.

## [0.3.1] - 2026-12-19

### Fixed
- Added required `identity.anchor` (line-number-independent slug) and deterministic `scanId` (`cs_<24 hex>`) to `codex-json` output to match live `openai/codex-security` `findings.schema.json` v1.0.
- Aligned `codex-json` / `codex-csv` primary fingerprint identity to exclude line numbers so moving an unchanged finding line preserves `findingId`, `identity.anchor`, and `fingerprints.primary` while updating `occurrenceId`.
- Corrected validator severity enum from `"info"` to `"informational"` to match the live Codex Security schema.
- Fixed `codex-security scan import` CLI syntax in `README.md` and `AGENTS.md` to use positional filenames (`codex-security scan import codex-findings.csv` and `codex-security scan import codex-findings.json --json`).
- Updated `README.md` SARIF upload Action snippet to use `if: ${{ !cancelled() }}`, updated tags, and made the rule catalog heading anchor timeless (`#what-it-checks-23-rules`).

### Added
- `.github/workflows/release.yml`: Automated, zero-third-party-action GitHub Release workflow on `v*` tags.

## [0.3.0] - 2026-12-19
- Fixed `codex-csv` 13-column headers, added `APF009` (Anthropic `2026-10-21`), `APF306` (MCP `2026-07-28`), `gpt-6.3-astra`, `structured_data.py`, `clike_lexer.py`, AST/token-span codemods, delayed rug-pull `McpToolFirewall`, hunk-level `--diff`/`--staged`, parent-walk `.preflight.json`, and clean `integrations/` adapters.

## [0.2.1] - 2026-12-17
- Date-aware retirement status, 2025–2027 schedules, cross-file literal constants, benchmarks, `.pre-commit-hooks.yaml`, `.preflight.json`, and `markdown-pr`.

## [0.2.0] - 2026-11-30
- Expanded to 21 rules across Python, TS/TSX/JS, Go, Rust, MCP configs, Skills, and GitHub Actions YAML with intra-procedural taint, codemods, and `McpToolFirewall`.

## [0.1.0] - 2026-11-24
- Initial release: zero-dependency Python/TS/JS scanner, `StreamToolCallGate`, SARIF 2.1.0, and Composite GitHub Action.
