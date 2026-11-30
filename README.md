# agent-preflight

[![Tests and Preflight](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy strict](https://img.shields.io/badge/typing-mypy%20--strict-blue)
![SARIF 2.1.0](https://img.shields.io/badge/reporting-SARIF%202.1.0-informational)
![MIT License](https://img.shields.io/badge/license-MIT-green)

**Zero-dependency polyglot security, taint-flow, codemod, and runtime MCP/agent firewall for AI codebases.**

`agent-preflight` audits **Python**, **TypeScript/TSX/JavaScript**, **Go**, **Rust**, **MCP/Agent Skill manifests**, and **GitHub Actions CI workflows**—catching cross-language source-to-sink taint exploits, MCP tool poisoning & rug pulls, CI script injection, breaking OpenAI model shutdowns, and GPT-6.2/Agents SDK pitfalls—with deterministic `--fix` codemods, **SARIF 2.1.0 `codeFlows`**, **`openai/codex-security`** CSV/JSON exports, a native **Codex CLI Skill**, and a fail-closed runtime stream & MCP tool firewall.

---

## Architecture & Capabilities

1. **Cross-Language Taint & Dataflow Engine (`APF201`–`APF204`):** Tracks untrusted inputs (HTTP/request parameters, MCP tool payloads, LLM completions, CLI args) across **Python, TypeScript/JS, Go, and Rust** to dangerous sinks:
   - Command/shell injection (`CWE-78`), dynamic `eval`/SQL injection (`CWE-94`/`CWE-89`), uncontained path traversal (`CWE-22`), and unvalidated SSRF (`CWE-918`) with SARIF `codeFlows` evidence traces.
2. **MCP Server, Agent Skill & GitHub Actions Supply-Chain Auditing (`APF301`–`APF305`):**
   - Audits `.mcp.json` / `mcp.json` / `codex.toml`, `SKILL.md` / `AGENTS.md` / `CLAUDE.md`, and `.github/workflows/*.yml`: detects unpinned `npx`/`uvx` MCP servers (rug-pull vector), hidden Unicode bidi/zero-width & HTML comment tool poisoning, credential/shell exfiltration directives, `pull_request_target` unsafe checkouts, workflow script injection, and unpinned third-party actions.
3. **OpenAI API, GPT-6.2 & Agents SDK Lifecycle (`APF001`–`APF008`, `APF101`–`APF104`):**
   - Covers 2026–2027 model/endpoint shutdowns (`o3-pro`, `gpt-5-pro`, `gpt-5.1`, `gpt-5.3-codex`, `/v1/prompts`, `/v1/evals`), Responses-only tools, `reasoning.effort` none/minimal rejections, `text.format`/`max_output_tokens`, `prompt_cache_options`, >272K cliff, `openai-agents` un-sandboxed `codex_tool`, unbounded agent loops, caller-outliving timeouts, swallowed errors, and Rust `.unwrap()`/stub panics.
4. **Deterministic Codemods (`--fix` / `--fix-dry-run`):** Previews unified diffs or applies safe AST-aligned GPT-6.2 parameter migrations cleanly on disk.
5. **Runtime Fail-Closed Stream Gate & `McpToolFirewall`:** Buffers OpenAI Chat, Responses, Anthropic, and MCP streams until verified complete JSON, pins `tools/list` SHA-256 schemas against rug pulls, scans live tool metadata for poisoning, and blocks argument path-traversal/shell-injection before execution.
6. **Zero Runtime Dependencies (`dependencies = []`):** Pure Python 3.10+ Standard Library (`ast`, `tokenize`, `json`, `csv`, `difflib`, `hashlib`, `re`). Zero outbound network requests and zero telemetry.

---

## GitHub Action, Codex Security & CLI Quickstart

```yaml
name: Agent Pre-Flight

on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: preflight
        uses: dev-stratum/agent-preflight@v0.2.0
        with:
          path: "."
          format: "github"
          sarif-file: "agent-preflight.sarif"
          fail-on: "error"
      - if: always() && steps.preflight.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.preflight.outputs.sarif-file }}
```

### CLI, Baseline, Codemods & Codex Security Export

```bash
pip install git+https://github.com/dev-stratum/agent-preflight.git

# Polyglot scan across Python, TS/JS, Go, Rust, MCP configs, Skills, and Workflows
agent-preflight .

# Preview or apply deterministic GPT-6.2 migration patches
agent-preflight src/ --fix-dry-run
agent-preflight src/ --fix

# Export SARIF 2.1.0 + Codex Security Cloud CSV + Codex Findings JSON
agent-preflight . --format codex-csv --output codex-findings.csv --sarif-out preflight.sarif
agent-preflight . --format codex-json --output codex-findings.json

# Create or filter against a baseline fingerprint file
agent-preflight . --write-baseline .preflight-baseline.json
agent-preflight . --baseline .preflight-baseline.json
```

---

## Complete Rule Reference (21 Rules)

| Rule | Severity | CWE | Targets | What It Detects |
| --- | --- | --- | --- | --- |
| `APF001` | `error`/`warning` | `CWE-477` | Py, TS/JS, Go, Rust | Shut-down/retiring OpenAI models & `/v1/assistants`, `/v1/threads`, `/v1/prompts`, `/v1/evals` |
| `APF002` | `error` | `CWE-20` | Py, TS/JS, Go, Rust | `chat.completions` passing `tools` to Responses-only models (`gpt-6-astra`, `gpt-6.2-*`) |
| `APF003` | `error`/`warning` | `CWE-20` | Py, TS/JS, Go, Rust | Rejected `reasoning.effort` (`none`/`minimal`) & unsupported GPT-6.2 sampling/`flex` |
| `APF004` | `error`/`warning` | `CWE-477` | Py, TS/JS, Go, Rust | Legacy `response_format`, `max_tokens`, `messages` on Responses API |
| `APF005` | `warning` | `CWE-664` | Py, TS/JS | Prefix history mutation dropping GPT-6.2 reasoning items |
| `APF006` | `warning` | `CWE-400` | Py, TS/JS | Prompt-cache breakers (dynamic prefixes, top-level `instructions`, `prompt_cache_retention`) |
| `APF007` | `warning` | `CWE-400` | Py, TS/JS, Go, Rust | Context/token budgets exceeding the `272,000`-token GPT-6.2 pricing cliff |
| `APF008` | `warning` | `CWE-250` | Py, TS/JS | OpenAI Agents SDK un-sandboxed `codex_tool` / implicit unpinned model defaults |
| `APF101` | `error` | `CWE-400` | Py, TS/JS, Go, Rust | Child/retry timeouts exceeding enclosing caller deadline or unconfigured HTTP timeouts |
| `APF102` | `error` | `CWE-390` | Py, TS/JS, Go, Rust | Swallowed exceptions (`except: pass`, `catch {}`, Go `_ =`, Rust `let _ =`) |
| `APF103` | `error` | `CWE-758` | Py, TS/JS, Go, Rust | Non-abstract stubs (`NotImplementedError`, `todo!()`, `unimplemented!()`) |
| `APF104` | `warning`/`error` | `CWE-834` | Py, TS/JS, Go, Rust | Unbounded agent loops missing `max_turns`/`max_steps` or Rust `.unwrap()`/`.expect()` panics |
| `APF201` | `error` | `CWE-78` | Py, TS/JS, Go, Rust | Tainted input flowing to shell/process execution (`shell=True`, `exec`, `sh -c`) |
| `APF202` | `error` | `CWE-94` | Py, TS/JS, Go, Rust | Tainted input flowing to dynamic `eval`/`exec` or interpolated SQL queries |
| `APF203` | `error` | `CWE-22` | Py, TS/JS, Go, Rust | Tainted file path reaching filesystem read/write without containment check |
| `APF204` | `error` | `CWE-918` | Py, TS/JS, Go, Rust | Tainted URL reaching outbound HTTP client (`SSRF`) |
| `APF301` | `warning` | `CWE-494` | MCP Configs | Unpinned `npx -y` / `uvx` MCP server package versions (rug-pull vector) |
| `APF302` | `error` | `CWE-798` | MCP, Skills, CI | Hardcoded secrets or API tokens in configs/workflows |
| `APF303` | `error`/`warning` | `CWE-732` | MCP Configs | Over-broad filesystem roots (`/`), shell wrappers, or plaintext `http://` remote MCP |
| `APF304` | `error` | `CWE-829` | GitHub Actions | `pull_request_target` unsafe checkout, expression script injection, unpinned actions |
| `APF305` | `error` | `CWE-74` | MCP, Skills, Tools | Tool poisoning / prompt injection (hidden Unicode bidi/zero-width, HTML comments, exfil directives) |

---

## Runtime Stream Gate & MCP Tool Firewall

```python
from agent_preflight import McpToolFirewall, StreamToolCallGate, guard_tool_stream

# 1. Fail-closed stream gate (OpenAI Chat, Responses, Anthropic, MCP)
for call in guard_tool_stream(sse_lines):
    execute_tool(call.name, call.arguments)

# 2. Live MCP rug-pull pinning + metadata poisoning + argument DLP firewall
firewall = McpToolFirewall(allowed_root="./workspace")
firewall.register_tools(initial_tools_list)  # locks SHA-256 schema/description hashes
firewall.validate_call("read_file", {"path": "docs/spec.md"})  # raises McpPolicyError on traversal/rug-pull
```
