"""Rule catalog (25 rules), date-aware OpenAI/Anthropic retirement schedules, and policy tables."""

from __future__ import annotations

import re
from datetime import date, datetime, timezone

from agent_preflight.models import Category, RuleMetadata, Severity

CONTEXT_CLIFF_TOKEN_THRESHOLD = 272_000
ULTRAFAST_DOUBLING_DATE = "2027-03-01"
FINE_TUNE_SELF_SERVE_CUTOFF = "2026-12-15"
EU_RESIDENCY_FAST_DEPRECATION = "2027-01-11"
INTEL_MAC_CODEX_SUNSET = "2027-01-15"
CLAUDE_HAIKU_55_CLIFF_THRESHOLD = 100_000

# Tuple schema: (sunset_iso_date, recommended_replacement, extra_note)
MODEL_RETIREMENTS: dict[str, tuple[str, str, str]] = {
    "gpt-4.5-preview": ("2025-07-14", "gpt-6.2-astra", "Removed from the API."),
    "o1-preview": ("2025-07-28", "gpt-6.2-sol", "Removed from the API."),
    "o1-mini": ("2025-07-28", "gpt-6-luna", "Removed from the API."),
    "gpt-4o-realtime-preview-2024-10-01": ("2025-10-10", "gpt-realtime-2.1", "Removed from the API."),
    "codex-mini-latest": ("2026-02-12", "gpt-6.2-sol", "Removed from the API."),
    "chatgpt-4o-latest": ("2026-02-17", "gpt-6.2-astra", "Removed from the API."),
    "gpt-4-turbo-preview": ("2026-03-26", "gpt-6.2-astra", "Removed from the API."),
    "gpt-4-0125-preview": ("2026-03-26", "gpt-6.2-astra", "Removed from the API."),
    "gpt-4-1106-preview": ("2026-03-26", "gpt-6.2-astra", "Removed from the API."),
    "dall-e-2": ("2026-05-12", "gpt-image-2.1", "Shut down May 12, 2026."),
    "dall-e-3": ("2026-05-12", "gpt-image-2.1", "Shut down May 12, 2026."),
    "gpt-5-codex": ("2026-07-23", "gpt-6.2-sol", "Shut down July 23, 2026."),
    "gpt-5.1-codex": ("2026-07-23", "gpt-6.2-sol", "Shut down July 23, 2026."),
    "gpt-5.1-codex-mini": ("2026-07-23", "gpt-6.2-sol", "Shut down July 23, 2026."),
    "gpt-5.1-codex-max": ("2026-07-23", "gpt-6.2-sol", "Shut down July 23, 2026."),
    "gpt-5.2-codex": ("2026-07-23", "gpt-6.2-sol", "Shut down July 23, 2026."),
    "computer-use-preview": ("2026-07-23", "gpt-6.2-astra", "Shut down July 23, 2026."),
    "o3-deep-research": ("2026-07-23", "gpt-6.3-astra", "Shut down July 23, 2026."),
    "o4-mini-deep-research": ("2026-07-23", "gpt-6.2-sol", "Shut down July 23, 2026."),
    "gpt-4o-search-preview": ("2026-07-23", "gpt-6.2-astra", "Use web_search tool on Responses API."),
    "gpt-4o-mini-search-preview": ("2026-07-23", "gpt-6-luna", "Use web_search tool on Responses API."),
    "gpt-4o-audio-preview": ("2026-07-23", "gpt-live-1.2", "Shut down July 23, 2026."),
    "babbage-002": ("2026-09-28", "gpt-6-luna", "Legacy completions model shut down."),
    "davinci-002": ("2026-09-28", "gpt-6-luna", "Legacy completions model shut down."),
    "gpt-3.5-turbo-instruct": ("2026-09-28", "gpt-6-luna", "Legacy completions model shut down."),
    "gpt-3.5-turbo-1106": ("2026-09-28", "gpt-6-luna", "Shut down Sept 28, 2026."),
    "gpt-5.4-cyber": ("2026-10-01", "gpt-6.3-astra", "Shut down Oct 1, 2026."),
    "gpt-3.5-turbo": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "gpt-3.5-turbo-0125": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "gpt-3.5-turbo-16k": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "gpt-4": ("2026-10-23", "gpt-6.3-astra", "Shut down Oct 23, 2026."),
    "gpt-4-0613": ("2026-10-23", "gpt-6.3-astra", "Shut down Oct 23, 2026."),
    "gpt-4-turbo": ("2026-10-23", "gpt-6.3-astra", "Shut down Oct 23, 2026."),
    "gpt-4-turbo-2024-04-09": ("2026-10-23", "gpt-6.3-astra", "Shut down Oct 23, 2026."),
    "gpt-4.1-nano": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "gpt-4o-2024-05-13": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026 (earlier than other gpt-4o snapshots; Apr 22 notice listed gpt-5.6-sol; gpt-6-luna has no fine-tuning and chat.completions tools require reasoning_effort='none')."),
    "o1": ("2026-10-23", "gpt-6.2-sol", "Shut down Oct 23, 2026."),
    "o1-pro": ("2026-10-23", "gpt-6.3-astra", "Shut down Oct 23, 2026."),
    "o3-mini": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "o4-mini": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "gpt-image-1": ("2026-10-23", "gpt-image-2.5-sunburst", "Shut down Oct 23, 2026; migrate to gpt-image-2.5-sunburst or gpt-image-2.5-flare."),
    "gpt-image-1-mini": ("2026-12-01", "gpt-image-2.6-sunburst", "Shut down Dec 1, 2026; migrate to gpt-image-2.6-sunburst or gpt-image-2.6-flare."),
    "gpt-image-1.5": ("2026-12-01", "gpt-image-2.6-sunburst", "Shut down Dec 1, 2026; migrate to gpt-image-2.6-sunburst or gpt-image-2.6-flare."),
    "chatgpt-image-latest": ("2026-12-01", "gpt-image-2.5-sunburst", "Shut down Dec 1, 2026."),
    "o3": ("2026-12-11", "gpt-6.2-sol", "Shut down Dec 11, 2026."),
    "o3-pro": ("2026-12-11", "gpt-6.2-sol", "Shut down Dec 11, 2026; use reasoning.mode='pro'."),
    "gpt-5": ("2026-12-11", "gpt-6.2-sol", "Shut down Dec 11, 2026."),
    "gpt-5-pro": ("2026-12-11", "gpt-6.2-sol", "Shut down Dec 11, 2026; use reasoning.mode='pro'."),
    "gpt-5-mini": ("2026-12-11", "gpt-6.1-terra", "Shut down Dec 11, 2026."),
    "gpt-5-nano": ("2026-12-11", "gpt-6-luna", "Shut down Dec 11, 2026."),
    "tts-1": ("2027-01-06", "gpt-realtime-2.1-mini", "Not a drop-in rename: replacement requires Realtime API."),
    "tts-1-hd": ("2027-01-06", "gpt-realtime-2.1-mini", "Not a drop-in rename: replacement requires Realtime API."),
    "gpt-4o-mini-tts": ("2027-01-06", "gpt-realtime-2.1-mini", "Not a drop-in rename: replacement requires Realtime API."),
    "gpt-4o": ("2027-01-14", "gpt-6-luna", "Official table lists gpt-6-luna (no fine-tuning; chat.completions tools require reasoning_effort='none'); use gpt-6.2-astra on Responses API for complex/tool workloads."),
    "gpt-4o-mini": ("2027-01-14", "gpt-6-luna", "Note: gpt-6-luna does not support fine-tuning."),
    "gpt-4.1": ("2027-01-14", "gpt-6-luna", "Official table lists gpt-6-luna (no fine-tuning; chat.completions tools require reasoning_effort='none'); use gpt-6.2-astra on Responses API for complex/tool workloads."),
    "gpt-4.1-mini": ("2027-01-14", "gpt-6-luna", "Note: gpt-6-luna does not support fine-tuning."),
    "gpt-realtime": ("2027-01-20", "gpt-realtime-2.1", "Migrate to Realtime 2.1."),
    "gpt-4o-realtime-preview": ("2027-01-20", "gpt-realtime-2.1", "Migrate to Realtime 2.1."),
    "gpt-audio": ("2027-01-20", "gpt-audio-1.5", "Migrate to gpt-audio-1.5 (or gpt-live-1.2 for full-duplex)."),
    "gpt-audio-mini": ("2027-01-20", "gpt-audio-1.5", "Retires Jan 20, 2027; migrate to gpt-audio-1.5."),
    "gpt-4o-audio": ("2027-01-20", "gpt-audio-1.5", "Retires Jan 20, 2027; migrate to gpt-audio-1.5."),
    "gpt-4o-mini-audio": ("2027-01-20", "gpt-audio-1.5", "Retires Jan 20, 2027; migrate to gpt-audio-1.5."),
    "gpt-4o-realtime": ("2027-01-20", "gpt-realtime-2.1", "Retires Jan 20, 2027; migrate to gpt-realtime-2.1."),
    "gpt-realtime-mini": ("2027-01-20", "gpt-realtime-2.1-mini", "Retires Jan 20, 2027; migrate to gpt-realtime-2.1-mini."),
    "gpt-4o-mini-realtime": ("2027-01-20", "gpt-realtime-2.1-mini", "Retires Jan 20, 2027; migrate to gpt-realtime-2.1-mini."),
    "gpt-5.5-cyber-preview": ("2027-02-01", "gpt-6.3-astra", "Preview retires Feb 1, 2027."),
    "gpt-image-2": ("2027-02-10", "gpt-image-2.1", "Retires Feb 10, 2027."),
    "whisper-1": ("2027-02-26", "gpt-live-transcribe", "Audio transcription retires Feb 26, 2027; migrate to gpt-live-transcribe or gpt-transcribe."),
    "gpt-4o-transcribe": ("2027-02-26", "gpt-live-transcribe", "Audio transcription retires Feb 26, 2027; migrate to gpt-live-transcribe or gpt-transcribe."),
    "gpt-4o-mini-transcribe": ("2027-02-26", "gpt-transcribe", "Audio transcription retires Feb 26, 2027; migrate to gpt-transcribe."),
    "gpt-4o-transcribe-diarize": ("2027-02-26", "gpt-live-transcribe", "Audio diarization retires Feb 26, 2027; verify diarized_json parity before migrating to gpt-live-transcribe or gpt-transcribe."),
    "gpt-5.1": ("2027-04-01", "gpt-6.2-sol", "Retires Apr 1, 2027; official replacements list gpt-6.2-sol or gpt-6-luna."),
    "gpt-5.3-codex": ("2027-04-01", "gpt-6.2-sol", "Retires Apr 1, 2027."),
    "gpt-5.4-nano": ("2027-04-01", "gpt-6-luna", "Retires Apr 1, 2027."),
    "gpt-realtime-2": ("2027-06-01", "gpt-realtime-2.1", "Deprecated Dec 1, 2026; retires Jun 1, 2027."),
    "gpt-live-1": ("2027-06-01", "gpt-live-1.2", "Deprecated Dec 1, 2026; gpt-live-1.2 launched Dec 18, 2026."),
    "claude-3-5-sonnet": ("2025-10-28", "claude-sonnet-5-5", "Retired Oct 28, 2025."),
    "claude-3-5-sonnet-20240620": ("2025-10-28", "claude-sonnet-5-5", "Retired Oct 28, 2025."),
    "claude-3-5-sonnet-20241022": ("2025-10-28", "claude-sonnet-5-5", "Retired Oct 28, 2025."),
    "claude-3-opus": ("2026-01-05", "claude-opus-5-5", "Retired Jan 5, 2026."),
    "claude-3-opus-20240229": ("2026-01-05", "claude-opus-5-5", "Retired Jan 5, 2026."),
    "claude-3-5-haiku": ("2026-02-19", "claude-haiku-4-5", "Retired Feb 19, 2026."),
    "claude-3-5-haiku-20241022": ("2026-02-19", "claude-haiku-4-5", "Retired Feb 19, 2026."),
    "claude-3-7-sonnet": ("2026-02-19", "claude-sonnet-5-5", "Retired Feb 19, 2026."),
    "claude-3-7-sonnet-20250219": ("2026-02-19", "claude-sonnet-5-5", "Retired Feb 19, 2026."),
    "claude-3-haiku": ("2026-04-20", "claude-haiku-4-5", "Retired Apr 20, 2026."),
    "claude-3-haiku-20240307": ("2026-04-20", "claude-haiku-4-5", "Retired Apr 20, 2026."),
    "claude-opus-4": ("2026-06-15", "claude-opus-5-5", "Retired Jun 15, 2026."),
    "claude-opus-4-20250514": ("2026-06-15", "claude-opus-5-5", "Retired Jun 15, 2026."),
    "claude-sonnet-4": ("2026-06-15", "claude-sonnet-5-5", "Retired Jun 15, 2026."),
    "claude-sonnet-4-20250514": ("2026-06-15", "claude-sonnet-5-5", "Retired Jun 15, 2026."),
    "claude-opus-4-1": ("2026-08-05", "claude-opus-5-5", "Retired Aug 5, 2026."),
    "claude-opus-4-1-20250805": ("2026-08-05", "claude-opus-5-5", "Retired Aug 5, 2026."),
    "claude-sonnet-4-5": ("2026-11-30", "claude-sonnet-5-6", "Retired Nov 30, 2026 on Anthropic-operated platforms (deprecated on Bedrock)."),
    "claude-sonnet-4-5-20250929": ("2026-11-30", "claude-sonnet-5-6", "Retired Nov 30, 2026 on Anthropic-operated platforms (deprecated on Bedrock)."),
    "claude-opus-4-5": ("2027-01-22", "claude-opus-5-6", "Deprecated Nov 23, 2026; retires Jan 22, 2027 (note: Opus 5.6 requires 30-day retention unless ZDR-eligible; use claude-opus-5-5 for stricter ZDR)."),
    "claude-opus-4-5-20251101": ("2027-01-22", "claude-opus-5-6", "Deprecated Nov 23, 2026; retires Jan 22, 2027 (note: Opus 5.6 requires 30-day retention unless ZDR-eligible; use claude-opus-5-5 for stricter ZDR)."),
}

# Note: Opt-in codemods conservatively target claude-*-5-5 (ZDR retention) and gpt-6.2-astra (full tool support on Responses API).
SAFE_AUTO_MODEL_MIGRATIONS: dict[str, str] = {
    "gpt-4o": "gpt-6.2-astra",
    "gpt-4o-mini": "gpt-6-luna",
    "gpt-4.1": "gpt-6.2-astra",
    "gpt-4.1-mini": "gpt-6-luna",
    "claude-sonnet-4-5": "claude-sonnet-5-5",
    "claude-sonnet-4-5-20250929": "claude-sonnet-5-5",
    "claude-opus-4-5": "claude-opus-5-5",
    "claude-opus-4-5-20251101": "claude-opus-5-5",
}

DEPRECATED_ANTHROPIC_BETAS: dict[str, str] = {
    "files-api-2025-04-14": "Files API left beta on 2026-08-19; remove this anthropic-beta header.",
    "skills-2025-10-02": "Skills API left beta on 2026-08-19; remove this anthropic-beta header.",
    "ce-plugins-2026-09-01": "Plugins API left beta on 2026-12-14; drop header and check content_scan.reason hyphen-to-underscore changes.",
}

ALWAYS_ON_THINKING_CLAUDE_PREFIXES: tuple[str, ...] = (
    "claude-opus-5-6",
    "claude-sonnet-5-6",
)

DEPRECATED_MCP_METHODS: dict[str, str] = {
    "logging/setlevel": "Removed in MCP 2026-07-28; set log level per-request instead.",
    "notifications/roots/list_changed": "Removed in MCP 2026-07-28 (Roots deprecated under SEP-2577).",
    "notifications/initialized": "Removed in MCP 2026-07-28 stateless core; carry version/capabilities in _meta.",
    "resources/subscribe": "Replaced in MCP 2026-07-28 by subscriptions/listen.",
    "resources/unsubscribe": "Replaced in MCP 2026-07-28 by subscriptions/listen.",
}

RETIRED_API_ENDPOINTS: dict[str, tuple[str, str]] = {
    "/v1/assistants": ("2026-08-26", "Migrate to the Responses API."),
    "/v1/threads": ("2026-08-26", "Migrate to Responses API conversations/previous_response_id."),
    "/v1/prompts": ("2026-11-30", "Migrate to versioned developer messages or Responses API."),
    "/v1/evals": ("2026-11-30", "Migrate to an external evaluation harness."),
    "/v1/fine_tuning/jobs": ("2026-12-15", "Self-serve fine-tuning API shut down Dec 15, 2026; existing ft: models remain usable for inference until their base model retires."),
    "/v1/audio/translations": ("2027-02-26", "Migrate to Realtime translation sessions."),
}

RESPONSES_ONLY_TOOL_MODELS: frozenset[str] = frozenset({
    "gpt-6-astra",
    "gpt-6.1-sol",
    "gpt-6.2-astra",
    "gpt-6.2-sol",
    "gpt-6.3-astra",
})

GPT6_LUNA_MODEL = "gpt-6-luna"

GPT62_PLUS_MODELS: frozenset[str] = frozenset({
    "gpt-6.2-astra",
    "gpt-6.2-sol",
    "gpt-6.3-astra",
})

GPT63_MODELS: frozenset[str] = frozenset({
    "gpt-6.3-astra",
})

NO_NONE_REASONING_MODELS: frozenset[str] = frozenset({
    "gpt-6-astra",
    "gpt-6.1-sol",
    "gpt-6.2-astra",
    "gpt-6.2-sol",
    "gpt-6.3-astra",
    "o3",
    "o3-pro",
    "gpt-5-pro",
})

NO_MINIMAL_REASONING_MODELS: frozenset[str] = frozenset({
    "gpt-6.1-sol",
    "o3",
    "o3-pro",
    "gpt-5-pro",
})

GPT62_UNSUPPORTED_PARAMS: frozenset[str] = frozenset({
    "temperature",
    "top_p",
    "logprobs",
    "top_logprobs",
})

EU_RESIDENCY_TIER_MODELS: frozenset[str] = frozenset({
    "gpt-5.2",
    "gpt-5.4",
    "gpt-5.4-mini",
})

NO_PREFILL_ANTHROPIC_PREFIXES: tuple[str, ...] = (
    "claude-sonnet-4-6",
    "claude-opus-4-6",
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-sonnet-5",
    "claude-opus-5",
)

RULE_TABLE_NAME_HINTS: tuple[str, ...] = (
    "RETIREMENT",
    "DEPRECATED",
    "MODEL_CATALOG",
    "MODEL_MAP",
    "MODEL_TABLE",
    "MODEL_MIGRATION",
    "RULE_TABLE",
    "RULES",
    "SCHEMA_",
    "UNSUPPORTED",
    "ENDPOINT",
    "SCHEDULE",
    "ALLOWLIST",
    "BLOCKLIST",
)

_SNAPSHOT_SUFFIX_RE = re.compile(r"^-(?:20\d{2}|[01]\d{3})(?:-\d{2}-\d{2}|-\d{2}|[a-z0-9-]*)$")
_KNOWN_MODEL_PREFIXES: tuple[str, ...] = (
    "gpt-",
    "o1",
    "o3",
    "o4",
    "claude-",
    "dall-e-",
    "tts-1",
    "whisper-1",
    "codex-mini",
    "computer-use-preview",
    "chatgpt-",
    "babbage-002",
    "davinci-002",
)

RULES: dict[str, RuleMetadata] = {
    "APF001": RuleMetadata("APF001", "retired-model-or-endpoint", "Retired or deprecated OpenAI/Anthropic model ID (incl. ft: fine-tunes, dall-e-2/3) or API endpoint.", Category.MIGRATION, Severity.ERROR, confidence="high"),
    "APF002": RuleMetadata("APF002", "chat-completions-tools-unsupported", "Tools/function calling used on chat.completions with a Responses-only model.", Category.MIGRATION, Severity.ERROR, confidence="high"),
    "APF003": RuleMetadata("APF003", "unsupported-reasoning-or-sampling-param", "Unsupported reasoning effort/mode, sampling parameter, service_tier, or Claude output_format.", Category.MIGRATION, Severity.ERROR, confidence="high"),
    "APF004": RuleMetadata("APF004", "legacy-responses-or-messages-param", "Legacy Responses API parameter or missing required max_tokens on Anthropic Messages API.", Category.MIGRATION, Severity.WARNING, confidence="high"),
    "APF005": RuleMetadata("APF005", "prefix-mutation-drops-reasoning", "Mid-conversation history prefix mutation invalidates cached reasoning items.", Category.RELIABILITY, Severity.WARNING, confidence="medium"),
    "APF006": RuleMetadata("APF006", "prompt-cache-breaker", "Uncached GPT-6.2/6.3 top-level instructions or volatile prefix breaks prompt caching.", Category.MIGRATION, Severity.WARNING, confidence="high"),
    "APF007": RuleMetadata("APF007", "pricing-cliff-risk", "Input budget exceeds 272K context cliff or uses GPT-6.2 ultrafast before 2027-03-01 doubling.", Category.MIGRATION, Severity.WARNING, confidence="medium"),
    "APF008": RuleMetadata("APF008", "unsafe-agent-sdk-sandbox", "OpenAI Agents SDK / codex_tool / SandboxAgent Manifest / GPT-6.3 persistent mode lacks bounds.", Category.SECURITY, Severity.WARNING, cwe_id="CWE-250", confidence="medium"),
    "APF009": RuleMetadata("APF009", "anthropic-2026-api-break", "Anthropic API 2026-10-21 breaking change (temperature/top_p/top_k, prefill, blocks, speed, Agent SDK).", Category.MIGRATION, Severity.ERROR, confidence="high"),
    "APF101": RuleMetadata("APF101", "missing-http-timeout", "Outbound HTTP or LLM client call omits an explicit timeout.", Category.RELIABILITY, Severity.WARNING, cwe_id="CWE-400", confidence="medium"),
    "APF102": RuleMetadata("APF102", "swallowed-error", "Broad exception handler or discarded error hides failures.", Category.RELIABILITY, Severity.WARNING, cwe_id="CWE-390", confidence="medium"),
    "APF103": RuleMetadata("APF103", "stub-implementation", "Non-abstract function body contains only a placeholder stub.", Category.RELIABILITY, Severity.NOTE, confidence="medium"),
    "APF104": RuleMetadata("APF104", "unbounded-loop-or-panic", "Unbounded agent loop or Rust .unwrap()/.expect() outside #[cfg(test)].", Category.RELIABILITY, Severity.WARNING, cwe_id="CWE-835", confidence="medium"),
    "APF201": RuleMetadata("APF201", "tainted-command-execution", "Untrusted input flows to OS command execution (intra- or cross-file taint).", Category.SECURITY, Severity.ERROR, cwe_id="CWE-78", confidence="high"),
    "APF202": RuleMetadata("APF202", "tainted-eval-or-sql", "Untrusted input flows to dynamic code evaluation or raw SQL execution.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-94", confidence="high"),
    "APF203": RuleMetadata("APF203", "tainted-path-traversal", "Untrusted input flows to filesystem access without containment check.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-22", confidence="high"),
    "APF204": RuleMetadata("APF204", "tainted-ssrf", "Untrusted URL flows to outbound network request without host/scheme validation.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-918", confidence="high"),
    "APF301": RuleMetadata("APF301", "unpinned-mcp-runner", "MCP launcher executes unpinned npx/uvx/pipx/bunx package or remote script.", Category.SUPPLY_CHAIN, Severity.WARNING, cwe_id="CWE-1357", confidence="high"),
    "APF302": RuleMetadata("APF302", "hardcoded-secret", "Hardcoded API token or bearer credential detected in source or config.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-798", confidence="high"),
    "APF303": RuleMetadata("APF303", "overbroad-mcp-exposure", "Over-broad MCP root, STDIO shell wrapper, unencrypted HTTP endpoint, or unsafe codex.toml sandbox.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-250", confidence="high"),
    "APF304": RuleMetadata("APF304", "unsafe-github-workflow", "GitHub Actions pull_request_target risk, expression script injection, write-all, or mutable ref.", Category.SUPPLY_CHAIN, Severity.ERROR, cwe_id="CWE-77", confidence="high"),
    "APF305": RuleMetadata("APF305", "prompt-or-skill-poisoning", "Prompt injection or hidden bidirectional/zero-width/tag Unicode in Agent Skill or instruction file.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-74", confidence="high"),
    "APF306": RuleMetadata("APF306", "mcp-2026-stateless-oauth-violation", "MCP 2026-07-28 violation: legacy SSE/Mcp-Session-Id, deprecated capabilities, DCR without CIMD, missing RFC 9207 iss check, unverified requestState, or token passthrough.", Category.SECURITY, Severity.WARNING, cwe_id="CWE-345", confidence="high"),
    "APF307": RuleMetadata("APF307", "agent-state-and-skill-shield", "Coding-agent state/skill risk: .claude/settings.local.json inline secret or wildcard allow, hidden HTML comment instructions, Unicode Tag smuggling, or escalated allowed-tools.", Category.SECURITY, Severity.ERROR, cwe_id="CWE-276", confidence="high"),
    "APF308": RuleMetadata("APF308", "unsafe-script-or-dockerfile", "Unsafe shell script or Dockerfile used in AI/MCP runtimes (curl|sh, dynamic eval, root USER, ENV secret, or unpinned :latest).", Category.SUPPLY_CHAIN, Severity.WARNING, cwe_id="CWE-250", confidence="high"),
}


def has_unicode_tag_smuggling(raw_text: str) -> bool:
    """Return True if text contains invisible Unicode Tag characters (U+E0000..U+E007F)."""
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in raw_text)


def extract_finetune_base_model(model_name: str) -> str | None:
    """Extract the base model from an OpenAI fine-tune ID (`ft:<base>:<org>:<name>:<id>`)."""
    raw = model_name.strip()
    if not raw.lower().startswith("ft:"):
        return None
    parts = raw.split(":")
    if len(parts) < 2 or not parts[1].strip():
        return None
    return parts[1].strip().lower()


def is_anthropic_model(model_name: str) -> bool:
    """Return True when the model identifier belongs to Anthropic Claude."""
    return model_name.strip().lower().startswith("claude-")


def infer_model_provider(model_name: str) -> str:
    """Classify a model ID as 'anthropic', 'openai', or 'unknown'."""
    norm = model_name.strip().lower()
    base = extract_finetune_base_model(norm) or norm
    if base.startswith("claude-"):
        return "anthropic"
    if any(base.startswith(pfx) for pfx in _KNOWN_MODEL_PREFIXES):
        return "openai"
    return "unknown"


def is_known_model_id(model_name: str) -> bool:
    """Return True when a string looks like a tracked OpenAI or Anthropic model ID."""
    return infer_model_provider(model_name) != "unknown"


def is_rule_table_name(target_name: str) -> bool:
    """Return True when an assignment target looks like a rule or catalog table."""
    upper = target_name.upper()
    return any(hint in upper for hint in RULE_TABLE_NAME_HINTS)


def _parse_iso_date(raw_date: str) -> date:
    return date.fromisoformat(raw_date.strip()[:10])


def resolve_retirement_status(
    sunset_iso: str,
    reference_date: date | None = None,
) -> tuple[str, Severity, int]:
    """Classify retirement date relative to reference UTC date."""
    today = reference_date if reference_date is not None else datetime.now(timezone.utc).date()
    sunset = _parse_iso_date(sunset_iso)
    delta_days = (sunset - today).days
    if delta_days <= 0:
        return ("shutdown", Severity.ERROR, delta_days)
    if delta_days <= 30:
        return ("imminent", Severity.WARNING, delta_days)
    return ("deprecated", Severity.NOTE, delta_days)


def match_retired_model(
    model_name: str,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> tuple[str, str, str, str, Severity, int] | None:
    """Return (matched_key, sunset_iso, status, replacement_with_note, severity, days_remaining) or None."""
    norm_orig = model_name.strip().lower()
    if not norm_orig:
        return None
    ft_base = extract_finetune_base_model(norm_orig)
    norm = ft_base if ft_base is not None else norm_orig

    table: dict[str, tuple[str, str, str]] = dict(MODEL_RETIREMENTS)
    if extra_retirements:
        for k, val in extra_retirements.items():
            table[k.strip().lower()] = val

    hit = table.get(norm)
    matched_key = norm
    if hit is None:
        for candidate in sorted(table.keys(), key=len, reverse=True):
            if norm.startswith(candidate + "-"):
                suffix = norm[len(candidate) :]
                if _SNAPSHOT_SUFFIX_RE.match(suffix):
                    hit = table[candidate]
                    matched_key = candidate
                    break
    if hit is None:
        return None
    sunset_iso, replacement, note = hit
    status, sev, delta_days = resolve_retirement_status(sunset_iso, reference_date)
    ft_prefix = f"fine-tuned base '{ft_base}': " if ft_base is not None else ""
    return (matched_key, sunset_iso, status, f"{replacement} ({ft_prefix}{note})", sev, delta_days)


def is_always_on_thinking_claude(model_name: str) -> bool:
    """Return True for Claude models where thinking cannot be disabled."""
    norm = model_name.strip().lower()
    return any(norm.startswith(prefix) for prefix in ALWAYS_ON_THINKING_CLAUDE_PREFIXES)


def is_prefill_disallowed_claude(model_name: str) -> bool:
    """Return True for Claude models that reject trailing assistant prefills."""
    norm = model_name.strip().lower()
    return any(norm.startswith(prefix) for prefix in NO_PREFILL_ANTHROPIC_PREFIXES)


def normalize_model_key(model_name: str) -> str:
    """Strip optional `ft:` wrapper and snapshot date suffix from a model string."""
    norm = model_name.strip().lower()
    ft_base = extract_finetune_base_model(norm)
    if ft_base is not None:
        norm = ft_base
    for base in sorted(
        GPT62_PLUS_MODELS | RESPONSES_ONLY_TOOL_MODELS | NO_NONE_REASONING_MODELS | EU_RESIDENCY_TIER_MODELS | {GPT6_LUNA_MODEL},
        key=len,
        reverse=True,
    ):
        if norm == base:
            return base
        if norm.startswith(base + "-") and _SNAPSHOT_SUFFIX_RE.match(norm[len(base) :]):
            return base
    return norm
