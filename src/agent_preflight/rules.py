"""Rule catalog, date-aware OpenAI/Anthropic retirement schedules, and policy tables."""

from __future__ import annotations

import re
from datetime import date, datetime, timezone

from agent_preflight.models import Category, RuleMetadata, Severity

CONTEXT_CLIFF_TOKEN_THRESHOLD = 272_000
ULTRAFAST_DOUBLING_DATE = "2027-03-01"
FINE_TUNE_SELF_SERVE_CUTOFF = "2026-12-15"
EU_RESIDENCY_FAST_DEPRECATION = "2027-01-11"

# Tuple schema: (sunset_iso_date, recommended_replacement, extra_note)
MODEL_RETIREMENTS: dict[str, tuple[str, str, str]] = {
    # OpenAI 2025-2026 shutdowns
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
    "gpt-4o-audio-preview": ("2026-07-23", "gpt-live-1.1", "Shut down July 23, 2026."),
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
    "o1": ("2026-10-23", "gpt-6.2-sol", "Shut down Oct 23, 2026."),
    "o1-pro": ("2026-10-23", "gpt-6.3-astra", "Shut down Oct 23, 2026."),
    "o3-mini": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "o4-mini": ("2026-10-23", "gpt-6-luna", "Shut down Oct 23, 2026."),
    "gpt-image-1": ("2026-10-23", "gpt-image-2.1", "Shut down Oct 23, 2026."),
    "gpt-image-1-mini": ("2026-12-01", "gpt-image-2.1", "Shut down Dec 1, 2026."),
    "gpt-image-1.5": ("2026-12-01", "gpt-image-2.1", "Shut down Dec 1, 2026."),
    "chatgpt-image-latest": ("2026-12-01", "gpt-image-2.1", "Shut down Dec 1, 2026."),
    "o3": ("2026-12-11", "gpt-6.2-sol", "Shut down Dec 11, 2026."),
    "o3-pro": ("2026-12-11", "gpt-6.3-astra", "Shut down Dec 11, 2026."),
    "gpt-5": ("2026-12-11", "gpt-6.2-sol", "Shut down Dec 11, 2026."),
    "gpt-5-pro": ("2026-12-11", "gpt-6.3-astra", "Shut down Dec 11, 2026."),
    "gpt-5-mini": ("2026-12-11", "gpt-6-luna", "Shut down Dec 11, 2026."),
    "gpt-5-nano": ("2026-12-11", "gpt-6-luna", "Shut down Dec 11, 2026."),
    # OpenAI upcoming 2027 retirements
    "tts-1": ("2027-01-06", "gpt-realtime-2.1-mini", "Not a drop-in rename: replacement requires Realtime API."),
    "tts-1-hd": ("2027-01-06", "gpt-realtime-2.1", "Not a drop-in rename: replacement requires Realtime API."),
    "gpt-4o-mini-tts": ("2027-01-06", "gpt-realtime-2.1-mini", "Not a drop-in rename: replacement requires Realtime API."),
    "gpt-4o": ("2027-01-14", "gpt-6.2-astra", "Migrate to Responses API."),
    "gpt-4o-mini": ("2027-01-14", "gpt-6-luna", "Note: gpt-6-luna does not support fine-tuning."),
    "gpt-4.1": ("2027-01-14", "gpt-6.2-astra", "Migrate to Responses API."),
    "gpt-4.1-mini": ("2027-01-14", "gpt-6-luna", "Note: gpt-6-luna does not support fine-tuning."),
    "gpt-realtime": ("2027-01-20", "gpt-realtime-2.1", "Migrate to Realtime 2.1."),
    "gpt-4o-realtime-preview": ("2027-01-20", "gpt-realtime-2.1", "Migrate to Realtime 2.1."),
    "gpt-audio": ("2027-01-20", "gpt-live-1.1", "Migrate to Live 1.1."),
    "gpt-5.5-cyber-preview": ("2027-02-01", "gpt-6.3-astra", "Preview retires Feb 1, 2027."),
    "gpt-image-2": ("2027-02-10", "gpt-image-2.1", "Retires Feb 10, 2027."),
    "whisper-1": ("2027-02-26", "gpt-live-1.1", "Audio transcription model retires Feb 26, 2027."),
    "gpt-4o-transcribe": ("2027-02-26", "gpt-live-1.1", "Audio transcription model retires Feb 26, 2027."),
    "gpt-4o-mini-transcribe": ("2027-02-26", "gpt-live-1.1", "Audio transcription model retires Feb 26, 2027."),
    "gpt-5.1": ("2027-04-01", "gpt-6.2-astra", "Retires Apr 1, 2027."),
    "gpt-5.3-codex": ("2027-04-01", "gpt-6.2-sol", "Retires Apr 1, 2027."),
    "gpt-5.4-nano": ("2027-04-01", "gpt-6-luna", "Retires Apr 1, 2027."),
    "gpt-realtime-2": ("2027-06-01", "gpt-realtime-2.1", "Deprecated Dec 1, 2026; retires Jun 1, 2027."),
    "gpt-live-1": ("2027-06-01", "gpt-live-1.1", "Deprecated Dec 1, 2026; retires Jun 1, 2027."),
    # Anthropic Claude 3.x, 4.x, and 4.5 retirements
    "claude-3-5-sonnet": ("2025-10-28", "claude-sonnet-5-5", "Retired Oct 28, 2025."),
    "claude-3-5-sonnet-20240620": ("2025-10-28", "claude-sonnet-5-5", "Retired Oct 28, 2025."),
    "claude-3-5-sonnet-20241022": ("2025-10-28", "claude-sonnet-5-5", "Retired Oct 28, 2025."),
    "claude-3-opus": ("2026-01-05", "claude-opus-5-5", "Retired Jan 5, 2026."),
    "claude-3-opus-20240229": ("2026-01-05", "claude-opus-5-5", "Retired Jan 5, 2026."),
    "claude-3-5-haiku": ("2026-02-19", "claude-haiku-4-5", "Retired Feb 19, 2026."),
    "claude-3-5-haiku-20241022": ("2026-02-19", "claude-haiku-4-5", "Retired Feb 19, 2026."),
    "claude-3-7-sonnet": ("2026-02-19", "claude-sonnet-5-5", "Retired Feb 19, 2026."),
    "claude-3-7-sonnet-20250219": ("2026-02-19", "claude-sonnet-5-5", "Retired Feb 19, 2026."),
    "claude-3-haiku": ("2026-04-19", "claude-haiku-4-5", "Retired Apr 19, 2026."),
    "claude-3-haiku-20240307": ("2026-04-19", "claude-haiku-4-5", "Retired Apr 19, 2026."),
    "claude-opus-4": ("2026-06-15", "claude-opus-5-5", "Retired Jun 15, 2026."),
    "claude-opus-4-20250514": ("2026-06-15", "claude-opus-5-5", "Retired Jun 15, 2026."),
    "claude-sonnet-4": ("2026-06-15", "claude-sonnet-5-5", "Retired Jun 15, 2026."),
    "claude-sonnet-4-20250514": ("2026-06-15", "claude-sonnet-5-5", "Retired Jun 15, 2026."),
    "claude-opus-4-1": ("2026-08-05", "claude-opus-5-5", "Retired Aug 5, 2026."),
    "claude-opus-4-1-20250805": ("2026-08-05", "claude-opus-5-5", "Retired Aug 5, 2026."),
    "claude-sonnet-4-5": ("2026-11-30", "claude-sonnet-5-5", "Retired Nov 30, 2026."),
    "claude-sonnet-4-5-20250929": ("2026-11-30", "claude-sonnet-5-5", "Retired Nov 30, 2026."),
    "claude-opus-4-5": ("2027-01-22", "claude-opus-5-5", "Deprecated Nov 23, 2026; retires Jan 22, 2027."),
    "claude-opus-4-5-20251101": ("2027-01-22", "claude-opus-5-5", "Deprecated Nov 23, 2026; retires Jan 22, 2027."),
}

# Only applied when codemod is explicitly invoked with --allow-model-migrations.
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

RETIRED_API_ENDPOINTS: dict[str, tuple[str, str]] = {
    "/v1/assistants": ("2026-08-26", "Migrate to the Responses API."),
    "/v1/threads": ("2026-08-26", "Migrate to Responses API conversations/previous_response_id."),
    "/v1/prompts": ("2026-11-30", "Migrate to versioned developer messages or Responses API."),
    "/v1/evals": ("2026-11-30", "Migrate to an external evaluation harness."),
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
    "APF001": RuleMetadata(
        rule_id="APF001",
        name="retired-model-or-endpoint",
        short_description="Retired or deprecated OpenAI/Anthropic model ID (incl. ft: fine-tunes, dall-e-2/3) or API endpoint.",
        category=Category.MIGRATION,
        default_severity=Severity.ERROR,
        confidence="high",
    ),
    "APF002": RuleMetadata(
        rule_id="APF002",
        name="chat-completions-tools-unsupported",
        short_description="Tools/function calling used on chat.completions with a Responses-only model.",
        category=Category.MIGRATION,
        default_severity=Severity.ERROR,
        confidence="high",
    ),
    "APF003": RuleMetadata(
        rule_id="APF003",
        name="unsupported-reasoning-or-sampling-param",
        short_description="Unsupported reasoning effort/mode, sampling parameter, service_tier, or Claude output_format.",
        category=Category.MIGRATION,
        default_severity=Severity.ERROR,
        confidence="high",
    ),
    "APF004": RuleMetadata(
        rule_id="APF004",
        name="legacy-responses-or-messages-param",
        short_description="Legacy Responses API parameter or missing required max_tokens on Anthropic Messages API.",
        category=Category.MIGRATION,
        default_severity=Severity.WARNING,
        confidence="high",
    ),
    "APF005": RuleMetadata(
        rule_id="APF005",
        name="prefix-mutation-drops-reasoning",
        short_description="Mid-conversation history prefix mutation invalidates cached reasoning items.",
        category=Category.RELIABILITY,
        default_severity=Severity.WARNING,
        confidence="medium",
    ),
    "APF006": RuleMetadata(
        rule_id="APF006",
        name="prompt-cache-breaker",
        short_description="Uncached GPT-6.2/6.3 top-level instructions or volatile prefix breaks prompt caching.",
        category=Category.MIGRATION,
        default_severity=Severity.WARNING,
        confidence="high",
    ),
    "APF007": RuleMetadata(
        rule_id="APF007",
        name="pricing-cliff-risk",
        short_description="Input budget exceeds 272K context cliff or uses GPT-6.2 ultrafast before 2027-03-01 doubling.",
        category=Category.MIGRATION,
        default_severity=Severity.WARNING,
        confidence="medium",
    ),
    "APF008": RuleMetadata(
        rule_id="APF008",
        name="unsafe-agent-sdk-sandbox",
        short_description="OpenAI Agents SDK / codex_tool / SandboxAgent Manifest / GPT-6.3 persistent mode lacks bounds.",
        category=Category.SECURITY,
        default_severity=Severity.WARNING,
        cwe_id="CWE-250",
        confidence="medium",
    ),
    "APF009": RuleMetadata(
        rule_id="APF009",
        name="anthropic-2026-api-break",
        short_description="Anthropic API 2026-10-21 breaking change (temperature/top_p/top_k, prefill, blocks, speed, Agent SDK).",
        category=Category.MIGRATION,
        default_severity=Severity.ERROR,
        confidence="high",
    ),
    "APF101": RuleMetadata(
        rule_id="APF101",
        name="missing-http-timeout",
        short_description="Outbound HTTP or LLM client call omits an explicit timeout.",
        category=Category.RELIABILITY,
        default_severity=Severity.WARNING,
        cwe_id="CWE-400",
        confidence="medium",
    ),
    "APF102": RuleMetadata(
        rule_id="APF102",
        name="swallowed-error",
        short_description="Broad exception handler or discarded error hides failures.",
        category=Category.RELIABILITY,
        default_severity=Severity.WARNING,
        cwe_id="CWE-390",
        confidence="medium",
    ),
    "APF103": RuleMetadata(
        rule_id="APF103",
        name="stub-implementation",
        short_description="Non-abstract function body contains only a placeholder stub.",
        category=Category.RELIABILITY,
        default_severity=Severity.NOTE,
        confidence="medium",
    ),
    "APF104": RuleMetadata(
        rule_id="APF104",
        name="unbounded-loop-or-panic",
        short_description="Unbounded agent loop or Rust .unwrap()/.expect() outside #[cfg(test)].",
        category=Category.RELIABILITY,
        default_severity=Severity.WARNING,
        cwe_id="CWE-835",
        confidence="medium",
    ),
    "APF201": RuleMetadata(
        rule_id="APF201",
        name="tainted-command-execution",
        short_description="Untrusted input flows to OS command execution (intra- or cross-file taint).",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-78",
        confidence="high",
    ),
    "APF202": RuleMetadata(
        rule_id="APF202",
        name="tainted-eval-or-sql",
        short_description="Untrusted input flows to dynamic code evaluation or raw SQL execution.",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-94",
        confidence="high",
    ),
    "APF203": RuleMetadata(
        rule_id="APF203",
        name="tainted-path-traversal",
        short_description="Untrusted input flows to filesystem access without containment check.",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-22",
        confidence="high",
    ),
    "APF204": RuleMetadata(
        rule_id="APF204",
        name="tainted-ssrf",
        short_description="Untrusted URL flows to outbound network request without host/scheme validation.",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-918",
        confidence="high",
    ),
    "APF301": RuleMetadata(
        rule_id="APF301",
        name="unpinned-mcp-runner",
        short_description="MCP launcher executes unpinned npx/uvx/pipx/bunx package or remote script.",
        category=Category.SUPPLY_CHAIN,
        default_severity=Severity.WARNING,
        cwe_id="CWE-1357",
        confidence="high",
    ),
    "APF302": RuleMetadata(
        rule_id="APF302",
        name="hardcoded-secret",
        short_description="Hardcoded API token or bearer credential detected in source or config.",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-798",
        confidence="high",
    ),
    "APF303": RuleMetadata(
        rule_id="APF303",
        name="overbroad-mcp-exposure",
        short_description="Over-broad MCP root, STDIO shell wrapper, unencrypted HTTP endpoint, or unsafe codex.toml sandbox.",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-250",
        confidence="high",
    ),
    "APF304": RuleMetadata(
        rule_id="APF304",
        name="unsafe-github-workflow",
        short_description="GitHub Actions pull_request_target risk, expression script injection, write-all, or mutable ref.",
        category=Category.SUPPLY_CHAIN,
        default_severity=Severity.ERROR,
        cwe_id="CWE-77",
        confidence="high",
    ),
    "APF305": RuleMetadata(
        rule_id="APF305",
        name="prompt-or-skill-poisoning",
        short_description="Prompt injection or hidden bidirectional/zero-width Unicode in Agent Skill or instruction file.",
        category=Category.SECURITY,
        default_severity=Severity.ERROR,
        cwe_id="CWE-74",
        confidence="high",
    ),
    "APF306": RuleMetadata(
        rule_id="APF306",
        name="mcp-2026-stateless-oauth-violation",
        short_description="MCP 2026-07-28 violation: legacy SSE/Mcp-Session-Id, deprecated capabilities, DCR without CIMD, missing RFC 9207 iss check, unverified requestState, or token passthrough.",
        category=Category.SECURITY,
        default_severity=Severity.WARNING,
        cwe_id="CWE-345",
        confidence="high",
    ),
}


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
    """Classify retirement date relative to reference UTC date.

    Returns (status_label, severity, days_remaining).
    """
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
    """Return (matched_key, sunset_iso, status, replacement_with_note, severity, days_remaining) or None.

    Automatically resolves OpenAI `ft:<base>:<org>:<name>:<id>` fine-tuned IDs
    to their base model's shutdown date.
    """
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
