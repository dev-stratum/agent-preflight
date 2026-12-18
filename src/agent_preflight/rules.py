from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

from agent_preflight.models import Category, Finding, RuleMetadata, Severity, TaintHop

CONTEXT_CLIFF_TOKEN_THRESHOLD: int = 272_000

_DATE_SUFFIX_RE = re.compile(r"-\d{4}-\d{2}-\d{2}$")
_SUPPRESSION_RE = re.compile(
    r"\bpreflight\s*:\s*ignore(?:-(?:next-line|line))?"
    r"(?:\s*\[([^\]]+)\]|\s+((?:APF\d{3}(?:\s*,\s*APF\d{3})*)))?",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ModelRetirement:
    """Lifecycle record for a retired or retiring AI model."""

    model_id: str
    shutdown_date: str
    status: str
    replacement: str
    severity: Severity


MODEL_RETIREMENTS: dict[str, ModelRetirement] = {
    "computer-use-preview": ModelRetirement("computer-use-preview", "2026-07-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-4o-search-preview": ModelRetirement("gpt-4o-search-preview", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-4o-mini-search-preview": ModelRetirement("gpt-4o-mini-search-preview", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-4o-audio-preview": ModelRetirement("gpt-4o-audio-preview", "2026-07-23", "shutdown", "gpt-audio-1.5", Severity.ERROR),
    "gpt-4o-mini-audio-preview": ModelRetirement("gpt-4o-mini-audio-preview", "2026-07-23", "shutdown", "gpt-audio-1.5", Severity.ERROR),
    "gpt-5-chat-latest": ModelRetirement("gpt-5-chat-latest", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-5-codex": ModelRetirement("gpt-5-codex", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-5.1-chat-latest": ModelRetirement("gpt-5.1-chat-latest", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-5.1-codex": ModelRetirement("gpt-5.1-codex", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-5.1-codex-max": ModelRetirement("gpt-5.1-codex-max", "2026-07-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-5.1-codex-mini": ModelRetirement("gpt-5.1-codex-mini", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-5.2-codex": ModelRetirement("gpt-5.2-codex", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "o3-deep-research": ModelRetirement("o3-deep-research", "2026-07-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "o4-mini-deep-research": ModelRetirement("o4-mini-deep-research", "2026-07-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "babbage-002": ModelRetirement("babbage-002", "2026-09-28", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "davinci-002": ModelRetirement("davinci-002", "2026-09-28", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-3.5-turbo-instruct": ModelRetirement("gpt-3.5-turbo-instruct", "2026-09-28", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-3.5-turbo-1106": ModelRetirement("gpt-3.5-turbo-1106", "2026-09-28", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-5.4-cyber": ModelRetirement("gpt-5.4-cyber", "2026-10-01", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-3.5-turbo-0125": ModelRetirement("gpt-3.5-turbo-0125", "2026-10-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-3.5-turbo": ModelRetirement("gpt-3.5-turbo", "2026-10-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-4-0613": ModelRetirement("gpt-4-0613", "2026-10-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-4-1106-preview": ModelRetirement("gpt-4-1106-preview", "2026-10-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-4-turbo": ModelRetirement("gpt-4-turbo", "2026-10-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-4": ModelRetirement("gpt-4", "2026-10-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "gpt-4.1-nano": ModelRetirement("gpt-4.1-nano", "2026-10-23", "shutdown", "gpt-5.6-luna or gpt-6-luna", Severity.ERROR),
    "o1": ModelRetirement("o1", "2026-10-23", "shutdown", "gpt-6.2-astra", Severity.ERROR),
    "o1-pro": ModelRetirement("o1-pro", "2026-10-23", "shutdown", "gpt-6.2-astra (or gpt-5.6-sol reasoning.mode=pro)", Severity.ERROR),
    "o3-mini": ModelRetirement("o3-mini", "2026-10-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "o4-mini": ModelRetirement("o4-mini", "2026-10-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-4o-2024-05-13": ModelRetirement("gpt-4o-2024-05-13", "2026-10-23", "shutdown", "gpt-6.2-sol", Severity.ERROR),
    "gpt-image-1": ModelRetirement("gpt-image-1", "2026-10-23", "shutdown", "gpt-image-2.6-sunburst", Severity.ERROR),
    "gpt-image-1-mini": ModelRetirement("gpt-image-1-mini", "2026-12-01", "shutdown", "gpt-image-2.6-flare", Severity.ERROR),
    "gpt-image-1.5": ModelRetirement("gpt-image-1.5", "2026-12-01", "shutdown", "gpt-image-2.6-sunburst", Severity.ERROR),
    "chatgpt-image-latest": ModelRetirement("chatgpt-image-latest", "2026-12-01", "shutdown", "gpt-image-2.6-sunburst", Severity.ERROR),
    "o3-pro": ModelRetirement("o3-pro", "2026-12-11", "imminent", "gpt-6.2-astra (or gpt-5.6-sol reasoning.mode=pro)", Severity.ERROR),
    "o3": ModelRetirement("o3", "2026-12-11", "imminent", "gpt-6.2-astra (or gpt-5.6-sol)", Severity.ERROR),
    "gpt-5-pro": ModelRetirement("gpt-5-pro", "2026-12-11", "imminent", "gpt-6.2-astra (or gpt-5.6-sol reasoning.mode=pro)", Severity.ERROR),
    "gpt-5": ModelRetirement("gpt-5", "2026-12-11", "imminent", "gpt-6.2-astra (or gpt-5.6-sol)", Severity.ERROR),
    "gpt-5-mini": ModelRetirement("gpt-5-mini", "2026-12-11", "imminent", "gpt-6.2-sol (or gpt-5.6-terra)", Severity.ERROR),
    "gpt-5-nano": ModelRetirement("gpt-5-nano", "2026-12-11", "imminent", "gpt-6.2-sol (or gpt-5.6-luna)", Severity.ERROR),
    "tts-1": ModelRetirement("tts-1", "2027-01-06", "deprecated", "gpt-audio-1.5", Severity.WARNING),
    "tts-1-hd": ModelRetirement("tts-1-hd", "2027-01-06", "deprecated", "gpt-audio-1.5", Severity.WARNING),
    "gpt-4o-mini-tts": ModelRetirement("gpt-4o-mini-tts", "2027-01-06", "deprecated", "gpt-audio-1.5", Severity.WARNING),
    "gpt-4o": ModelRetirement("gpt-4o", "2027-01-14", "deprecated", "gpt-6.2-sol", Severity.WARNING),
    "gpt-4o-mini": ModelRetirement("gpt-4o-mini", "2027-01-14", "deprecated", "gpt-6-luna or gpt-6.2-sol", Severity.WARNING),
    "gpt-4.1": ModelRetirement("gpt-4.1", "2027-01-14", "deprecated", "gpt-6.2-sol", Severity.WARNING),
    "gpt-4.1-mini": ModelRetirement("gpt-4.1-mini", "2027-01-14", "deprecated", "gpt-6-luna or gpt-6.2-sol", Severity.WARNING),
    "gpt-realtime": ModelRetirement("gpt-realtime", "2027-01-20", "deprecated", "gpt-realtime-2.1", Severity.WARNING),
    "gpt-4o-realtime": ModelRetirement("gpt-4o-realtime", "2027-01-20", "deprecated", "gpt-realtime-2.1", Severity.WARNING),
    "gpt-audio": ModelRetirement("gpt-audio", "2027-01-20", "deprecated", "gpt-audio-1.5", Severity.WARNING),
    "gpt-5.5-cyber-preview": ModelRetirement("gpt-5.5-cyber-preview", "2027-02-01", "deprecated", "gpt-6.2-astra", Severity.WARNING),
    "gpt-image-2": ModelRetirement("gpt-image-2", "2027-02-10", "deprecated", "gpt-image-2.6-sunburst", Severity.WARNING),
    "whisper-1": ModelRetirement("whisper-1", "2027-02-26", "deprecated", "gpt-live-transcribe or gpt-transcribe", Severity.WARNING),
    "gpt-4o-transcribe": ModelRetirement("gpt-4o-transcribe", "2027-02-26", "deprecated", "gpt-transcribe", Severity.WARNING),
    "gpt-4o-mini-transcribe": ModelRetirement("gpt-4o-mini-transcribe", "2027-02-26", "deprecated", "gpt-transcribe", Severity.WARNING),
    "gpt-5.1": ModelRetirement("gpt-5.1", "2027-04-01", "deprecated", "gpt-6-sol or gpt-6.2-sol", Severity.WARNING),
    "gpt-5.3-codex": ModelRetirement("gpt-5.3-codex", "2027-04-01", "deprecated", "gpt-6-sol or gpt-6.2-astra", Severity.WARNING),
    "gpt-5.4-nano": ModelRetirement("gpt-5.4-nano", "2027-04-01", "deprecated", "gpt-6-luna or gpt-6.2-sol", Severity.WARNING),
    # Anthropic Claude retired models (2025-2026)
    "claude-3-5-sonnet": ModelRetirement("claude-3-5-sonnet", "2025-10-28", "shutdown", "claude-sonnet-4-6", Severity.ERROR),
    "claude-3-5-sonnet-20240620": ModelRetirement("claude-3-5-sonnet-20240620", "2025-10-28", "shutdown", "claude-sonnet-4-6", Severity.ERROR),
    "claude-3-5-sonnet-20241022": ModelRetirement("claude-3-5-sonnet-20241022", "2025-10-28", "shutdown", "claude-sonnet-4-6", Severity.ERROR),
    "claude-3-opus": ModelRetirement("claude-3-opus", "2026-01-05", "shutdown", "claude-opus-4-6", Severity.ERROR),
    "claude-3-opus-20240229": ModelRetirement("claude-3-opus-20240229", "2026-01-05", "shutdown", "claude-opus-4-6", Severity.ERROR),
    "claude-3-5-haiku": ModelRetirement("claude-3-5-haiku", "2026-02-19", "shutdown", "claude-haiku-4-5", Severity.ERROR),
    "claude-3-5-haiku-20241022": ModelRetirement("claude-3-5-haiku-20241022", "2026-02-19", "shutdown", "claude-haiku-4-5", Severity.ERROR),
    "claude-3-7-sonnet": ModelRetirement("claude-3-7-sonnet", "2026-02-19", "shutdown", "claude-sonnet-4-6", Severity.ERROR),
    "claude-3-7-sonnet-20250219": ModelRetirement("claude-3-7-sonnet-20250219", "2026-02-19", "shutdown", "claude-sonnet-4-6", Severity.ERROR),
    "claude-3-haiku": ModelRetirement("claude-3-haiku", "2026-04-19", "shutdown", "claude-haiku-4-5", Severity.ERROR),
    "claude-3-haiku-20240307": ModelRetirement("claude-3-haiku-20240307", "2026-04-19", "shutdown", "claude-haiku-4-5", Severity.ERROR),
}

RETIRED_API_ENDPOINTS: dict[str, tuple[str, str]] = {
    "/v1/assistants": ("2026-08-26", "Responses API (/v1/responses)"),
    "/v1/threads": ("2026-08-26", "Responses API (/v1/responses)"),
    "/v1/prompts": ("2026-11-30", "Responses API developer messages in input"),
    "/v1/evals": ("2026-11-30", "Responses API or repository eval harness"),
}

RESPONSES_ONLY_TOOL_MODELS: frozenset[str] = frozenset({"gpt-6-astra", "gpt-6.1-sol", "gpt-6.2-astra", "gpt-6.2-sol"})
NO_NONE_REASONING_MODELS: frozenset[str] = frozenset({"gpt-6-astra", "gpt-6.1-sol", "gpt-6.2-astra", "gpt-6.2-sol"})
NO_MINIMAL_REASONING_MODELS: frozenset[str] = frozenset({"gpt-6-astra", "gpt-6.1-sol", "gpt-6.2-astra", "gpt-6.2-sol"})
GPT62_MODELS: frozenset[str] = frozenset({"gpt-6.2-astra", "gpt-6.2-sol"})
GPT62_UNSUPPORTED_PARAMS: frozenset[str] = frozenset({"temperature", "top_p", "logprobs", "top_logprobs"})

RULE_TABLE_NAME_HINTS: tuple[str, ...] = (
    "RULE_", "RULES", "DEPRECATED_MODEL", "RETIRED_MODEL", "SHUTDOWN_MODEL",
    "OBSOLETE_MODEL", "UNSUPPORTED_PARAM", "BLOCKED_MODEL", "MODEL_RETIREMENT",
    "LIFECYCLE_TABLE", "CATALOG", "REGISTRY", "MIGRATION_MAP", "NO_NONE_REASONING",
    "NO_MINIMAL_REASONING", "RESPONSES_ONLY", "RESPONSES_REQUIRED", "GPT62_MODELS",
    "GPT62_UNSUPPORTED", "PRICING_CLIFF", "CONTEXT_CLIFF_TOKEN_THRESHOLD",
)

RULES: dict[str, RuleMetadata] = {
    "APF001": RuleMetadata("APF001", "ModelDeprecation", "Retired or imminently shutting down AI model or endpoint", "Flags OpenAI and Anthropic models/endpoints shut down or scheduled for shutdown.", Category.API_LIFECYCLE, Severity.ERROR, "8.0", "high", ("security", "openai-api", "anthropic-api", "deprecation"), "Migrate to an active GPT-6.2 (Responses API) or Claude 4.5/4.6 model.", "CWE-477", "high"),
    "APF002": RuleMetadata("APF002", "ResponsesApiRequiredForTools", "Function tools passed to Chat Completions for Responses-only model", "GPT-6 Astra, GPT-6.1 Sol, and GPT-6.2 reject tool calling over v1/chat/completions; use v1/responses.", Category.RESPONSES_MIGRATION, Severity.ERROR, "8.5", "high", ("security", "openai-api", "gpt-6.2", "responses-api"), "Switch from chat.completions.create(..., tools=...) to responses.create(..., tools=...).", "CWE-20", "high"),
    "APF003": RuleMetadata("APF003", "UnsupportedReasoningOrSamplingParam", "Rejected reasoning effort or unsupported sampling parameter", "GPT-6/6.2 reject reasoning_effort='none'/'minimal' and sampling/flex; Claude 4.6 deprecates output_format (use output_config.format).", Category.RESPONSES_MIGRATION, Severity.ERROR, "8.0", "high", ("security", "openai-api", "anthropic-api", "gpt-6.2"), "Use reasoning={'effort': 'low'} on GPT-6.2 or output_config={'format': ...} on Claude 4.6.", "CWE-20", "high"),
    "APF004": RuleMetadata("APF004", "LegacyResponsesParameters", "Legacy parameters or missing required fields in Responses / Messages calls", "Detects legacy response_format, max_tokens, and messages on OpenAI Responses API, or missing max_tokens on Anthropic /v1/messages.", Category.RESPONSES_MIGRATION, Severity.ERROR, "7.5", "high", ("security", "openai-api", "anthropic-api", "responses-api"), "Use text.format, max_output_tokens, and input on OpenAI Responses; always set max_tokens on Anthropic Messages.", "CWE-477", "high"),
    "APF005": RuleMetadata("APF005", "HistoryPrefixMutation", "Mid-conversation history edit drops GPT-6.2 reasoning items", "Mutating, slicing, popping, or rewriting earlier turns invalidates the prefix and drops GPT-6.2 reasoning items.", Category.RESPONSES_MIGRATION, Severity.WARNING, "6.5", "medium", ("security", "openai-api", "gpt-6.2", "agent-state"), "Keep prior turns append-only; use append/push.", "CWE-664", "medium"),
    "APF006": RuleMetadata("APF006", "PromptCachePrefixBreaker", "Dynamic prefix, trailing instructions, or legacy cache param breaks caching", "Dynamic prefixes, top-level instructions, or legacy prompt_cache_retention break GPT-6.2 prompt cache hits.", Category.CACHE_AND_COST, Severity.WARNING, "5.5", "high", ("security", "performance", "prompt-cache", "gpt-6.2"), "Put static guidance in the first developer item in input and use prompt_cache_options={'ttl': '30m'}.", "CWE-400", "high"),
    "APF007": RuleMetadata("APF007", "ContextPricingCliff", "Context token configuration risks >272K GPT-6.2 pricing cliff", "Requests >272,000 input tokens double input/cache rates and multiply output rates 1.5x across the request.", Category.CACHE_AND_COST, Severity.WARNING, "5.0", "medium", ("security", "cost-control", "gpt-6.2"), "Cap input budgets at <=272,000 tokens.", "CWE-400", "medium"),
    "APF008": RuleMetadata("APF008", "AgentsSdkUnsafeExecution", "Unsafe or unpinned OpenAI Agents SDK / codex_tool configuration", "Agent definitions or codex_tool / SandboxRunConfig invocations run workspace shell tasks without sandbox isolation or an explicit model pin.", Category.SAFETY, Severity.WARNING, "7.2", "medium", ("security", "openai-agents-sdk", "codex", "sandboxing"), "Pin model= explicitly and attach SandboxRunConfig / isolated sandbox execution.", "CWE-250", "medium"),
    "APF101": RuleMetadata("APF101", "CallerOutlivingTimeout", "Child/retry timeout exceeds caller deadline or HTTP client lacks timeout", "Inner timeouts outliving outer caller budgets or Go/Rust/Python HTTP calls missing timeouts cause deadlocks and zombie processes.", Category.RELIABILITY, Severity.ERROR, "7.8", "high", ("security", "reliability", "timeouts", "agents"), "Bound every HTTP/subprocess timeout strictly inside the enclosing caller deadline.", "CWE-400", "high"),
    "APF102": RuleMetadata("APF102", "SwallowedException", "Exception, promise rejection, or Result error silently discarded", "Empty except/catch blocks or discarded errors (Go `_ =`, Rust `let _ =`) mask tool and API failures.", Category.SAFETY, Severity.ERROR, "7.5", "high", ("security", "reliability", "error-handling"), "Log, propagate, or explicitly handle errors instead of discarding them.", "CWE-390", "high"),
    "APF103": RuleMetadata("APF103", "StubPlaceholderInProduction", "Unimplemented stub in non-abstract production code", "Raising NotImplementedError or using Rust todo!()/unimplemented!() in production code risks runtime crashes.", Category.SAFETY, Severity.ERROR, "7.0", "high", ("security", "reliability", "completeness"), "Implement the production path or mark the base contract abstract.", "CWE-758", "high"),
    "APF104": RuleMetadata("APF104", "UnboundedAgentLoopOrPanic", "Unbounded agent loop without max_turns/step cap or Rust panic unwrap", "Infinite `while True` / `loop` agent execution without max_turns/break limits or `.unwrap()`/`.expect()` on IO/JSON risks runaway cost or service crashes.", Category.RELIABILITY, Severity.WARNING, "7.4", "medium", ("security", "reliability", "agents", "rust"), "Enforce explicit max_turns/iteration caps and handle Fallible Results without .unwrap()/.expect().", "CWE-834", "medium"),
    "APF201": RuleMetadata("APF201", "TaintedCommandInjection", "Untrusted or tainted data flows into shell or subprocess execution", "Tainted user, HTTP, LLM, or MCP tool data reaches `shell=True`, `os.system`, `child_process.exec`, Go `exec.Command(\"sh\", \"-c\")`, or Rust `Command::new(\"sh\")`.", Category.SECURITY_TAINT, Severity.ERROR, "9.3", "high", ("security", "taint", "injection", "cwe-78"), "Pass argument arrays without shell interpolation and validate tool inputs against a strict allowlist.", "CWE-78", "high"),
    "APF202": RuleMetadata("APF202", "TaintedEvalOrSqlInjection", "Untrusted data reaches dynamic code evaluation or SQL query string", "Tainted input reaches `eval`/`exec`/`new Function` or interpolated SQL `execute`/`query` sinks.", Category.SECURITY_TAINT, Severity.ERROR, "9.0", "high", ("security", "taint", "injection", "cwe-94", "cwe-89"), "Eliminate dynamic eval/exec on untrusted strings and use parameterized SQL queries.", "CWE-94", "high"),
    "APF203": RuleMetadata("APF203", "TaintedPathTraversal", "Untrusted file path reaches filesystem I/O without containment check", "Tainted path input flows to `open`/`readFile`/`os.ReadFile`/`std::fs::read` without `.resolve().relative_to()` or canonical prefix containment.", Category.SECURITY_TAINT, Severity.ERROR, "8.2", "high", ("security", "taint", "path-traversal", "cwe-22"), "Canonicalize paths with resolve()/filepath.Clean and enforce base-directory containment.", "CWE-22", "high"),
    "APF204": RuleMetadata("APF204", "TaintedSsrfUrl", "Untrusted URL flows into outbound HTTP/fetch client without allowlist", "Tainted URL values reach `requests`/`httpx`/`fetch`/`http.Get`/`reqwest` without scheme and host allowlist validation.", Category.SECURITY_TAINT, Severity.ERROR, "8.0", "high", ("security", "taint", "ssrf", "cwe-918"), "Validate URL scheme (https) and host against an explicit allowlist before requesting.", "CWE-918", "high"),
    "APF301": RuleMetadata("APF301", "UnpinnedMcpPackage", "Unpinned MCP server package or remote invocation (rug-pull vector)", "Launching MCP servers via `npx -y pkg` or `uvx pkg` without an immutable version pin allows silent upstream tool-definition rug pulls.", Category.SUPPLY_CHAIN, Severity.WARNING, "7.5", "high", ("security", "mcp", "supply-chain", "cwe-494"), "Pin exact version (e.g., `pkg@1.2.3` or `pkg==1.2.3`) and verify tool definition hashes.", "CWE-494", "high"),
    "APF302": RuleMetadata("APF302", "HardcodedSecretInConfig", "Hardcoded API token or credential in MCP config, workflow, or skill", "Plaintext API keys, bearer tokens, or private key headers found in static config or CI workflow files.", Category.SUPPLY_CHAIN, Severity.ERROR, "9.1", "high", ("security", "secrets", "cwe-798"), "Inject credentials at runtime via secret references or environment variables.", "CWE-798", "high"),
    "APF303": RuleMetadata("APF303", "OverprivilegedMcpTransport", "Over-broad MCP filesystem root, shell wrapper, or plaintext HTTP transport", "MCP server config exposes root `/` filesystem access, wraps commands in `sh -c`/`cmd /c`, or connects over unencrypted `http://`.", Category.SUPPLY_CHAIN, Severity.ERROR, "8.1", "high", ("security", "mcp", "least-privilege", "cwe-732"), "Scope MCP roots to an explicit workspace subdirectory and require HTTPS + OAuth 2.1.", "CWE-732", "high"),
    "APF304": RuleMetadata("APF304", "InsecureGithubActionsWorkflow", "Unsafe GitHub Actions trigger, script injection, or unpinned action", "Workflow uses `pull_request_target` with PR checkout, interpolates untrusted `${{ github.event.* }}` inside `run:`, or omits action SHA pinning.", Category.SUPPLY_CHAIN, Severity.ERROR, "8.8", "high", ("security", "github-actions", "ci-cd", "cwe-829"), "Pass `${{ ... }}` via `env:`, avoid `pull_request_target` on untrusted PR code, and pin third-party actions to full commit SHAs.", "CWE-829", "high"),
    "APF305": RuleMetadata("APF305", "McpToolPoisoningOrSkillInjection", "Hidden Unicode, HTML comment steering, or exfiltration in MCP/Skill metadata", "MCP descriptions, `SKILL.md`, `CLAUDE.md`, or `AGENTS.md` contain invisible bidi/zero-width characters, hidden HTML comments, or prompt-injection/exfiltration orders.", Category.SUPPLY_CHAIN, Severity.ERROR, "9.4", "high", ("security", "mcp", "prompt-injection", "tool-poisoning", "cwe-74"), "Strip invisible Unicode and hidden instructions; isolate untrusted MCP metadata from privileged tools.", "CWE-74", "high"),
}


def normalize_model_id(raw_model: str) -> str:
    """Normalize provider and fine-tune model identifiers."""
    text = raw_model.strip().lower()
    for prefix in ("openai:chat:", "openai:responses:", "openai/", "anthropic/", "anthropic:"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    if text.startswith("ft:"):
        parts = text.split(":")
        if len(parts) >= 2 and parts[1]:
            text = parts[1]
    return text


def strip_date_suffix(model_id: str) -> str:
    return _DATE_SUFFIX_RE.sub("", model_id)


def resolve_retirement_status(retirement: ModelRetirement, reference_date: date | None = None) -> tuple[str, Severity]:
    """Resolve lifecycle status and severity dynamically against reference_date (default: today)."""
    today = reference_date or date.today()
    try:
        cutoff = date.fromisoformat(retirement.shutdown_date)
    except ValueError:
        return retirement.status, retirement.severity
    if today >= cutoff:
        return "shutdown", Severity.ERROR
    if (cutoff - today).days <= 30:
        return "imminent", Severity.ERROR
    return "deprecated", Severity.WARNING


def match_retired_model(
    raw_model: str,
    extra_retirements: Mapping[str, ModelRetirement] | None = None,
    reference_date: date | None = None,
) -> ModelRetirement | None:
    """Return date-resolved retirement metadata if raw_model matches any retired/retiring model."""
    normalized = normalize_model_id(raw_model)
    base = strip_date_suffix(normalized)
    record: ModelRetirement | None = None
    if extra_retirements:
        record = extra_retirements.get(normalized) or extra_retirements.get(base)
    if record is None:
        record = MODEL_RETIREMENTS.get(normalized) or MODEL_RETIREMENTS.get(base)
    if record is None:
        return None
    status, sev = resolve_retirement_status(record, reference_date=reference_date)
    if status == record.status and sev is record.severity:
        return record
    return ModelRetirement(record.model_id, record.shutdown_date, status, record.replacement, sev)


def is_responses_only_tool_model(raw_model: str) -> bool:
    return strip_date_suffix(normalize_model_id(raw_model)) in RESPONSES_ONLY_TOOL_MODELS


def is_no_none_reasoning_model(raw_model: str) -> bool:
    return strip_date_suffix(normalize_model_id(raw_model)) in NO_NONE_REASONING_MODELS


def is_no_minimal_reasoning_model(raw_model: str) -> bool:
    return strip_date_suffix(normalize_model_id(raw_model)) in NO_MINIMAL_REASONING_MODELS


def is_gpt62_model(raw_model: str) -> bool:
    return strip_date_suffix(normalize_model_id(raw_model)) in GPT62_MODELS


def is_gpt6_family(raw_model: str) -> bool:
    return strip_date_suffix(normalize_model_id(raw_model)).startswith("gpt-6")


def is_anthropic_model(raw_model: str) -> bool:
    return normalize_model_id(raw_model).startswith("claude-")


def is_rule_table_identifier(name: str) -> bool:
    upper = name.upper()
    return any(hint in upper for hint in RULE_TABLE_NAME_HINTS)


def compute_fingerprint(rule_id: str, file_path: str, source_line: str) -> str:
    normalized_line = " ".join(source_line.strip().split())
    payload = f"{rule_id}|{file_path}|{normalized_line}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:32]


def parse_suppression_directive(comment_text: str) -> tuple[bool, set[str] | None]:
    match = _SUPPRESSION_RE.search(comment_text)
    if not match:
        return False, None
    raw_ids = match.group(1) or match.group(2)
    if not raw_ids:
        return True, None
    rule_ids = {item.strip().upper() for item in raw_ids.split(",") if item.strip()}
    return True, rule_ids or None


def make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int,
    column: int = 1,
    end_line: int | None = None,
    end_column: int | None = None,
    snippet: str = "",
    severity_override: Severity | None = None,
    recommendation_override: str | None = None,
    taint_trace: tuple[TaintHop, ...] = (),
) -> Finding:
    """Construct a Finding populated from rule catalog defaults."""
    meta = RULES[rule_id]
    sev = severity_override if severity_override is not None else meta.default_severity
    rec = recommendation_override if recommendation_override is not None else meta.recommendation
    fp = compute_fingerprint(rule_id, file_path, snippet)
    return Finding(
        rule_id=rule_id, severity=sev, message=message, file_path=file_path,
        line=line, column=column, end_line=end_line, end_column=end_column,
        snippet=snippet.strip(), recommendation=rec, fingerprint=fp,
        confidence=meta.confidence, cwe_id=meta.cwe_id, taint_trace=taint_trace,
    )
