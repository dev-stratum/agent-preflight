"""Zero-dependency polyglot AI/MCP security and migration verification suite."""

from __future__ import annotations

from agent_preflight.codemod import CodemodPatch, run_codemods, transform_source
from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.models import (
    TOOL_VERSION,
    Category,
    Finding,
    FunctionSummary,
    RuleMetadata,
    ScanReport,
    Severity,
    TaintHop,
)
from agent_preflight.rules import (
    CONTEXT_CLIFF_TOKEN_THRESHOLD,
    RULES,
    ULTRAFAST_DOUBLING_DATE,
    is_anthropic_model,
    resolve_retirement_status,
)
from agent_preflight.sarif import (
    CODEX_CSV_HEADERS,
    CODEX_FINDINGS_SCHEMA_URL,
    SARIF_SCHEMA_URL,
    SARIF_VERSION,
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    format_markdown_pr,
    sarif_to_json,
    validate_codex_csv,
    validate_codex_findings_json,
)
from agent_preflight.stream_gate import (
    McpPolicyError,
    McpToolFirewall,
    StreamGateResult,
    StreamToolCallGate,
    StreamTruncationError,
    ToolCallDraft,
    guard_tool_stream,
)
from agent_preflight.structured_data import (
    TomlDocument,
    YamlDocument,
    parse_toml,
    parse_yaml_lite,
)

__version__ = TOOL_VERSION

__all__ = [
    "CODEX_CSV_HEADERS",
    "CODEX_FINDINGS_SCHEMA_URL",
    "CONTEXT_CLIFF_TOKEN_THRESHOLD",
    "Category",
    "CodemodPatch",
    "Finding",
    "FunctionSummary",
    "McpPolicyError",
    "McpToolFirewall",
    "ProjectSymbolGraph",
    "RULES",
    "RuleMetadata",
    "SARIF_SCHEMA_URL",
    "SARIF_VERSION",
    "ScanReport",
    "Severity",
    "StreamGateResult",
    "StreamToolCallGate",
    "StreamTruncationError",
    "TaintHop",
    "TomlDocument",
    "ToolCallDraft",
    "ULTRAFAST_DOUBLING_DATE",
    "YamlDocument",
    "__version__",
    "build_codex_csv",
    "build_codex_findings_json",
    "build_sarif_report",
    "format_markdown_pr",
    "guard_tool_stream",
    "is_anthropic_model",
    "parse_toml",
    "parse_yaml_lite",
    "resolve_retirement_status",
    "run_codemods",
    "sarif_to_json",
    "transform_source",
    "validate_codex_csv",
    "validate_codex_findings_json",
]
