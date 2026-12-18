"""Zero-dependency polyglot security, taint, codemod, MCP firewall, and AI SDK pre-flight scanner."""

from __future__ import annotations

from agent_preflight.codemod import CodemodPatch, run_codemods, transform_source
from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.models import Category, Finding, RuleMetadata, ScanReport, Severity, TaintHop
from agent_preflight.rules import CONTEXT_CLIFF_TOKEN_THRESHOLD, RULES, is_anthropic_model, resolve_retirement_status
from agent_preflight.sarif import (
    SARIF_SCHEMA_URL,
    SARIF_VERSION,
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    format_markdown_pr,
    sarif_to_json,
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

__version__ = "0.2.1"

__all__ = [
    "CONTEXT_CLIFF_TOKEN_THRESHOLD",
    "Category",
    "CodemodPatch",
    "Finding",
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
    "ToolCallDraft",
    "__version__",
    "build_codex_csv",
    "build_codex_findings_json",
    "build_sarif_report",
    "format_markdown_pr",
    "guard_tool_stream",
    "is_anthropic_model",
    "resolve_retirement_status",
    "run_codemods",
    "sarif_to_json",
    "transform_source",
]
