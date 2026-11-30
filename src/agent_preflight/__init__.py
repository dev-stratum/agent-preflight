"""Zero-dependency polyglot security, taint, codemod, and OpenAI migration scanner."""

from __future__ import annotations

from agent_preflight.codemod import CodemodPatch, run_codemods
from agent_preflight.models import (
    Category,
    Finding,
    RuleMetadata,
    ScanReport,
    Severity,
    TaintHop,
)
from agent_preflight.rules import CONTEXT_CLIFF_TOKEN_THRESHOLD, RULES
from agent_preflight.sarif import (
    SARIF_SCHEMA_URL,
    SARIF_VERSION,
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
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

__version__ = "0.2.0"

__all__ = [
    "CONTEXT_CLIFF_TOKEN_THRESHOLD",
    "Category",
    "CodemodPatch",
    "Finding",
    "McpPolicyError",
    "McpToolFirewall",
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
    "guard_tool_stream",
    "run_codemods",
    "sarif_to_json",
]
