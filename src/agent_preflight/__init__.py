"""Zero-dependency AI/MCP security, cross-file taint, AI-BOM, and migration verification suite."""

from __future__ import annotations

from agent_preflight.codemod import CodemodPatch, run_codemods, transform_source
from agent_preflight.html_report import render_html_report
from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.inventory import (
    InventoryReport,
    McpServerEntry,
    ModelUsage,
    build_inventory,
    format_inventory_markdown,
)
from agent_preflight.mcp_audit import (
    McpAuditReport,
    audit_mcp_snapshots,
    format_mcp_audit_markdown,
)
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
    SAFE_AUTO_MODEL_MIGRATIONS,
    ULTRAFAST_DOUBLING_DATE,
    extract_finetune_base_model,
    infer_model_provider,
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
    "InventoryReport",
    "McpAuditReport",
    "McpPolicyError",
    "McpServerEntry",
    "McpToolFirewall",
    "ModelUsage",
    "ProjectSymbolGraph",
    "RULES",
    "RuleMetadata",
    "SAFE_AUTO_MODEL_MIGRATIONS",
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
    "audit_mcp_snapshots",
    "build_codex_csv",
    "build_codex_findings_json",
    "build_inventory",
    "build_sarif_report",
    "extract_finetune_base_model",
    "format_inventory_markdown",
    "format_markdown_pr",
    "format_mcp_audit_markdown",
    "guard_tool_stream",
    "infer_model_provider",
    "is_anthropic_model",
    "parse_toml",
    "parse_yaml_lite",
    "render_html_report",
    "resolve_retirement_status",
    "run_codemods",
    "sarif_to_json",
    "transform_source",
    "validate_codex_csv",
    "validate_codex_findings_json",
]
