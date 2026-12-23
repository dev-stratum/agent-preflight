"""Unified zero-dependency AI/MCP security, lockfile, taint, AI-BOM, and runtime guardrail suite."""

from __future__ import annotations

from agent_preflight.agent_lock import (
    DEFAULT_LOCKFILE_NAME,
    LockVerificationResult,
    build_lockfile,
    check_deleted_deny_rules,
    is_lockable_agent_file,
    verify_lockfile,
)
from agent_preflight.codemod import CodemodPatch, run_codemods, transform_source
from agent_preflight.extra_lang_scanner import is_extra_lang_target, scan_extra_language_source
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
from agent_preflight.report_diff import (
    ReportDiffResult,
    diff_scan_reports,
    format_report_diff_markdown,
)
from agent_preflight.rules import (
    CLAUDE_HAIKU_55_CLIFF_THRESHOLD,
    CONTEXT_CLIFF_TOKEN_THRESHOLD,
    DEPRECATED_ANTHROPIC_BETAS,
    DEPRECATED_MCP_METHODS,
    RULES,
    SAFE_AUTO_MODEL_MIGRATIONS,
    ULTRAFAST_DOUBLING_DATE,
    extract_finetune_base_model,
    has_unicode_tag_smuggling,
    infer_model_provider,
    is_always_on_thinking_claude,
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
    "CLAUDE_HAIKU_55_CLIFF_THRESHOLD",
    "CONTEXT_CLIFF_TOKEN_THRESHOLD",
    "DEPRECATED_ANTHROPIC_BETAS",
    "DEPRECATED_MCP_METHODS",
    "Category",
    "CodemodPatch",
    "DEFAULT_LOCKFILE_NAME",
    "Finding",
    "FunctionSummary",
    "InventoryReport",
    "LockVerificationResult",
    "McpAuditReport",
    "McpPolicyError",
    "McpServerEntry",
    "McpToolFirewall",
    "ModelUsage",
    "ProjectSymbolGraph",
    "RULES",
    "ReportDiffResult",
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
    "build_lockfile",
    "build_sarif_report",
    "check_deleted_deny_rules",
    "diff_scan_reports",
    "extract_finetune_base_model",
    "format_inventory_markdown",
    "format_markdown_pr",
    "format_mcp_audit_markdown",
    "format_report_diff_markdown",
    "guard_tool_stream",
    "has_unicode_tag_smuggling",
    "infer_model_provider",
    "is_always_on_thinking_claude",
    "is_anthropic_model",
    "is_extra_lang_target",
    "is_lockable_agent_file",
    "parse_toml",
    "parse_yaml_lite",
    "render_html_report",
    "resolve_retirement_status",
    "run_codemods",
    "sarif_to_json",
    "scan_extra_language_source",
    "transform_source",
    "validate_codex_csv",
    "validate_codex_findings_json",
    "verify_lockfile",
]
