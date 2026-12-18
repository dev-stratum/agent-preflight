from __future__ import annotations

import csv
import hashlib
import io
import json
from typing import Any

from agent_preflight.models import Finding, ScanReport, Severity
from agent_preflight.rules import RULES

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFORMATION_URI = "https://github.com/dev-stratum/agent-preflight"

CODEX_CSV_HEADERS: tuple[str, ...] = (
    "occurrence_id",
    "finding_id",
    "title",
    "description",
    "severity",
    "confidence",
    "status",
    "rule_id",
    "cwe_id",
    "remediation",
    "path",
    "start_line",
    "end_line",
)


def _sarif_level(severity: Severity) -> str:
    if severity is Severity.ERROR:
        return "error"
    if severity is Severity.WARNING:
        return "warning"
    return "note"


def _normalize_sarif_uri(file_path: str) -> str:
    uri = file_path.replace("\\", "/")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri.lstrip("/")


def _rule_entry(rule_id: str) -> dict[str, Any]:
    meta = RULES[rule_id]
    tags = list(meta.tags)
    if meta.cwe_id and meta.cwe_id.lower() not in tags:
        tags.append(meta.cwe_id.lower())
    return {
        "id": meta.rule_id,
        "name": meta.name,
        "shortDescription": {"text": meta.short_description},
        "fullDescription": {"text": meta.full_description},
        "helpUri": f"{TOOL_INFORMATION_URI}#rule-{meta.rule_id.lower()}",
        "help": {
            "text": meta.recommendation,
            "markdown": f"**Recommendation:** {meta.recommendation}\n\n{meta.full_description}",
        },
        "defaultConfiguration": {"level": _sarif_level(meta.default_severity)},
        "properties": {
            "tags": tags,
            "precision": meta.precision,
            "problem.severity": _sarif_level(meta.default_severity),
            "security-severity": meta.security_severity,
            "cwe": meta.cwe_id,
        },
    }


def _code_flows(finding: Finding) -> list[dict[str, Any]]:
    if not finding.taint_trace:
        return []
    locations: list[dict[str, Any]] = []
    for hop in finding.taint_trace:
        locations.append(
            {
                "location": {
                    "message": {"text": hop.label},
                    "physicalLocation": {
                        "artifactLocation": {"uri": _normalize_sarif_uri(hop.file_path), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, hop.line), "startColumn": max(1, hop.column)},
                    },
                }
            }
        )
    return [{"threadFlows": [{"locations": locations}]}]


def _result_entry(finding: Finding, rule_index: int) -> dict[str, Any]:
    uri = _normalize_sarif_uri(finding.file_path)
    region: dict[str, Any] = {"startLine": max(1, finding.line), "startColumn": max(1, finding.column)}
    if finding.end_line is not None and finding.end_line >= finding.line:
        region["endLine"] = finding.end_line
    if finding.end_column is not None and finding.end_column >= 1:
        if finding.end_line is None or finding.end_line > finding.line or finding.end_column > finding.column:
            region["endColumn"] = finding.end_column
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}

    msg_text = f"{finding.message} Recommendation: {finding.recommendation}" if finding.recommendation else finding.message
    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _sarif_level(finding.severity),
        "message": {"text": msg_text},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}, "region": region}}],
    }
    if finding.fingerprint:
        entry["partialFingerprints"] = {"primaryLocationLineHash": finding.fingerprint}
    if finding.taint_trace:
        entry["codeFlows"] = _code_flows(finding)
    return entry


def build_sarif_report(report: ScanReport) -> dict[str, Any]:
    """Serialize a ScanReport to an OASIS SARIF 2.1.0 dictionary (with taint codeFlows)."""
    ordered_rule_ids = sorted(RULES.keys())
    rule_index_map = {rid: idx for idx, rid in enumerate(ordered_rule_ids)}
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-preflight",
                        "semanticVersion": report.tool_version,
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": [_rule_entry(rid) for rid in ordered_rule_ids],
                    }
                },
                "automationDetails": {"id": "agent-preflight/"},
                "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "Repository root"}}},
                "invocations": [{"executionSuccessful": True}],
                "results": [_result_entry(finding, rule_index_map[finding.rule_id]) for finding in report.findings],
            }
        ],
    }


def sarif_to_json(report: ScanReport, indent: int = 2) -> str:
    """Render a ScanReport as deterministic SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_report(report), indent=indent) + "\n"


def _codex_severity(sev: Severity) -> str:
    if sev is Severity.ERROR:
        return "high"
    if sev is Severity.WARNING:
        return "medium"
    return "low"


def build_codex_findings_json(report: ScanReport) -> str:
    """Render normalized findings JSON aligned with Codex Security evidence payloads."""
    items: list[dict[str, Any]] = []
    for f in report.findings:
        meta = RULES.get(f.rule_id)
        items.append(
            {
                "title": meta.short_description if meta else f.rule_id,
                "description": f.message,
                "severity": _codex_severity(f.severity),
                "confidence": f.confidence,
                "status": "open",
                "details": {
                    "rule": f.rule_id,
                    "weakness_ids": [f.cwe_id] if f.cwe_id else [],
                    "fingerprint": f.fingerprint,
                },
                "locations": [
                    {
                        "path": _normalize_sarif_uri(f.file_path),
                        "start_line": f.line,
                        "end_line": f.end_line or f.line,
                    }
                ],
                "evidence": {
                    "snippet": f.snippet,
                    "taint_trace": [h.to_dict() for h in f.taint_trace],
                },
                "remediation": f.recommendation,
            }
        )
    return json.dumps({"tool": "agent-preflight", "version": report.tool_version, "findings": items}, indent=2) + "\n"


def build_codex_csv(report: ScanReport) -> str:
    """Render findings in Codex Security Cloud CSV import format."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CODEX_CSV_HEADERS)
    for f in report.findings:
        uri = _normalize_sarif_uri(f.file_path)
        fp = f.fingerprint or hashlib.sha256(f"{f.rule_id}|{uri}|{f.line}".encode("utf-8")).hexdigest()[:32]
        occ_id = f"occ_{fp[:16]}"
        csf_id = f"csf_{hashlib.sha256(f'{f.rule_id}|{uri}'.encode('utf-8')).hexdigest()[:16]}"
        meta = RULES.get(f.rule_id)
        title = meta.short_description if meta else f.rule_id
        writer.writerow(
            [
                occ_id,
                csf_id,
                title,
                f.message,
                _codex_severity(f.severity),
                f.confidence,
                "open",
                f.rule_id,
                f.cwe_id,
                f.recommendation,
                uri,
                f.line,
                f.end_line or f.line,
            ]
        )
    return buf.getvalue()


def format_markdown_pr(report: ScanReport) -> str:
    """Render a clean Markdown PR summary report with CWE tags and taint trails."""
    lines = [
        "### `agent-preflight` Security & Migration Summary",
        "",
        f"- **Files scanned:** {report.files_scanned}",
        f"- **Errors:** {report.error_count} | **Warnings:** {report.warning_count} | **Suppressed:** {report.suppressed_count}",
        "",
    ]
    if not report.findings:
        lines.append("No blocking security, taint, MCP, or API migration issues detected.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "| Severity | Rule | CWE | Location | Finding |",
        "| --- | --- | --- | --- | --- |",
    ])
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        cwe = f.cwe_id or "-"
        lines.append(f"| `{f.severity.value}` | `{f.rule_id}` | `{cwe}` | `{_normalize_sarif_uri(f.file_path)}:{f.line}` | {msg} |")
    return "\n".join(lines) + "\n"
