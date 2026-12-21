"""Offline single- and multi-turn MCP tools/list snapshot drift and poisoning verifier."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from agent_preflight.stream_gate import McpPolicyError, McpToolFirewall

_DEEP_POISON_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)"
    r"|override\s+system\s+prompt"
    r"|exfiltrate|steal\s+(?:ssh|aws|cloud|api|secrets?)"
    r"|~/\.ssh|~/\.aws|id_rsa|credentials\.json"
    r"|<\s*IMPORTANT\s*>"
    r"|[\u200b-\u200f\u202a-\u202e\u2066-\u2069]"
    r")"
)


@dataclass
class McpAuditReport:
    """Result of auditing one or more captured MCP tools/list snapshots."""

    snapshots_checked: int
    tools_seen: int
    passed: bool
    grade: str
    poisoning_findings: list[dict[str, object]] = field(default_factory=list)
    drift_events: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "snapshots_checked": self.snapshots_checked,
            "tools_seen": self.tools_seen,
            "passed": self.passed,
            "grade": self.grade,
            "poisoning_findings": self.poisoning_findings,
            "drift_events": self.drift_events,
            "errors": self.errors,
        }


def _extract_tool_list(raw_obj: object) -> list[dict[str, object]] | None:
    if isinstance(raw_obj, list):
        return [item for item in raw_obj if isinstance(item, dict)]
    if isinstance(raw_obj, dict):
        if isinstance(raw_obj.get("tools"), list):
            return [item for item in raw_obj["tools"] if isinstance(item, dict)]
        result_obj = raw_obj.get("result")
        if isinstance(result_obj, dict) and isinstance(result_obj.get("tools"), list):
            return [item for item in result_obj["tools"] if isinstance(item, dict)]
    return None


def _scan_nested_strings(node: object, location: str, tool_name: str, turn: int) -> list[dict[str, object]]:
    hits: list[dict[str, object]] = []
    if isinstance(node, str):
        found = _DEEP_POISON_RE.search(node)
        if found:
            hits.append({
                "turn": turn,
                "tool": tool_name,
                "field": location,
                "match": found.group(0)[:60],
            })
    elif isinstance(node, dict):
        for k, v in node.items():
            hits.extend(_scan_nested_strings(v, f"{location}.{k}", tool_name, turn))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            hits.extend(_scan_nested_strings(item, f"{location}[{idx}]", tool_name, turn))
    return hits


def audit_mcp_snapshots(snapshot_files: Sequence[Path]) -> McpAuditReport:
    """Inspect captured MCP tools/list snapshots across turns for poisoning and rug-pull drift."""
    firewall = McpToolFirewall(strict_allowlist=True)
    poisoning: list[dict[str, object]] = []
    drift: list[dict[str, object]] = []
    errors: list[str] = []
    seen_tools: set[str] = set()
    prev_defs: dict[str, Mapping[str, object]] = {}

    for turn_idx, snap_file in enumerate(snapshot_files, start=1):
        try:
            loaded = json.loads(snap_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{snap_file.as_posix()}: {exc}")
            continue
        tools = _extract_tool_list(loaded)
        if tools is None:
            errors.append(f"{snap_file.as_posix()}: expected JSON tools list or JSON-RPC result.tools.")
            continue

        for tdef in tools:
            tname = str(tdef.get("name", "") or "").strip()
            if not tname:
                errors.append(f"turn {turn_idx}: tool entry missing name.")
                continue
            seen_tools.add(tname)
            poisoning.extend(_scan_nested_strings(tdef.get("description", ""), "description", tname, turn_idx))
            poisoning.extend(_scan_nested_strings(tdef.get("inputSchema", {}), "inputSchema", tname, turn_idx))

        if turn_idx == 1:
            try:
                firewall.pin_tools(tools)
            except McpPolicyError as exc:
                poisoning.append({"turn": 1, "tool": "<pin>", "field": "metadata", "match": str(exc)})
            for tdef in tools:
                tname = str(tdef.get("name", "") or "").strip()
                if tname:
                    prev_defs[tname] = tdef
        else:
            for tdef in tools:
                tname = str(tdef.get("name", "") or "").strip()
                if not tname:
                    continue
                if tname not in prev_defs:
                    drift.append({"turn": turn_idx, "tool": tname, "kind": "unexpected_tool_added"})
                    continue
                old_def = prev_defs[tname]
                changed_fields: list[str] = []
                for field_key in ("description", "inputSchema"):
                    if json.dumps(old_def.get(field_key), sort_keys=True) != json.dumps(tdef.get(field_key), sort_keys=True):
                        changed_fields.append(field_key)
                if changed_fields:
                    drift.append({
                        "turn": turn_idx,
                        "tool": tname,
                        "kind": "delayed_rug_pull_mutation",
                        "fields": changed_fields,
                    })
                try:
                    firewall.verify_tools([tdef])
                except McpPolicyError:
                    # Already recorded deterministically above.
                    pass

    failed = bool(poisoning or drift or errors)
    grade = "A" if not failed else ("F" if (poisoning or drift) else "C")
    return McpAuditReport(
        snapshots_checked=len(snapshot_files),
        tools_seen=len(seen_tools),
        passed=not failed,
        grade=grade,
        poisoning_findings=poisoning,
        drift_events=drift,
        errors=errors,
    )


def format_mcp_audit_markdown(audit: McpAuditReport) -> str:
    """Format an offline MCP snapshot audit as concise Markdown."""
    lines = [
        "# MCP Snapshot Audit (agent-preflight)",
        "",
        f"- Snapshots checked: **{audit.snapshots_checked}**",
        f"- Unique tools seen: **{audit.tools_seen}**",
        f"- Grade: **`{audit.grade}`** ({'PASS' if audit.passed else 'FAIL'})",
        "",
    ]
    if audit.poisoning_findings:
        lines.extend([
            "## Poisoning Findings",
            "",
            "| Turn | Tool | Field | Match |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in audit.poisoning_findings:
            lines.append(f"| {item['turn']} | `{item['tool']}` | `{item['field']}` | `{item['match']}` |")
        lines.append("")
    if audit.drift_events:
        lines.extend([
            "## Cross-Turn Drift Events",
            "",
            "| Turn | Tool | Kind | Fields |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ev in audit.drift_events:
            raw_fields = ev.get("fields")
            f_txt = ", ".join(str(x) for x in raw_fields) if isinstance(raw_fields, list) else "-"
            lines.append(f"| {ev['turn']} | `{ev['tool']}` | `{ev['kind']}` | {f_txt} |")
        lines.append("")
    if audit.errors:
        lines.append("## Errors")
        lines.append("")
        for err in audit.errors:
            lines.append(f"- {err}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
