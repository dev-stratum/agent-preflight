"""Compare two agent-preflight JSON scan reports to isolate regressions and fixes."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ReportDiffResult:
    """Delta between baseline (old) and candidate (new) JSON scan reports."""

    new_findings: list[dict[str, object]] = field(default_factory=list)
    resolved_findings: list[dict[str, object]] = field(default_factory=list)
    persistent_count: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "new_count": len(self.new_findings),
            "resolved_count": len(self.resolved_findings),
            "persistent_count": self.persistent_count,
            "new_findings": self.new_findings,
            "resolved_findings": self.resolved_findings,
        }


def _fp_key(entry: dict[str, object]) -> str:
    fp = str(entry.get("fingerprint", "") or "").strip()
    if fp:
        return fp
    return f"{entry.get('rule_id', '')}|{entry.get('file_path', '')}|{entry.get('snippet', '')}"


def diff_scan_reports(old_doc: dict[str, object], new_doc: dict[str, object]) -> ReportDiffResult:
    """Compute new, resolved, and persistent findings between two JSON report dicts."""
    raw_old = old_doc.get("findings")
    raw_new = new_doc.get("findings")
    old_map: dict[str, dict[str, object]] = {}
    new_map: dict[str, dict[str, object]] = {}
    if isinstance(raw_old, list):
        for item in raw_old:
            if isinstance(item, dict):
                old_map[_fp_key(item)] = item
    if isinstance(raw_new, list):
        for item in raw_new:
            if isinstance(item, dict):
                new_map[_fp_key(item)] = item

    new_keys = sorted(set(new_map.keys()) - set(old_map.keys()))
    res_keys = sorted(set(old_map.keys()) - set(new_map.keys()))
    pers_count = len(set(old_map.keys()) & set(new_map.keys()))
    return ReportDiffResult(
        new_findings=[new_map[k] for k in new_keys],
        resolved_findings=[old_map[k] for k in res_keys],
        persistent_count=pers_count,
    )


def format_report_diff_markdown(delta: ReportDiffResult) -> str:
    """Format a scan-report diff as concise Markdown."""
    lines = [
        "# Scan Report Diff (agent-preflight)",
        "",
        f"- New findings: **{len(delta.new_findings)}**",
        f"- Resolved findings: **{len(delta.resolved_findings)}**",
        f"- Persistent findings: **{delta.persistent_count}**",
        "",
    ]
    if delta.new_findings:
        lines.extend([
            "## New Regressions",
            "",
            "| Severity | Rule | Location | Message |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in delta.new_findings:
            msg = str(item.get("message", "")).replace("|", "\\|")
            lines.append(f"| `{item.get('severity', '')}` | `{item.get('rule_id', '')}` | `{item.get('file_path', '')}:{item.get('line', 1)}` | {msg} |")
        lines.append("")
    if delta.resolved_findings:
        lines.append("## Resolved")
        lines.append("")
        for item in delta.resolved_findings:
            lines.append(f"- `{item.get('rule_id', '')}` at `{item.get('file_path', '')}:{item.get('line', 1)}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
