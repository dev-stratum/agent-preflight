"""Self-contained, zero-CDN, zero-script offline HTML audit report generator."""

from __future__ import annotations

import html
from pathlib import Path

from agent_preflight.inventory import InventoryReport
from agent_preflight.models import TOOL_VERSION, ScanReport


def _esc(raw_val: object) -> str:
    return html.escape(str(raw_val), quote=True)


def _rel_display(file_label: str, repo_root: Path | None) -> str:
    if repo_root is not None:
        try:
            return Path(file_label).resolve().relative_to(repo_root.resolve()).as_posix()
        except (ValueError, OSError):
            pass
    return file_label.replace("\\", "/")


def render_html_report(
    report: ScanReport,
    *,
    inventory: InventoryReport | None = None,
    repo_root: Path | None = None,
) -> str:
    """Render a strictly escaped, offline HTML5 report with inline CSS only."""
    earliest_txt = "None"
    if inventory is not None and inventory.earliest_breakage is not None:
        eb = inventory.earliest_breakage
        target = eb.get("model_id") or eb.get("endpoint")
        earliest_txt = f"{target} ({eb['sunset_date']}, {eb['days_remaining']}d)"

    finding_rows: list[str] = []
    for item in report.findings:
        rel_p = _rel_display(item.file_path, repo_root)
        sev_cls = f"sev-{item.severity.value}"
        flow_html = ""
        if item.taint_hops:
            steps = " &rarr; ".join(
                f"<code>{_esc(Path(h.file_path).name)}:{h.line}({_esc(h.symbol)})</code>"
                for h in item.taint_hops
            )
            flow_html = f"<div class='flow'><strong>Flow:</strong> {steps}</div>"
        verify_html = (
            f"<div class='rem'><strong>Verify:</strong> <code>{_esc(item.verify_command)}</code></div>"
            if item.verify_command
            else ""
        )
        uncert_html = (
            f"<div class='rem'><strong>Uncertainty:</strong> {_esc(item.uncertainty)}</div>"
            if item.uncertainty
            else ""
        )
        finding_rows.append(
            "<tr>"
            f"<td><span class='badge {sev_cls}'>{_esc(item.severity.value.upper())}</span>"
            f"<div class='reach'>{_esc(item.resolved_reachability)}</div></td>"
            f"<td><code>{_esc(item.rule_id)}</code></td>"
            f"<td><code>{_esc(rel_p)}:{item.line}</code></td>"
            f"<td>{_esc(item.message)}{flow_html}"
            f"<div class='rem'><strong>Fix:</strong> {_esc(item.remediation)}</div>"
            f"{verify_html}{uncert_html}</td>"
            "</tr>"
        )

    findings_section = (
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Evidence &amp; Remediation</th></tr></thead>"
        f"<tbody>{''.join(finding_rows)}</tbody></table>"
        if finding_rows
        else "<p class='empty'>0 findings detected.</p>"
    )

    bom_section = ""
    if inventory is not None and inventory.models:
        m_rows: list[str] = []
        for row in inventory.models:
            days_val = str(row.days_remaining) if row.days_remaining is not None else "-"
            m_rows.append(
                "<tr>"
                f"<td><code>{_esc(row.model_id)}</code></td>"
                f"<td>{_esc(row.provider)}</td>"
                f"<td><span class='badge status-{_esc(row.status)}'>{_esc(row.status)}</span></td>"
                f"<td>{_esc(row.sunset_date or '-')}</td>"
                f"<td>{_esc(days_val)}</td>"
                f"<td><code>{_esc(row.replacement or '-')}</code></td>"
                "</tr>"
            )
        bom_section = (
            "<section><h2>AI-BOM Models &amp; Retirement Schedule</h2>"
            "<table><thead><tr><th>Model</th><th>Provider</th><th>Status</th>"
            "<th>Sunset</th><th>Days</th><th>Replacement</th></tr></thead>"
            f"<tbody>{''.join(m_rows)}</tbody></table></section>"
        )

    return (
        "<!DOCTYPE html>\n<html lang='en'><head><meta charset='utf-8'>\n"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>\n"
        f"<title>agent-preflight v{_esc(TOOL_VERSION)} Audit Report</title>\n"
        "<style>\n"
        "body{font-family:system-ui,-apple-system,sans-serif;margin:2rem auto;max-width:1120px;"
        "padding:0 1rem;color:#111827;background:#f9fafb;line-height:1.45}\n"
        "h1{margin:0 0 .25rem}h2{margin:2rem 0 .75rem;font-size:1.15rem}\n"
        ".sub{color:#4b5563;margin:0 0 1.5rem;font-size:.95rem}\n"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.75rem;margin-bottom:1.5rem}\n"
        ".kpi{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:.9rem 1rem}\n"
        ".kpi .label{font-size:.78rem;color:#6b7280;text-transform:uppercase;letter-spacing:.04em}\n"
        ".kpi .value{font-size:1.4rem;font-weight:700;margin-top:.2rem}\n"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden}\n"
        "th,td{padding:.6rem .75rem;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;font-size:.9rem}\n"
        "th{background:#f3f4f6;font-size:.8rem;text-transform:uppercase;color:#374151}\n"
        "code{font-family:ui-monospace,Consolas,monospace;font-size:.84em;background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}\n"
        ".badge{display:inline-block;padding:.12rem .45rem;border-radius:999px;font-size:.75rem;font-weight:600}\n"
        ".reach{font-size:.72rem;color:#6b7280;margin-top:.25rem}\n"
        ".sev-error,.status-shutdown{background:#fee2e2;color:#991b1b}\n"
        ".sev-warning,.status-imminent{background:#fef3c7;color:#92400e}\n"
        ".sev-note,.status-deprecated{background:#e0e7ff;color:#3730a3}\n"
        ".status-active{background:#dcfce7;color:#166534}\n"
        ".flow,.rem{margin-top:.3rem;font-size:.83rem;color:#374151}\n"
        ".empty{background:#dcfce7;color:#166534;padding:1rem;border-radius:8px;font-weight:600}\n"
        "</style></head><body>\n"
        f"<h1>agent-preflight</h1><p class='sub'>Offline Audit Report &middot; v{_esc(TOOL_VERSION)}</p>\n"
        "<div class='kpis'>"
        f"<div class='kpi'><div class='label'>Files Scanned</div><div class='value'>{report.files_scanned}</div></div>"
        f"<div class='kpi'><div class='label'>Errors</div><div class='value'>{report.error_count}</div></div>"
        f"<div class='kpi'><div class='label'>Warnings</div><div class='value'>{report.warning_count}</div></div>"
        f"<div class='kpi'><div class='label'>Notes</div><div class='value'>{report.note_count}</div></div>"
        f"<div class='kpi'><div class='label'>Earliest Retirement</div><div class='value' style='font-size:.95rem'>{_esc(earliest_txt)}</div></div>"
        "</div>\n"
        f"<section><h2>Findings ({report.total_count})</h2>{findings_section}</section>\n"
        f"{bom_section}\n"
        "</body></html>\n"
    )
