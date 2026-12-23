"""Self-contained, zero-CDN, zero-script offline HTML audit report with OWASP ASI & Attack Chains."""

from __future__ import annotations

import html
from pathlib import Path

from agent_preflight.attack_chains import AttackChain
from agent_preflight.inventory import InventoryReport
from agent_preflight.models import TOOL_VERSION, ScanReport
from agent_preflight.owasp_asi import AsiPosture, map_rule_to_asi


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
    chains: list[AttackChain] | None = None,
    posture: AsiPosture | None = None,
    repo_root: Path | None = None,
) -> str:
    """Render a strictly escaped, offline HTML5 report with inline CSS only."""
    earliest_txt = "None"
    if inventory is not None and inventory.earliest_breakage is not None:
        eb = inventory.earliest_breakage
        target = eb.get("model_id") or eb.get("endpoint")
        earliest_txt = f"{target} ({eb['sunset_date']}, {eb['days_remaining']}d)"

    score_kpi = ""
    if posture is not None:
        score_kpi = (
            f"<div class='kpi'><div class='label'>OWASP ASI Score</div>"
            f"<div class='value'>{posture.score}/100 ({_esc(posture.grade)})</div></div>"
        )

    chains_section = ""
    if chains:
        cards: list[str] = []
        for ch in chains:
            asi_badges = " ".join(f"<span class='badge asi'>{_esc(a)}</span>" for a in ch.owasp_asi)
            steps_html = "".join(
                f"<li><strong>{_esc(st.stage)}</strong> &mdash; <code>{_esc(st.rule_id)}</code> "
                f"at <code>{_esc(st.location)}</code>: {_esc(st.summary)}</li>"
                for st in ch.steps
            )
            cards.append(
                f"<div class='chain-card'>"
                f"<div class='chain-head'><span class='badge sev-error'>{_esc(ch.severity.upper())}</span> "
                f"<strong>{_esc(ch.chain_id)}: {_esc(ch.title)}</strong> {asi_badges}</div>"
                f"<p class='chain-why'>{_esc(ch.rationale)}</p>"
                f"<ol class='chain-steps'>{steps_html}</ol>"
                f"<div class='rem'><strong>Fix:</strong> {_esc(ch.remediation)}</div></div>"
            )
        chains_section = f"<section><h2>Synthesized Attack Chains ({len(chains)})</h2>{''.join(cards)}</section>"

    asi_section = ""
    if posture is not None:
        a_rows: list[str] = []
        for row in posture.categories:
            r_txt = ", ".join(row.rules_hit) if row.rules_hit else "-"
            a_rows.append(
                "<tr>"
                f"<td><code>{_esc(row.asi_id)}</code></td>"
                f"<td>{_esc(row.title)}</td>"
                f"<td><span class='badge asi-{_esc(row.status)}'>{_esc(row.status.upper())}</span></td>"
                f"<td>{row.error_count}</td><td>{row.warning_count}</td><td>{row.note_count}</td>"
                f"<td><code>{_esc(r_txt)}</code></td></tr>"
            )
        asi_section = (
            "<section><h2>OWASP Agentic Top 10 (2026) Scorecard</h2>"
            "<table><thead><tr><th>ID</th><th>Category</th><th>Status</th>"
            "<th>Err</th><th>Warn</th><th>Note</th><th>Rules Hit</th></tr></thead>"
            f"<tbody>{''.join(a_rows)}</tbody></table></section>"
        )

    finding_rows: list[str] = []
    for item in report.findings:
        rel_p = _rel_display(item.file_path, repo_root)
        sev_cls = f"sev-{item.severity.value}"
        asi_tags = " ".join(f"<span class='badge asi'>{_esc(a)}</span>" for a in map_rule_to_asi(item.rule_id))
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
            f"<td><code>{_esc(item.rule_id)}</code><div>{asi_tags}</div></td>"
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
        for model_row in inventory.models:
            days_val = str(model_row.days_remaining) if model_row.days_remaining is not None else "-"
            m_rows.append(
                "<tr>"
                f"<td><code>{_esc(model_row.model_id)}</code></td>"
                f"<td>{_esc(model_row.provider)}</td>"
                f"<td><span class='badge status-{_esc(model_row.status)}'>{_esc(model_row.status)}</span></td>"
                f"<td>{_esc(model_row.sunset_date or '-')}</td>"
                f"<td>{_esc(days_val)}</td>"
                f"<td><code>{_esc(model_row.replacement or '-')}</code></td>"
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
        "body{font-family:system-ui,-apple-system,sans-serif;margin:2rem auto;max-width:1140px;"
        "padding:0 1rem;color:#111827;background:#f9fafb;line-height:1.45}\n"
        "h1{margin:0 0 .25rem}h2{margin:2rem 0 .75rem;font-size:1.15rem}\n"
        ".sub{color:#4b5563;margin:0 0 1.5rem;font-size:.95rem}\n"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.75rem;margin-bottom:1.5rem}\n"
        ".kpi{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:.9rem 1rem}\n"
        ".kpi .label{font-size:.76rem;color:#6b7280;text-transform:uppercase;letter-spacing:.04em}\n"
        ".kpi .value{font-size:1.35rem;font-weight:700;margin-top:.2rem}\n"
        ".chain-card{background:#fff;border:1px solid #fecaca;border-left:4px solid #dc2626;border-radius:8px;padding:.9rem 1.1rem;margin-bottom:.75rem}\n"
        ".chain-head{margin-bottom:.35rem}.chain-why{margin:.2rem 0 .5rem;color:#374151;font-size:.9rem}\n"
        ".chain-steps{margin:.25rem 0 .5rem;padding-left:1.3rem;font-size:.88rem}\n"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden}\n"
        "th,td{padding:.6rem .75rem;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;font-size:.9rem}\n"
        "th{background:#f3f4f6;font-size:.78rem;text-transform:uppercase;color:#374151}\n"
        "code{font-family:ui-monospace,Consolas,monospace;font-size:.83em;background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}\n"
        ".badge{display:inline-block;padding:.12rem .42rem;border-radius:999px;font-size:.72rem;font-weight:600;margin:.1rem .1rem 0 0}\n"
        ".reach{font-size:.72rem;color:#6b7280;margin-top:.25rem}\n"
        ".sev-error,.status-shutdown,.asi-fail{background:#fee2e2;color:#991b1b}\n"
        ".sev-warning,.status-imminent,.asi-warn{background:#fef3c7;color:#92400e}\n"
        ".sev-note,.status-deprecated,.asi{background:#e0e7ff;color:#3730a3}\n"
        ".status-active,.asi-pass{background:#dcfce7;color:#166534}\n"
        ".flow,.rem{margin-top:.3rem;font-size:.83rem;color:#374151}\n"
        ".empty{background:#dcfce7;color:#166534;padding:1rem;border-radius:8px;font-weight:600}\n"
        "</style></head><body>\n"
        f"<h1>agent-preflight</h1><p class='sub'>Offline Audit Report &middot; v{_esc(TOOL_VERSION)}</p>\n"
        "<div class='kpis'>"
        f"<div class='kpi'><div class='label'>Files Scanned</div><div class='value'>{report.files_scanned}</div></div>"
        f"<div class='kpi'><div class='label'>Errors</div><div class='value'>{report.error_count}</div></div>"
        f"<div class='kpi'><div class='label'>Warnings</div><div class='value'>{report.warning_count}</div></div>"
        f"{score_kpi}"
        f"<div class='kpi'><div class='label'>Earliest Retirement</div><div class='value' style='font-size:.95rem'>{_esc(earliest_txt)}</div></div>"
        "</div>\n"
        f"{chains_section}\n"
        f"{asi_section}\n"
        f"<section><h2>Findings ({report.total_count})</h2>{findings_section}</section>\n"
        f"{bom_section}\n"
        "</body></html>\n"
    )
