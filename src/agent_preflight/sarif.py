"""SARIF 2.1.0, live openai/codex-security CSV/JSON exporters, schema validators, and PR markdown."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from pathlib import Path

from agent_preflight.models import TOOL_VERSION, Finding, ScanReport, Severity
from agent_preflight.rules import RULES

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
CODEX_FINDINGS_SCHEMA_URL = "https://openai.com/codex-security/schemas/findings.schema.json"

CODEX_CSV_HEADERS: tuple[str, ...] = (
    "occurrence_id",
    "finding_id",
    "title",
    "summary",
    "severity",
    "confidence",
    "status",
    "close_reason",
    "note",
    "remediation",
    "path",
    "start_line",
    "end_line",
)

_SCAN_ID_RE = re.compile(r"^cs_[a-f0-9]{24}$")
_FINDING_ID_RE = re.compile(r"^csf_[a-f0-9]{24}$")
_OCCURRENCE_ID_RE = re.compile(r"^occ_[a-f0-9]{24}$")
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
_FINGERPRINT_RE = re.compile(r"^codex-security/v1:sha256:[a-f0-9]{64}$")
_ALLOWED_CODEX_SEVERITY: frozenset[str] = frozenset({"critical", "high", "medium", "low", "informational"})
_ALLOWED_CODEX_CONFIDENCE: frozenset[str] = frozenset({"high", "medium", "low"})
_ALLOWED_CODEX_STATUS: frozenset[str] = frozenset({"open", "closed", "resolved", "dismissed"})
_CRITICAL_CWES: frozenset[str] = frozenset({"CWE-78", "CWE-94", "CWE-89", "CWE-798", "CWE-77"})


def _normalize_rel_path(file_label: str, repo_root: Path | None) -> str:
    candidate = Path(file_label)
    if repo_root is not None:
        try:
            return candidate.resolve().relative_to(repo_root.resolve()).as_posix()
        except (ValueError, OSError):
            pass
    return file_label.replace("\\", "/")


def _sha256_hex(material: str) -> str:
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _finding_fingerprint(item: Finding, rel_path: str) -> str:
    if item.fingerprint:
        return item.fingerprint
    return _sha256_hex(f"{item.rule_id}|{rel_path}|{item.snippet.strip()}")


def _codex_anchor(item: Finding, rel_path: str) -> str:
    path_slug = re.sub(r"[^a-z0-9._/-]+", "-", rel_path.lower()).strip("-./") or "file"
    evidence_hash = _sha256_hex(item.snippet.strip())[:12]
    raw_anchor = f"{item.rule_id.lower()}/{path_slug}/{evidence_hash}"
    clean_anchor = re.sub(r"[^a-z0-9._/-]+", "-", raw_anchor).strip("-./")
    return clean_anchor or item.rule_id.lower()


def _codex_ids(item: Finding, rel_path: str) -> tuple[str, str, str, str]:
    rule_slug = f"agent-preflight/{item.rule_id.lower()}"
    anchor = _codex_anchor(item, rel_path)
    # Line numbers are excluded from primary identity so moving unchanged lines preserves findingId & fingerprint.
    fp_hex = _sha256_hex(f"{rule_slug}|{rel_path}|{anchor}")
    finding_hex = _sha256_hex(f"finding|{rule_slug}|{rel_path}|{anchor}")[:24]
    occ_hex = _sha256_hex(f"occ|{rule_slug}|{rel_path}|{item.line}|{item.column}|{fp_hex}")[:24]
    return (f"csf_{finding_hex}", f"occ_{occ_hex}", anchor, f"codex-security/v1:sha256:{fp_hex}")


def _codex_severity(item: Finding) -> str:
    if item.severity == Severity.ERROR:
        if item.cwe_id in _CRITICAL_CWES:
            return "critical"
        return "high"
    if item.severity == Severity.WARNING:
        return "medium"
    return "low"


def _codex_confidence(item: Finding) -> tuple[str, str]:
    level = item.confidence.strip().lower()
    if level not in _ALLOWED_CODEX_CONFIDENCE:
        level = "medium"
    if item.taint_hops:
        rationale = f"Verified {len(item.taint_hops)}-hop taint flow from source to sink."
    elif level == "high":
        rationale = "Deterministic AST, token, or structured-config rule match."
    else:
        rationale = "Static heuristic match; confirm runtime reachability."
    return (level, rationale)


def _sarif_level(sev: Severity) -> str:
    if sev == Severity.ERROR:
        return "error"
    if sev == Severity.WARNING:
        return "warning"
    return "note"


def _security_severity(item: Finding) -> str:
    if item.severity == Severity.ERROR:
        return "9.0" if item.cwe_id in _CRITICAL_CWES else "7.5"
    if item.severity == Severity.WARNING:
        return "5.5"
    return "2.5"


def build_sarif_report(report: ScanReport, repo_root: Path | None = None) -> dict[str, object]:
    """Build a SARIF 2.1.0 report dictionary including multi-file codeFlows."""
    rules_out: list[dict[str, object]] = []
    for meta in sorted(RULES.values(), key=lambda r: r.rule_id):
        tags = ["ai", "agent-preflight", meta.category.value]
        if meta.cwe_id:
            tags.append(f"external/cwe/{meta.cwe_id.lower()}")
        rules_out.append({
            "id": meta.rule_id,
            "name": meta.name,
            "shortDescription": {"text": meta.short_description},
            "helpUri": meta.help_uri,
            "defaultConfiguration": {"level": _sarif_level(meta.default_severity)},
            "properties": {
                "tags": tags,
                "precision": meta.confidence,
                "security-severity": "7.5" if meta.default_severity == Severity.ERROR else (
                    "5.5" if meta.default_severity == Severity.WARNING else "2.5"
                ),
            },
        })

    results_out: list[dict[str, object]] = []
    for item in report.findings:
        rel_path = _normalize_rel_path(item.file_path, repo_root)
        fp = _finding_fingerprint(item, rel_path)
        res_obj: dict[str, object] = {
            "ruleId": item.rule_id,
            "level": _sarif_level(item.severity),
            "message": {"text": item.message + (f" Remediation: {item.remediation}" if item.remediation else "")},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": rel_path, "uriBaseId": "%SRCROOT%"},
                        "region": {
                            "startLine": item.line,
                            "startColumn": max(1, item.column),
                            "endLine": item.resolved_end_line,
                        },
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {
                "security-severity": _security_severity(item),
                "confidence": item.confidence,
                "cwe": item.cwe_id or "",
            },
        }
        if item.taint_hops:
            thread_locs: list[dict[str, object]] = []
            for hop in item.taint_hops:
                hop_rel = _normalize_rel_path(hop.file_path, repo_root)
                thread_locs.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": hop_rel, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": max(1, hop.line), "startColumn": 1},
                        },
                        "message": {"text": f"{hop.role}: {hop.symbol}"},
                    }
                })
            res_obj["codeFlows"] = [{"threadFlows": [{"locations": thread_locs}]}]
        results_out.append(res_obj)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-preflight",
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/dev-stratum/agent-preflight",
                        "rules": rules_out,
                    }
                },
                "results": results_out,
            }
        ],
    }


def sarif_to_json(sarif_doc: dict[str, object]) -> str:
    """Serialize a SARIF document with stable indentation."""
    return json.dumps(sarif_doc, indent=2, sort_keys=False) + "\n"


def build_codex_findings_json(report: ScanReport, repo_root: Path | None = None) -> dict[str, object]:
    """Build a JSON payload conforming to openai/codex-security findings.schema.json v1.0."""
    items: list[dict[str, object]] = []
    primary_fps: list[str] = []
    for item in report.findings:
        rel_path = _normalize_rel_path(item.file_path, repo_root)
        csf_id, occ_id, anchor, primary_fp = _codex_ids(item, rel_path)
        primary_fps.append(primary_fp)
        meta = RULES.get(item.rule_id)
        title = meta.short_description if meta is not None else item.rule_id
        conf_level, conf_rationale = _codex_confidence(item)
        cwe_list: list[str] = [item.cwe_id] if item.cwe_id else []
        items.append({
            "findingId": csf_id,
            "occurrenceId": occ_id,
            "ruleId": f"agent-preflight/{item.rule_id.lower()}",
            "identity": {"anchor": anchor},
            "title": title,
            "summary": item.message,
            "severity": {"level": _codex_severity(item)},
            "confidence": {"level": conf_level, "rationale": conf_rationale},
            "taxonomy": {"category": item.category.value, "cwe": cwe_list},
            "fingerprints": {"algorithm": "codex-security/v1", "primary": primary_fp},
            "locations": [
                {
                    "path": rel_path,
                    "startLine": max(1, item.line),
                    "endLine": max(1, item.resolved_end_line),
                }
            ],
            "remediation": item.remediation or "Review flagged call and apply the safe API or sanitizer.",
        })
    scan_hex = _sha256_hex("|".join(sorted(primary_fps)) if primary_fps else "empty-scan")[:24]
    return {
        "documentType": "codex-security.findings",
        "schemaVersion": "1.0",
        "scanId": f"cs_{scan_hex}",
        "findings": items,
    }


def validate_codex_findings_json(doc: dict[str, object]) -> list[str]:
    """Validate a Codex Security findings JSON dictionary against v1.0 schema constraints."""
    errs: list[str] = []
    if doc.get("documentType") != "codex-security.findings":
        errs.append("documentType must equal 'codex-security.findings'")
    if doc.get("schemaVersion") != "1.0":
        errs.append("schemaVersion must equal '1.0'")
    scan_id = doc.get("scanId")
    if scan_id is not None and (not isinstance(scan_id, str) or not _SCAN_ID_RE.match(scan_id)):
        errs.append(f"scanId invalid: {scan_id!r}")
    findings_raw = doc.get("findings")
    if not isinstance(findings_raw, list):
        errs.append("findings must be a list")
        return errs
    for idx, entry in enumerate(findings_raw):
        if not isinstance(entry, dict):
            errs.append(f"findings[{idx}] must be an object")
            continue
        fid = entry.get("findingId")
        if not isinstance(fid, str) or not _FINDING_ID_RE.match(fid):
            errs.append(f"findings[{idx}].findingId invalid: {fid!r}")
        oid = entry.get("occurrenceId")
        if not isinstance(oid, str) or not _OCCURRENCE_ID_RE.match(oid):
            errs.append(f"findings[{idx}].occurrenceId invalid: {oid!r}")
        rid = entry.get("ruleId")
        if not isinstance(rid, str) or not _RULE_ID_RE.match(rid):
            errs.append(f"findings[{idx}].ruleId invalid: {rid!r}")
        ident = entry.get("identity")
        if (
            not isinstance(ident, dict)
            or not isinstance(ident.get("anchor"), str)
            or not _RULE_ID_RE.match(ident["anchor"])
        ):
            errs.append(f"findings[{idx}].identity.anchor invalid")
        for req_str in ("title", "summary", "remediation"):
            val = entry.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errs.append(f"findings[{idx}].{req_str} must be non-empty string")
        sev = entry.get("severity")
        if not isinstance(sev, dict) or sev.get("level") not in _ALLOWED_CODEX_SEVERITY:
            errs.append(f"findings[{idx}].severity.level invalid")
        conf = entry.get("confidence")
        if (
            not isinstance(conf, dict)
            or conf.get("level") not in _ALLOWED_CODEX_CONFIDENCE
            or not isinstance(conf.get("rationale"), str)
        ):
            errs.append(f"findings[{idx}].confidence invalid")
        tax = entry.get("taxonomy")
        if not isinstance(tax, dict) or not isinstance(tax.get("category"), str) or not isinstance(tax.get("cwe"), list):
            errs.append(f"findings[{idx}].taxonomy invalid")
        fp = entry.get("fingerprints")
        if (
            not isinstance(fp, dict)
            or fp.get("algorithm") != "codex-security/v1"
            or not isinstance(fp.get("primary"), str)
            or not _FINGERPRINT_RE.match(fp["primary"])
        ):
            errs.append(f"findings[{idx}].fingerprints invalid")
        locs = entry.get("locations")
        if not isinstance(locs, list) or not locs:
            errs.append(f"findings[{idx}].locations must be non-empty list")
        else:
            for l_idx, loc in enumerate(locs):
                if (
                    not isinstance(loc, dict)
                    or not isinstance(loc.get("path"), str)
                    or not loc["path"].strip()
                    or not isinstance(loc.get("startLine"), int)
                    or not isinstance(loc.get("endLine"), int)
                    or loc["startLine"] < 1
                    or loc["endLine"] < loc["startLine"]
                ):
                    errs.append(f"findings[{idx}].locations[{l_idx}] invalid")
    return errs


def build_codex_csv(report: ScanReport, repo_root: Path | None = None) -> str:
    """Build live openai/codex-security 13-column Cloud CSV output."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CODEX_CSV_HEADERS)
    for item in report.findings:
        rel_path = _normalize_rel_path(item.file_path, repo_root)
        csf_id, occ_id, _anchor, _fp = _codex_ids(item, rel_path)
        meta = RULES.get(item.rule_id)
        title = meta.short_description if meta is not None else item.rule_id
        conf_level, _ = _codex_confidence(item)
        note_parts = [f"rule={item.rule_id}"]
        if item.cwe_id:
            note_parts.append(f"cwe={item.cwe_id}")
        writer.writerow([
            occ_id,
            csf_id,
            title,
            item.message,
            _codex_severity(item),
            conf_level,
            "open",
            "",
            "; ".join(note_parts),
            item.remediation or "Review flagged call and apply the safe API or sanitizer.",
            rel_path,
            str(max(1, item.line)),
            str(max(1, item.resolved_end_line)),
        ])
    return buf.getvalue()


def validate_codex_csv(csv_text: str) -> list[str]:
    """Validate CSV text against the live openai/codex-security 13-column schema."""
    errs: list[str] = []
    reader = csv.reader(io.StringIO(csv_text))
    rows = list(reader)
    if not rows:
        return ["CSV output is empty"]
    if tuple(rows[0]) != CODEX_CSV_HEADERS:
        errs.append(f"CSV headers mismatch: got {tuple(rows[0])!r}, expected {CODEX_CSV_HEADERS!r}")
        return errs
    for row_idx, row in enumerate(rows[1:], start=2):
        if len(row) != len(CODEX_CSV_HEADERS):
            errs.append(f"row {row_idx} has {len(row)} columns (expected {len(CODEX_CSV_HEADERS)})")
            continue
        occ_id, csf_id, title, summary, sev, conf, status, _close, _note, _rem, rel_p, s_line, e_line = row
        if not _OCCURRENCE_ID_RE.match(occ_id):
            errs.append(f"row {row_idx} invalid occurrence_id: {occ_id!r}")
        if not _FINDING_ID_RE.match(csf_id):
            errs.append(f"row {row_idx} invalid finding_id: {csf_id!r}")
        if not title.strip() or not summary.strip() or not rel_p.strip():
            errs.append(f"row {row_idx} has blank required text field")
        if sev not in _ALLOWED_CODEX_SEVERITY:
            errs.append(f"row {row_idx} invalid severity: {sev!r}")
        if conf not in _ALLOWED_CODEX_CONFIDENCE:
            errs.append(f"row {row_idx} invalid confidence: {conf!r}")
        if status not in _ALLOWED_CODEX_STATUS:
            errs.append(f"row {row_idx} invalid status: {status!r}")
        try:
            start_int = int(s_line)
            end_int = int(e_line)
            if start_int < 1 or end_int < start_int:
                errs.append(f"row {row_idx} invalid line range: {s_line}..{e_line}")
        except ValueError:
            errs.append(f"row {row_idx} non-integer line range: {s_line!r}..{e_line!r}")
    return errs


def _escape_gha_data(raw_val: str) -> str:
    return raw_val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gha_prop(raw_val: str) -> str:
    return _escape_gha_data(raw_val).replace(":", "%3A").replace(",", "%2C")


def format_github_annotations(report: ScanReport, repo_root: Path | None = None) -> str:
    """Format findings as escaped GitHub Actions workflow commands."""
    out_lines: list[str] = []
    for item in report.findings:
        level = "error" if item.severity == Severity.ERROR else (
            "warning" if item.severity == Severity.WARNING else "notice"
        )
        rel_path = _normalize_rel_path(item.file_path, repo_root)
        title = _escape_gha_prop(f"{item.rule_id} ({item.category.value})")
        msg = _escape_gha_data(item.message)
        out_lines.append(
            f"::{level} file={_escape_gha_prop(rel_path)},line={item.line},"
            f"endLine={item.resolved_end_line},col={max(1, item.column)},title={title}::{msg}"
        )
    return ("\n".join(out_lines) + "\n") if out_lines else ""


def format_markdown_pr(report: ScanReport, repo_root: Path | None = None) -> str:
    """Format a compact PR summary comment table in Markdown."""
    if not report.findings:
        return (
            "### agent-preflight\n\n"
            f"Scanned **{report.files_scanned}** file(s) — **0 findings**.\n"
        )
    lines = [
        "### agent-preflight",
        "",
        (
            f"Scanned **{report.files_scanned}** file(s): "
            f"**{report.error_count}** error(s), "
            f"**{report.warning_count}** warning(s), "
            f"**{report.note_count}** note(s)."
        ),
        "",
        "| Severity | Rule | Location | Summary |",
        "| :--- | :--- | :--- | :--- |",
    ]
    cap = 25
    for item in report.findings[:cap]:
        rel_path = _normalize_rel_path(item.file_path, repo_root)
        clean_msg = item.message.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{item.severity.value}` | `{item.rule_id}` | `{rel_path}:{item.line}` | {clean_msg} |")
    remaining = len(report.findings) - cap
    if remaining > 0:
        lines.append("")
        lines.append(f"_...and {remaining} additional finding(s)._")
    return "\n".join(lines) + "\n"
