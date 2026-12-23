"""Command-line entry point (scan, posture, inventory, audit-mcp, lock, verify-lock, diff-reports, doctor)."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Sequence

from agent_preflight.agent_lock import (
    DEFAULT_LOCKFILE_NAME,
    build_lockfile,
    check_deleted_deny_rules,
    verify_lockfile,
)
from agent_preflight.attack_chains import correlate_attack_chains, format_attack_chains_markdown
from agent_preflight.codemod import run_codemods
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.extra_lang_scanner import is_extra_lang_target, scan_extra_language_source
from agent_preflight.html_report import render_html_report
from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.inventory import InventoryReport, build_inventory, format_inventory_markdown
from agent_preflight.manifest_scanner import is_manifest_target, scan_manifest_source
from agent_preflight.mcp_audit import audit_mcp_snapshots, format_mcp_audit_markdown
from agent_preflight.models import TOOL_VERSION, Category, Finding, ScanReport, Severity
from agent_preflight.owasp_asi import AsiPosture, compute_asi_posture, format_asi_markdown, map_rule_to_asi
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.report_diff import diff_scan_reports, format_report_diff_markdown
from agent_preflight.rules import (
    MODEL_RETIREMENTS,
    RULES,
    has_unicode_tag_smuggling,
    resolve_retirement_status,
)
from agent_preflight.sarif import (
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    format_github_annotations,
    format_markdown_pr,
    sarif_to_json,
    validate_codex_csv,
    validate_codex_findings_json,
)
from agent_preflight.stream_gate import McpPolicyError, McpToolFirewall

_PY_EXTS: frozenset[str] = frozenset({".py"})
_JS_EXTS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".mjs", ".cjs"})
_GO_EXTS: frozenset[str] = frozenset({".go"})
_RS_EXTS: frozenset[str] = frozenset({".rs"})
_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "node_modules", ".venv", "venv", "dist", "build", "target",
})
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_SUBCOMMANDS: frozenset[str] = frozenset({
    "scan", "posture", "inventory", "audit-mcp", "lock", "verify-lock", "diff-reports", "doctor",
})


def _find_project_config(start_dir: Path) -> Path | None:
    cur = start_dir.resolve()
    while True:
        candidate = cur / ".preflight.json"
        if candidate.is_file():
            return candidate
        if (cur / ".git").exists():
            return None
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def _load_project_config(start_dir: Path) -> tuple[dict[str, object], Path | None]:
    cfg_file = _find_project_config(start_dir)
    if cfg_file is None:
        return ({}, None)
    try:
        loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ({}, cfg_file.parent)
    return (loaded if isinstance(loaded, dict) else {}, cfg_file.parent)


def _load_ignore_patterns(base_dir: Path) -> list[str]:
    patterns: list[str] = []
    for fname in (".gitignore", ".preflightignore"):
        ig_file = base_dir / fname
        if not ig_file.is_file():
            continue
        try:
            raw_lines = ig_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line_txt in raw_lines:
            cleaned = line_txt.strip()
            if not cleaned or cleaned.startswith("#") or cleaned.startswith("!"):
                continue
            patterns.append(cleaned.replace("\\", "/"))
    return patterns


def _is_scannable_file(target_file: Path) -> bool:
    ext = target_file.suffix.lower()
    if ext in _PY_EXTS or ext in _JS_EXTS or ext in _GO_EXTS or ext in _RS_EXTS:
        return True
    if is_extra_lang_target(target_file):
        return True
    return is_manifest_target(target_file)


def _is_excluded(target_file: Path, base_dir: Path, excludes: list[str], ignore_pats: list[str]) -> bool:
    posix_full = target_file.resolve().as_posix()
    try:
        posix_rel = target_file.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        posix_rel = posix_full
    name_only = target_file.name

    for pattern in excludes:
        norm = pattern.strip().replace("\\", "/").strip("/")
        if norm and (norm in posix_rel or norm in posix_full):
            return True
    for pat in ignore_pats:
        norm_p = pat.strip("/")
        if not norm_p:
            continue
        if pat.endswith("/"):
            if norm_p in posix_rel.split("/"):
                return True
        elif "/" in norm_p:
            if fnmatch.fnmatch(posix_rel, norm_p) or fnmatch.fnmatch(posix_rel, f"*/{norm_p}"):
                return True
        else:
            if fnmatch.fnmatch(name_only, norm_p):
                return True
    return False


def _collect_targets(
    raw_paths: Sequence[str],
    base_dir: Path,
    excludes: list[str],
    ignore_pats: list[str] | None = None,
) -> list[Path]:
    ig = ignore_pats if ignore_pats is not None else []
    discovered: list[Path] = []
    seen: set[Path] = set()
    for raw_entry in raw_paths:
        entry = Path(raw_entry)
        resolved = entry.resolve() if entry.exists() else (base_dir / raw_entry).resolve()
        if not resolved.exists():
            continue
        if resolved.is_file():
            if _is_scannable_file(resolved) and not _is_excluded(resolved, base_dir, excludes, []) and resolved not in seen:
                seen.add(resolved)
                discovered.append(resolved)
            continue
        for sub_file in sorted(resolved.rglob("*")):
            if not sub_file.is_file():
                continue
            if any(part in _SKIP_DIRS or part.endswith(".egg-info") for part in sub_file.parts):
                continue
            abs_sub = sub_file.resolve()
            if _is_scannable_file(abs_sub) and not _is_excluded(abs_sub, base_dir, excludes, ig) and abs_sub not in seen:
                seen.add(abs_sub)
                discovered.append(abs_sub)
    return discovered


def _parse_unified_diff_hunks(diff_text: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    cur_file: str | None = None
    for line_txt in diff_text.splitlines():
        if line_txt.startswith("+++ b/"):
            cur_file = line_txt[6:].strip().replace("\\", "/")
            changed.setdefault(cur_file, set())
            continue
        if line_txt.startswith("+++ /dev/null"):
            cur_file = None
            continue
        if cur_file is not None:
            hit = _HUNK_HEADER_RE.match(line_txt)
            if hit:
                start_ln = int(hit.group(1))
                count = int(hit.group(2)) if hit.group(2) is not None else 1
                if count > 0:
                    changed[cur_file].update(range(start_ln, start_ln + count))
    return changed


def _git_diff_hunks(repo_root: Path, diff_ref: str | None, staged: bool) -> tuple[dict[str, set[int]] | None, str | None]:
    git_args = ["git", "diff", "-U0", "--no-color"]
    if staged:
        git_args.append("--cached")
    elif diff_ref:
        git_args.append(diff_ref)
    try:
        proc = subprocess.run(git_args, cwd=str(repo_root), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return (None, f"Failed to execute git diff: {exc}")
    if proc.returncode != 0:
        return (None, proc.stderr.strip() or f"git diff exited with {proc.returncode}")
    return (_parse_unified_diff_hunks(proc.stdout), None)


def _compute_finding_hash(item: Finding, base_dir: Path) -> str:
    try:
        rel = Path(item.file_path).resolve().relative_to(base_dir.resolve()).as_posix()
    except (ValueError, OSError):
        rel = item.file_path.replace("\\", "/")
    return hashlib.sha256(f"{item.rule_id}|{rel}|{item.snippet.strip()}".encode("utf-8")).hexdigest()


def _parse_custom_retirements(raw_cfg: object) -> dict[str, tuple[str, str, str]]:
    parsed: dict[str, tuple[str, str, str]] = {}
    if not isinstance(raw_cfg, dict):
        return parsed
    for model_id, spec in raw_cfg.items():
        if isinstance(spec, dict) and isinstance(spec.get("sunset"), str):
            parsed[str(model_id)] = (str(spec["sunset"]), str(spec.get("replacement", "supported model")), str(spec.get("note", "Custom policy retirement.")))
    return parsed


def _execute_scan(
    targets: list[Path],
    base_dir: Path,
    custom_retirements: dict[str, tuple[str, str, str]],
    *,
    disabled: set[str] | None = None,
    only_rules: set[str] | None = None,
    hunk_filter: dict[str, set[int]] | None = None,
    verify_deny_diff: str = "",
) -> ScanReport:
    dis = disabled or set()
    only = only_rules or set()
    graph = ProjectSymbolGraph.build(targets, root_dir=base_dir)
    all_findings: list[Finding] = []
    suppressed_total = 0
    errors: list[str] = []

    if verify_deny_diff:
        deny_hits, deny_err = check_deleted_deny_rules(base_dir, verify_deny_diff)
        if deny_err is not None:
            errors.append(deny_err)
        for dh in deny_hits:
            removed_raw = dh.get("removed_deny_rules")
            removed_list = [str(x) for x in removed_raw] if isinstance(removed_raw, list) else []
            all_findings.append(Finding(
                rule_id="APF307",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message=f"Protective permissions.deny rule(s) removed vs {verify_deny_diff}: {', '.join(removed_list)}.",
                file_path=str(dh.get("file", ".claude/settings.json")),
                line=1,
                snippet="permissions.deny deleted",
                remediation="Restore removed deny rules unless explicitly approved by security owners.",
                cwe_id="CWE-276",
                confidence="high",
                reachability="config",
            ))

    for tgt in targets:
        try:
            raw_src = tgt.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{tgt.as_posix()}: {exc}")
            continue
        file_label = tgt.as_posix()
        ext = tgt.suffix.lower()
        file_findings: list[Finding] = []
        file_suppressed = 0
        str_vars, num_vars, callee_sums = graph.resolve_for_file(tgt)

        if ext in _PY_EXTS:
            file_findings, file_suppressed = scan_python_source(raw_src, file_label, initial_str_vars=str_vars, initial_num_vars=num_vars, callee_summaries=callee_sums, extra_retirements=custom_retirements)
        elif ext in _JS_EXTS:
            file_findings, file_suppressed = scan_clike_source(raw_src, file_label, lang="js", initial_str_vars=str_vars, initial_num_vars=num_vars, callee_summaries=callee_sums, extra_retirements=custom_retirements)
        elif ext in _GO_EXTS:
            file_findings, file_suppressed = scan_clike_source(raw_src, file_label, lang="go", initial_str_vars=str_vars, initial_num_vars=num_vars, callee_summaries=callee_sums, extra_retirements=custom_retirements)
        elif ext in _RS_EXTS:
            file_findings, file_suppressed = scan_clike_source(raw_src, file_label, lang="rs", initial_str_vars=str_vars, initial_num_vars=num_vars, callee_summaries=callee_sums, extra_retirements=custom_retirements)
        elif is_extra_lang_target(tgt):
            file_findings = scan_extra_language_source(raw_src, file_label, extra_retirements=custom_retirements)
        elif is_manifest_target(tgt):
            file_findings = scan_manifest_source(raw_src, file_label)

        suppressed_total += file_suppressed
        for item in file_findings:
            if item.rule_id in dis or (only and item.rule_id not in only):
                continue
            if hunk_filter is not None:
                try:
                    rel_p = tgt.resolve().relative_to(base_dir.resolve()).as_posix()
                except ValueError:
                    rel_p = file_label
                changed_lines = hunk_filter.get(rel_p, set())
                if not any(ln in changed_lines for ln in range(item.line, item.resolved_end_line + 1)):
                    continue
            all_findings.append(Finding(
                rule_id=item.rule_id, severity=item.severity, category=item.category, message=item.message,
                file_path=item.file_path, line=item.line, column=item.column, end_line=item.end_line,
                snippet=item.snippet, remediation=item.remediation, cwe_id=item.cwe_id, confidence=item.confidence,
                taint_hops=item.taint_hops, fingerprint=_compute_finding_hash(item, base_dir),
                reachability=item.reachability, uncertainty=item.uncertainty,
                verify_command=item.verify_command, evidence=item.evidence,
            ))

    all_findings.sort(key=lambda f: (f.file_path, f.line, f.rule_id, f.column))
    return ScanReport(findings=all_findings, files_scanned=len(targets), suppressed_count=suppressed_total, errors=errors)


def _format_text(report: ScanReport, base_dir: Path) -> str:
    lines: list[str] = []
    for item in report.findings:
        try:
            rel = Path(item.file_path).resolve().relative_to(base_dir.resolve()).as_posix()
        except (ValueError, OSError):
            rel = item.file_path.replace("\\", "/")
        lines.append(f"{rel}:{item.line}:{item.column} [{item.severity.value.upper()}] {item.rule_id}: {item.message}")
        if item.taint_hops:
            chain = " -> ".join(f"{Path(h.file_path).name}:{h.line}({h.symbol})" for h in item.taint_hops)
            lines.append(f"  flow: {chain}")
    suffix = f", {report.truncated_count} truncated" if report.truncated_count > 0 else ""
    lines.append(
        f"Scanned {report.files_scanned} file(s): "
        f"{report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.note_count} note(s), {report.suppressed_count} suppressed{suffix}."
    )
    return "\n".join(lines) + "\n"


def _write_github_output(out_file: str, report: ScanReport, posture: AsiPosture | None = None) -> None:
    entries = [
        f"findings_count={report.total_count}",
        f"error_count={report.error_count}",
        f"warning_count={report.warning_count}",
        f"files_scanned={report.files_scanned}",
    ]
    if posture is not None:
        entries.append(f"owasp_asi_score={posture.score}")
        entries.append(f"owasp_asi_grade={posture.grade}")
    with Path(out_file).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(entries) + "\n")


def _run_posture_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight posture")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--exclude", default="")
    parser.add_argument("--fail-below", type=int, default=0)
    parser.add_argument("--no-config", action="store_true", help="Ignore .preflight.json discovery.")
    opts = parser.parse_args(raw_args)

    cwd = Path.cwd().resolve()
    cfg: dict[str, object]
    cfg_root: Path | None
    cfg, cfg_root = ({}, None) if opts.no_config else _load_project_config(cwd)
    base_dir = cfg_root if cfg_root is not None else cwd
    raw_cfg_excl = cfg.get("exclude", [])
    excludes: list[str] = [str(x) for x in raw_cfg_excl] if isinstance(raw_cfg_excl, list) else []
    if opts.exclude:
        excludes.extend([seg.strip() for seg in opts.exclude.split(",") if seg.strip()])
    custom_ret = _parse_custom_retirements(cfg.get("custom_retirements"))

    targets = _collect_targets(opts.paths, base_dir, excludes, _load_ignore_patterns(base_dir))
    report = _execute_scan(targets, base_dir, custom_ret)
    chains = correlate_attack_chains(report, repo_root=base_dir)
    posture = compute_asi_posture(report, chain_count=len(chains))

    if opts.format == "json":
        payload = posture.to_dict()
        payload["files_scanned"] = report.files_scanned
        payload["attack_chains"] = [ch.to_dict() for ch in chains]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(format_asi_markdown(posture) + "\n" + format_attack_chains_markdown(chains))
    return 1 if opts.fail_below > 0 and posture.score < opts.fail_below else 0


def _run_inventory_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight inventory")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--format", choices=("markdown", "json", "cyclonedx"), default="markdown")
    parser.add_argument("--exclude", default="")
    parser.add_argument("--reference-date", default="")
    parser.add_argument("--no-config", action="store_true", help="Ignore .preflight.json discovery.")
    opts = parser.parse_args(raw_args)

    cwd = Path.cwd().resolve()
    cfg: dict[str, object]
    cfg_root: Path | None
    cfg, cfg_root = ({}, None) if opts.no_config else _load_project_config(cwd)
    base_dir = cfg_root if cfg_root is not None else cwd
    raw_cfg_excl = cfg.get("exclude", [])
    excludes: list[str] = [str(x) for x in raw_cfg_excl] if isinstance(raw_cfg_excl, list) else []
    if opts.exclude:
        excludes.extend([seg.strip() for seg in opts.exclude.split(",") if seg.strip()])
    ignore_pats = _load_ignore_patterns(base_dir)
    custom_ret = _parse_custom_retirements(cfg.get("custom_retirements"))

    ref_date: date | None = None
    if opts.reference_date:
        try:
            ref_date = date.fromisoformat(opts.reference_date)
        except ValueError:
            print(f"agent-preflight error: invalid --reference-date '{opts.reference_date}'", file=sys.stderr)
            return 2

    targets = _collect_targets(opts.paths, base_dir, excludes, ignore_pats)
    inv = build_inventory(targets, root_dir=base_dir, extra_retirements=custom_ret, reference_date=ref_date)
    if opts.format == "cyclonedx":
        cdx = build_cyclonedx_aibom(inv, repo_root=base_dir)
        sys.stdout.write(json.dumps(cdx, indent=2) + "\n")
    elif opts.format == "json":
        sys.stdout.write(json.dumps(inv.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(format_inventory_markdown(inv))
    return 0


def _run_audit_mcp_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight audit-mcp")
    parser.add_argument("snapshots", nargs="+")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    opts = parser.parse_args(raw_args)
    audit = audit_mcp_snapshots([Path(item) for item in opts.snapshots])
    sys.stdout.write(json.dumps(audit.to_dict(), indent=2) + "\n" if opts.format == "json" else format_mcp_audit_markdown(audit))
    return 2 if audit.errors else (0 if audit.passed else 1)


def _run_lock_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight lock")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--out", default=DEFAULT_LOCKFILE_NAME)
    opts = parser.parse_args(raw_args)
    cwd = Path.cwd().resolve()
    cfg, cfg_root = _load_project_config(cwd)
    base_dir = cfg_root if cfg_root is not None else cwd
    raw_cfg_excl = cfg.get("exclude", [])
    excludes: list[str] = [str(x) for x in raw_cfg_excl] if isinstance(raw_cfg_excl, list) else []
    targets = _collect_targets(opts.paths, base_dir, excludes, _load_ignore_patterns(base_dir))
    lock_doc = build_lockfile(targets, base_dir)
    out_file = Path(opts.out) if Path(opts.out).is_absolute() else (base_dir / opts.out)
    out_file.write_bytes((json.dumps(lock_doc, indent=2) + "\n").encode("utf-8"))
    entries = lock_doc.get("entries")
    print(f"Wrote {len(entries) if isinstance(entries, dict) else 0} integrity hash(es) to {out_file.as_posix()}.")
    return 0


def _run_verify_lock_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight verify-lock")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--lockfile", default=DEFAULT_LOCKFILE_NAME)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    opts = parser.parse_args(raw_args)
    cwd = Path.cwd().resolve()
    cfg, cfg_root = _load_project_config(cwd)
    base_dir = cfg_root if cfg_root is not None else cwd
    lf = Path(opts.lockfile) if Path(opts.lockfile).is_absolute() else (base_dir / opts.lockfile)
    if not lf.is_file():
        print(f"agent-preflight error: lockfile not found: {lf.as_posix()}", file=sys.stderr)
        return 2
    try:
        loaded = json.loads(lf.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"agent-preflight error: invalid lockfile: {exc}", file=sys.stderr)
        return 2
    if not isinstance(loaded, dict):
        print("agent-preflight error: lockfile root must be a JSON object.", file=sys.stderr)
        return 2
    raw_cfg_excl = cfg.get("exclude", [])
    excludes: list[str] = [str(x) for x in raw_cfg_excl] if isinstance(raw_cfg_excl, list) else []
    targets = _collect_targets(opts.paths, base_dir, excludes, _load_ignore_patterns(base_dir))
    res = verify_lockfile(loaded, targets, base_dir)
    if opts.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(f"Lock verification: {'OK' if res.ok else 'DRIFT DETECTED'} (modified={len(res.modified)}, added={len(res.added)}, removed={len(res.removed)})\n")
        for item in res.modified:
            sys.stdout.write(f"  MODIFIED: {item}\n")
        for item in res.added:
            sys.stdout.write(f"  ADDED: {item}\n")
        for item in res.removed:
            sys.stdout.write(f"  REMOVED: {item}\n")
    return 0 if res.ok else 1


def _run_diff_reports_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight diff-reports")
    parser.add_argument("old_report")
    parser.add_argument("new_report")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    opts = parser.parse_args(raw_args)
    try:
        old_doc = json.loads(Path(opts.old_report).read_text(encoding="utf-8"))
        new_doc = json.loads(Path(opts.new_report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"agent-preflight error: failed to load reports: {exc}", file=sys.stderr)
        return 2
    if not isinstance(old_doc, dict) or not isinstance(new_doc, dict):
        print("agent-preflight error: report files must be JSON objects.", file=sys.stderr)
        return 2
    delta = diff_scan_reports(old_doc, new_doc)
    sys.stdout.write(json.dumps(delta.to_dict(), indent=2) + "\n" if opts.format == "json" else format_report_diff_markdown(delta))
    return 1 if delta.new_findings else 0


def _run_doctor_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight doctor")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    opts = parser.parse_args(raw_args)

    py_ok = sys.version_info >= (3, 10)
    py_typed_file = Path(__file__).resolve().parent / "py.typed"
    py_typed_ok = py_typed_file.is_file() and py_typed_file.read_bytes() == b"\n"
    sample = ScanReport(
        findings=[Finding(rule_id="APF201", severity=Severity.ERROR, category=Category.SECURITY, message="Self-test finding.", file_path="src/demo.py", line=1, snippet="os.system(x)", remediation="Use subprocess.run with shell=False.", cwe_id="CWE-78", confidence="high")],
        files_scanned=1,
    )
    csv_errs = validate_codex_csv(build_codex_csv(sample))
    json_errs = validate_codex_findings_json(build_codex_findings_json(sample))
    cdx_errs = validate_cyclonedx_aibom(build_cyclonedx_aibom(InventoryReport(files_scanned=0)))
    owasp_asi_ok = all(bool(map_rule_to_asi(rid)) for rid in RULES)

    tag_parity_ok = has_unicode_tag_smuggling("a" + chr(0xE0041)) and not has_unicode_tag_smuggling("clean")
    fw_check = McpToolFirewall(allowed_issuer="https://auth.example.com")
    issuer_parity_ok = False
    try:
        fw_check.validate_oauth_issuer("https://auth.example.com")
        try:
            fw_check.validate_oauth_issuer("https://other.example.com")
        except McpPolicyError:
            issuer_parity_ok = True
    except McpPolicyError:
        issuer_parity_ok = False

    upcoming: list[tuple[int, str, str]] = []
    for m_id, (sunset_iso, _repl, _note) in MODEL_RETIREMENTS.items():
        status, _sev, days = resolve_retirement_status(sunset_iso)
        if status != "shutdown":
            upcoming.append((days, sunset_iso, m_id))
    upcoming.sort()
    next_ret = {"model": upcoming[0][2], "date": upcoming[0][1], "days": upcoming[0][0]} if upcoming else None
    ok = py_ok and py_typed_ok and not csv_errs and not json_errs and not cdx_errs and owasp_asi_ok and tag_parity_ok and issuer_parity_ok
    payload: dict[str, object] = {
        "version": TOOL_VERSION,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_supported": py_ok,
        "py_typed_lf_ok": py_typed_ok,
        "rules_count": len(RULES),
        "tracked_retirements": len(MODEL_RETIREMENTS),
        "codex_csv_schema_ok": not csv_errs,
        "codex_json_schema_ok": not json_errs,
        "cyclonedx_schema_ok": not cdx_errs,
        "owasp_asi_coverage_ok": owasp_asi_ok,
        "unicode_tag_parity_ok": tag_parity_ok,
        "oauth_issuer_parity_ok": issuer_parity_ok,
        "next_upcoming_retirement": next_ret,
        "ok": ok,
    }
    if opts.format == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        next_txt = f"{next_ret['model']} ({next_ret['date']}, {next_ret['days']}d)" if next_ret else "none"
        sys.stdout.write(
            f"agent-preflight v{TOOL_VERSION} doctor: {'OK' if ok else 'FAIL'}\n"
            f"  Python: {payload['python']} (supported={py_ok})\n"
            f"  py.typed LF: {py_typed_ok}\n"
            f"  Rules loaded: {len(RULES)} | Retirements tracked: {len(MODEL_RETIREMENTS)}\n"
            f"  Codex CSV OK: {not csv_errs} | Codex JSON OK: {not json_errs} | CycloneDX 1.6 OK: {not cdx_errs}\n"
            f"  OWASP ASI 2026 coverage: {owasp_asi_ok} | UnicodeTags={tag_parity_ok} | RFC9207={issuer_parity_ok}\n"
            f"  Next upcoming retirement: {next_txt}\n"
        )
    return 0 if ok else 2


def _build_scan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-preflight",
        description="Zero-dependency AI/MCP security, OWASP ASI posture, attack-chain, CycloneDX AI-BOM, and migration suite.",
    )
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--version", action="version", version=f"agent-preflight {TOOL_VERSION}")
    parser.add_argument("--format", choices=("text", "json", "sarif", "github", "codex-csv", "codex-json", "markdown-pr", "html"), default="text")
    parser.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default=None)
    parser.add_argument("--sarif-out", default="")
    parser.add_argument("--html-out", default="")
    parser.add_argument("--bundle-out", default="", help="Write all 7 offline audit artifacts into a directory.")
    parser.add_argument("--github-output", default="")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--write-baseline", default="")
    parser.add_argument("--exclude", default="")
    parser.add_argument("--disable", default="")
    parser.add_argument("--only-rules", default="")
    parser.add_argument("--max-findings", type=int, default=0)
    parser.add_argument("--diff", default="")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--verify-deny-diff", default="")
    parser.add_argument("--fix", action="store_true")
    parser.add_argument("--fix-dry-run", action="store_true")
    parser.add_argument("--allow-model-migrations", action="store_true")
    parser.add_argument("--verify-codex-schema", action="store_true")
    parser.add_argument("--no-config", action="store_true", help="Ignore .preflight.json discovery.")
    return parser


def _run_scan_cli(raw_args: Sequence[str]) -> int:
    opts = _build_scan_parser().parse_args(raw_args)
    cwd = Path.cwd().resolve()
    cfg: dict[str, object]
    cfg_root: Path | None
    cfg, cfg_root = ({}, None) if opts.no_config else _load_project_config(cwd)
    base_dir = cfg_root if cfg_root is not None else cwd

    fail_on = str(opts.fail_on if opts.fail_on is not None else cfg.get("fail_on", "error")).lower()
    raw_cfg_excl = cfg.get("exclude", [])
    excludes: list[str] = [str(x) for x in raw_cfg_excl] if isinstance(raw_cfg_excl, list) else []
    if opts.exclude:
        excludes.extend([seg.strip() for seg in opts.exclude.split(",") if seg.strip()])
    ignore_pats = _load_ignore_patterns(base_dir)

    raw_cfg_dis = cfg.get("disable", [])
    disabled: set[str] = {str(x).strip().upper() for x in raw_cfg_dis} if isinstance(raw_cfg_dis, list) else set()
    if opts.disable:
        disabled.update({seg.strip().upper() for seg in opts.disable.split(",") if seg.strip()})
    only_rules: set[str] = {seg.strip().upper() for seg in opts.only_rules.split(",") if seg.strip()} if opts.only_rules else set()
    custom_retirements = _parse_custom_retirements(cfg.get("custom_retirements"))

    hunk_filter: dict[str, set[int]] | None = None
    if opts.staged or opts.diff:
        hunk_filter, git_err = _git_diff_hunks(base_dir, opts.diff or None, bool(opts.staged))
        if git_err is not None:
            print(f"agent-preflight error: {git_err}", file=sys.stderr)
            return 2

    targets = _collect_targets(opts.paths, base_dir, excludes, ignore_pats)
    if hunk_filter is not None:
        kept_targets: list[Path] = []
        for tgt in targets:
            try:
                rel_p = tgt.resolve().relative_to(base_dir.resolve()).as_posix()
            except ValueError:
                rel_p = tgt.as_posix()
            if rel_p in hunk_filter:
                kept_targets.append(tgt)
        targets = kept_targets

    if opts.fix or opts.fix_dry_run:
        patches = run_codemods(targets, apply_changes=bool(opts.fix), allow_model_migrations=bool(opts.allow_model_migrations))
        for patch in patches:
            sys.stdout.write(patch.diff)
        print(f"{'Applied' if opts.fix else 'Previewed'} {sum(p.changes for p in patches)} edit(s) across {len(patches)} file(s).", file=sys.stderr)
        return 0

    report = _execute_scan(
        targets, base_dir, custom_retirements,
        disabled=disabled, only_rules=only_rules, hunk_filter=hunk_filter,
        verify_deny_diff=opts.verify_deny_diff,
    )

    baseline_path = opts.baseline or str(cfg.get("baseline", "") or "")
    if opts.write_baseline:
        Path(opts.write_baseline).write_text(json.dumps({"version": TOOL_VERSION, "fingerprints": sorted({item.fingerprint for item in report.findings})}, indent=2) + "\n", encoding="utf-8")

    if baseline_path and not opts.write_baseline:
        bp = Path(baseline_path)
        if not bp.is_file():
            bp = base_dir / baseline_path
        if bp.is_file():
            try:
                loaded_b = json.loads(bp.read_text(encoding="utf-8"))
                known_fps = set(loaded_b.get("fingerprints", [])) if isinstance(loaded_b, dict) else set()
                kept: list[Finding] = []
                for item in report.findings:
                    if item.fingerprint in known_fps:
                        report.suppressed_count += 1
                    else:
                        kept.append(item)
                report.findings = kept
            except (OSError, json.JSONDecodeError) as exc:
                print(f"agent-preflight error: invalid baseline '{baseline_path}': {exc}", file=sys.stderr)
                return 2

    if opts.max_findings > 0 and len(report.findings) > opts.max_findings:
        report.truncated_count = len(report.findings) - opts.max_findings
        report.findings = report.findings[: opts.max_findings]

    need_rich = bool(opts.html_out or opts.bundle_out or opts.github_output or opts.format in ("html", "json"))
    chains = correlate_attack_chains(report, repo_root=base_dir) if need_rich else []
    posture = compute_asi_posture(report, chain_count=len(chains)) if need_rich else None

    sarif_doc = build_sarif_report(report, repo_root=base_dir) if (opts.sarif_out or opts.bundle_out or opts.format == "sarif") else None
    if opts.sarif_out and sarif_doc is not None:
        Path(opts.sarif_out).write_text(sarif_to_json(sarif_doc), encoding="utf-8")

    inv_for_extras = build_inventory(targets, root_dir=base_dir, extra_retirements=custom_retirements) if (opts.html_out or opts.bundle_out or opts.format == "html") else None
    html_doc = (
        render_html_report(report, inventory=inv_for_extras, chains=chains, posture=posture, repo_root=base_dir)
        if inv_for_extras is not None
        else ""
    )
    if opts.html_out:
        Path(opts.html_out).write_text(html_doc, encoding="utf-8")

    if opts.bundle_out:
        bdir = Path(opts.bundle_out)
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / "report.html").write_text(html_doc, encoding="utf-8")
        if sarif_doc is not None:
            (bdir / "report.sarif").write_text(sarif_to_json(sarif_doc), encoding="utf-8")
        (bdir / "codex-findings.csv").write_text(build_codex_csv(report, repo_root=base_dir), encoding="utf-8")
        (bdir / "codex-findings.json").write_text(json.dumps(build_codex_findings_json(report, repo_root=base_dir), indent=2) + "\n", encoding="utf-8")
        if inv_for_extras is not None:
            (bdir / "ai-bom.md").write_text(format_inventory_markdown(inv_for_extras), encoding="utf-8")
            (bdir / "aibom.cdx.json").write_text(json.dumps(build_cyclonedx_aibom(inv_for_extras, repo_root=base_dir), indent=2) + "\n", encoding="utf-8")
        if posture is not None:
            (bdir / "owasp-asi-scorecard.md").write_text(format_asi_markdown(posture) + "\n" + format_attack_chains_markdown(chains), encoding="utf-8")

    if opts.github_output:
        _write_github_output(opts.github_output, report, posture=posture)

    output_str = ""
    if opts.format == "text":
        output_str = _format_text(report, base_dir)
    elif opts.format == "json":
        enriched_findings: list[dict[str, object]] = []
        for item in report.findings:
            entry = item.to_dict()
            entry["owasp_asi"] = list(map_rule_to_asi(item.rule_id))
            enriched_findings.append(entry)
        output_str = json.dumps({
            "version": TOOL_VERSION,
            "files_scanned": report.files_scanned,
            "error_count": report.error_count,
            "warning_count": report.warning_count,
            "note_count": report.note_count,
            "suppressed_count": report.suppressed_count,
            "truncated_count": report.truncated_count,
            "owasp_asi_score": posture.score if posture is not None else 100,
            "owasp_asi_grade": posture.grade if posture is not None else "A",
            "attack_chains": [ch.to_dict() for ch in chains],
            "findings": enriched_findings,
        }, indent=2) + "\n"
    elif opts.format == "sarif" and sarif_doc is not None:
        output_str = sarif_to_json(sarif_doc)
    elif opts.format == "github":
        output_str = format_github_annotations(report, repo_root=base_dir)
    elif opts.format == "codex-csv":
        output_str = build_codex_csv(report, repo_root=base_dir)
        if opts.verify_codex_schema:
            schema_errs = validate_codex_csv(output_str)
            if schema_errs:
                for err_msg in schema_errs:
                    print(f"codex-csv schema error: {err_msg}", file=sys.stderr)
                return 2
    elif opts.format == "codex-json":
        codex_doc = build_codex_findings_json(report, repo_root=base_dir)
        if opts.verify_codex_schema:
            schema_errs = validate_codex_findings_json(codex_doc)
            if schema_errs:
                for err_msg in schema_errs:
                    print(f"codex-json schema error: {err_msg}", file=sys.stderr)
                return 2
        output_str = json.dumps(codex_doc, indent=2) + "\n"
    elif opts.format == "markdown-pr":
        output_str = format_markdown_pr(report, repo_root=base_dir)
    elif opts.format == "html":
        output_str = html_doc

    sys.stdout.write(output_str)
    if opts.verify_codex_schema and opts.format not in ("codex-csv", "codex-json"):
        all_errs = validate_codex_csv(build_codex_csv(report, repo_root=base_dir)) + validate_codex_findings_json(build_codex_findings_json(report, repo_root=base_dir))
        if all_errs:
            for err_msg in all_errs:
                print(f"codex schema error: {err_msg}", file=sys.stderr)
            return 2

    if report.errors:
        for err_msg in report.errors:
            print(f"agent-preflight error: {err_msg}", file=sys.stderr)
        return 2
    return 1 if report.has_failures(fail_on) else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch scan (default), posture, inventory, audit-mcp, lock, verify-lock, diff-reports, or doctor."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] in _SUBCOMMANDS:
        sub = raw[0]
        rest = raw[1:]
        if sub == "posture":
            return _run_posture_cli(rest)
        if sub == "inventory":
            return _run_inventory_cli(rest)
        if sub == "audit-mcp":
            return _run_audit_mcp_cli(rest)
        if sub == "lock":
            return _run_lock_cli(rest)
        if sub == "verify-lock":
            return _run_verify_lock_cli(rest)
        if sub == "diff-reports":
            return _run_diff_reports_cli(rest)
        if sub == "doctor":
            return _run_doctor_cli(rest)
        return _run_scan_cli(rest)
    return _run_scan_cli(raw)


if __name__ == "__main__":
    raise SystemExit(main())
