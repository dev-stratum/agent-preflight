from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any

from agent_preflight.codemod import run_codemods
from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.manifest_scanner import is_manifest_target, scan_manifest_source
from agent_preflight.models import Finding, ScanReport, Severity
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import ModelRetirement
from agent_preflight.sarif import build_codex_csv, build_codex_findings_json, format_markdown_pr, sarif_to_json

TOOL_VERSION = "0.2.1"

CODE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".ts": "js",
    ".tsx": "js",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".go": "go",
    ".rs": "rust",
}
DEFAULT_EXCLUDES: frozenset[str] = frozenset({
    ".git", "__pycache__", "node_modules", "dist", "build",
    ".venv", "venv", ".mypy_cache", ".pytest_cache", ".tox", ".eggs",
})


def _to_display_path(file_path: Path, anchor_dir: Path, fallback_root: Path | None = None) -> str:
    resolved_file = file_path.resolve()
    for base in (anchor_dir, fallback_root):
        if base is None:
            continue
        try:
            rel = resolved_file.relative_to(base.resolve()).as_posix()
            if rel != ".":
                return rel
        except ValueError:
            continue
    return file_path.name


def _is_excluded(rel_or_name: str, parts: tuple[str, ...], excludes: frozenset[str]) -> bool:
    if any(part in excludes for part in parts):
        return True
    return any(fnmatch.fnmatch(rel_or_name, pat) or any(fnmatch.fnmatch(p, pat) for p in parts) for pat in excludes)


def _discover_files(targets: Sequence[str], excludes: frozenset[str], anchor_dir: Path) -> list[tuple[Path, str]]:
    discovered: list[tuple[Path, str]] = []
    seen_resolved: set[Path] = set()
    for raw_target in targets:
        target = Path(raw_target)
        if not target.exists():
            raise FileNotFoundError(f"Scan target does not exist: {raw_target}")
        if target.is_file():
            resolved = target.resolve()
            if (target.suffix.lower() in CODE_EXTENSIONS or is_manifest_target(target)) and resolved not in seen_resolved:
                seen_resolved.add(resolved)
                discovered.append((resolved, _to_display_path(resolved, anchor_dir)))
            continue
        resolved_target = target.resolve()
        for root_str, dirnames, filenames in os.walk(target):
            root_path = Path(root_str)
            dirnames[:] = sorted(
                d for d in dirnames
                if not _is_excluded(_to_display_path(root_path / d, anchor_dir, resolved_target), (root_path / d).parts, excludes)
            )
            for fname in sorted(filenames):
                fpath = root_path / fname
                if fpath.suffix.lower() not in CODE_EXTENSIONS and not is_manifest_target(fpath):
                    continue
                display = _to_display_path(fpath, anchor_dir, resolved_target)
                if _is_excluded(display, fpath.parts, excludes):
                    continue
                resolved = fpath.resolve()
                if resolved not in seen_resolved:
                    seen_resolved.add(resolved)
                    discovered.append((resolved, display))
    discovered.sort(key=lambda item: item[1])
    return discovered


def _load_project_config(cfg_dir: Path) -> dict[str, Any]:
    cfg_file = cfg_dir / ".preflight.json"
    if not cfg_file.is_file():
        return {}
    try:
        parsed = json.loads(cfg_file.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            return {str(k): v for k, v in parsed.items()}
    except (OSError, json.JSONDecodeError):
        return {}
    return {}


def _parse_custom_retirements(raw: object) -> dict[str, ModelRetirement]:
    out: dict[str, ModelRetirement] = {}
    if not isinstance(raw, Mapping):
        return out
    for model_id, meta in raw.items():
        if not isinstance(meta, Mapping):
            continue
        shutdown_date = str(meta.get("shutdown_date", "")).strip()
        replacement = str(meta.get("replacement", "gpt-6.2-astra")).strip()
        if shutdown_date:
            out[str(model_id).strip().lower()] = ModelRetirement(
                str(model_id), shutdown_date, "deprecated", replacement, Severity.WARNING
            )
    return out


def _git_changed_files(base_ref: str, staged: bool, anchor_dir: Path) -> set[str]:
    cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR"]
    if staged:
        cmd.append("--cached")
    elif base_ref:
        cmd.append(f"{base_ref}...HEAD")
    proc = subprocess.run(cmd, cwd=anchor_dir, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {proc.stderr.strip() or 'not a git repository'}")
    return {line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()}


def scan_paths(
    targets: Sequence[str],
    excludes: Iterable[str] = DEFAULT_EXCLUDES,
    disabled_rules: Iterable[str] = (),
    anchor_dir: Path | None = None,
    baseline_fingerprints: Iterable[str] = (),
    extra_retirements: Mapping[str, ModelRetirement] | None = None,
    reference_date: date | None = None,
    only_rel_paths: set[str] | None = None,
) -> ScanReport:
    """Scan Python, TS/JS, Go, Rust, MCP/Agent Skill manifests, and GitHub Actions workflows."""
    anchor = (anchor_dir or Path.cwd()).resolve()
    exclude_set = frozenset(item.strip() for item in excludes if item.strip())
    disabled_set = frozenset(item.strip().upper() for item in disabled_rules if item.strip())
    baseline_set = frozenset(item.strip() for item in baseline_fingerprints if item.strip())
    files = _discover_files(targets, exclude_set, anchor)
    symbol_graph = ProjectSymbolGraph.build(files)

    if only_rel_paths is not None:
        files = [(ap, dp) for ap, dp in files if dp in only_rel_paths]

    all_findings: list[Finding] = []
    suppressed_total = 0
    for abs_file, display_path in files:
        try:
            source = abs_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        ext = abs_file.suffix.lower()
        if is_manifest_target(abs_file):
            file_findings, suppressed = scan_manifest_source(source, display_path)
        elif ext == ".py":
            imp_str, imp_num = symbol_graph.resolve_for_file(source, ext)
            file_findings, suppressed = scan_python_source(
                source, display_path,
                initial_str_vars=imp_str,
                initial_num_vars=imp_num,
                extra_retirements=extra_retirements,
                reference_date=reference_date,
            )
        else:
            lang = CODE_EXTENSIONS.get(ext, "js")
            imp_str, imp_num = symbol_graph.resolve_for_file(source, ext) if lang == "js" else ({}, {})
            file_findings, suppressed = scan_clike_source(
                source, display_path, lang=lang,
                initial_str_vars=imp_str,
                initial_num_vars=imp_num,
                extra_retirements=extra_retirements,
                reference_date=reference_date,
            )

        suppressed_total += suppressed
        for finding in file_findings:
            if finding.rule_id in disabled_set:
                continue
            if finding.fingerprint and finding.fingerprint in baseline_set:
                suppressed_total += 1
                continue
            all_findings.append(finding)

    all_findings.sort(key=lambda f: (f.file_path, f.line, f.column, f.rule_id))
    return ScanReport(tuple(all_findings), len(files), suppressed_total, TOOL_VERSION)


def format_text_report(report: ScanReport) -> str:
    lines: list[str] = []
    for f in report.findings:
        cwe_tag = f" ({f.cwe_id})" if f.cwe_id else ""
        lines.append(f"{f.file_path}:{f.line}:{f.column}: [{f.severity.value.upper()}] {f.rule_id}{cwe_tag} {f.message}")
        for hop in f.taint_trace[:-1]:
            lines.append(f"  trace: {hop.file_path}:{hop.line} {hop.label}")
        if f.recommendation:
            lines.append(f"  fix: {f.recommendation}")
    lines.append(
        f"agent-preflight: scanned {report.files_scanned} file(s), "
        f"{report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.note_count} note(s), {report.suppressed_count} suppressed."
    )
    return "\n".join(lines) + "\n"


def _escape_github_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_github_annotations(report: ScanReport) -> str:
    lines: list[str] = []
    for f in report.findings:
        cmd = "error" if f.severity is Severity.ERROR else ("warning" if f.severity is Severity.WARNING else "notice")
        msg = f"{f.rule_id}: {f.message} ({f.recommendation})" if f.recommendation else f"{f.rule_id}: {f.message}"
        lines.append(f"::{cmd} file={f.file_path},line={f.line},col={f.column}::{_escape_github_data(msg)}")
    lines.append(
        f"agent-preflight: scanned {report.files_scanned} file(s), "
        f"{report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.note_count} note(s), {report.suppressed_count} suppressed."
    )
    return "\n".join(lines) + "\n"


def format_report(report: ScanReport, output_format: str) -> str:
    fmt = output_format.strip().lower()
    if fmt == "text":
        return format_text_report(report)
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2) + "\n"
    if fmt == "sarif":
        return sarif_to_json(report)
    if fmt == "github":
        return format_github_annotations(report)
    if fmt == "codex-csv":
        return build_codex_csv(report)
    if fmt == "codex-json":
        return build_codex_findings_json(report)
    if fmt == "markdown-pr":
        return format_markdown_pr(report)
    raise ValueError(f"Unsupported output format: {output_format!r}")


def _load_baseline(baseline_file: str) -> set[str]:
    if not baseline_file:
        return set()
    bpath = Path(baseline_file)
    if not bpath.is_file():
        raise FileNotFoundError(f"Baseline file not found: {baseline_file}")
    data = json.loads(bpath.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(item) for item in data["fingerprints"]}
    if isinstance(data, list):
        return {str(item) for item in data}
    return set()


def _write_baseline(baseline_file: str, report: ScanReport) -> None:
    bpath = Path(baseline_file)
    bpath.parent.mkdir(parents=True, exist_ok=True)
    fps = sorted({f.fingerprint for f in report.findings if f.fingerprint})
    payload = {"tool_version": report.tool_version, "fingerprints": fps}
    with bpath.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(payload, indent=2) + "\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-preflight", description="Polyglot AI/MCP security, taint, codemod, and lifecycle scanner.")
    parser.add_argument("paths", nargs="*", default=["."], help="Files or directories to scan.")
    parser.add_argument("--format", choices=("text", "json", "sarif", "github", "codex-csv", "codex-json", "markdown-pr"), default="text", help="Primary output format.")
    parser.add_argument("-o", "--output", default="", help="Write primary output to a file path.")
    parser.add_argument("--sarif-out", default="", help="Additionally write a SARIF 2.1.0 JSON report to this path.")
    parser.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default="", help="Minimum severity to exit non-zero (default: error).")
    parser.add_argument("--exclude", default="", help="Comma-separated directory names or glob patterns to exclude.")
    parser.add_argument("--no-default-excludes", action="store_true", help="Disable built-in exclude directories.")
    parser.add_argument("--disable", default="", help="Comma-separated rule IDs to skip.")
    parser.add_argument("--baseline", default="", help="Path to JSON baseline fingerprint file to suppress.")
    parser.add_argument("--write-baseline", default="", help="Write current finding fingerprints to a JSON baseline file.")
    parser.add_argument("--diff", default="", help="Scan only files modified relative to git base ref (e.g., origin/main).")
    parser.add_argument("--staged", action="store_true", help="Scan only git-staged files.")
    parser.add_argument("--fix", action="store_true", help="Apply deterministic GPT-6.2 migration codemods on disk.")
    parser.add_argument("--fix-dry-run", action="store_true", help="Preview deterministic GPT-6.2 migration diffs without writing.")
    parser.add_argument("--github-output", default="", help="Append summary outputs to GITHUB_OUTPUT.")
    parser.add_argument("-V", "--version", action="version", version=f"agent-preflight {TOOL_VERSION}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    cfg = _load_project_config(Path.cwd())

    excludes: set[str] = set() if args.no_default_excludes else set(DEFAULT_EXCLUDES)
    if isinstance(cfg.get("exclude"), list):
        excludes.update(str(item).strip() for item in cfg["exclude"] if str(item).strip())
    if (raw_exclude := str(args.exclude)):
        excludes.update(item.strip() for item in raw_exclude.split(",") if item.strip())

    disabled: list[str] = []
    if isinstance(cfg.get("disable"), list):
        disabled.extend(str(item).strip().upper() for item in cfg["disable"] if str(item).strip())
    disabled.extend(item.strip().upper() for item in str(args.disable).split(",") if item.strip())

    targets = [str(p) for p in args.paths]
    baseline_arg = str(args.baseline) or str(cfg.get("baseline", ""))
    fail_on_val = str(args.fail_on) or str(cfg.get("fail_on", "error"))
    custom_retirements = _parse_custom_retirements(cfg.get("custom_retirements"))

    if args.fix or args.fix_dry_run:
        try:
            files = _discover_files(targets, frozenset(excludes), Path.cwd().resolve())
            patches = run_codemods(files, apply_changes=bool(args.fix))
        except (FileNotFoundError, OSError) as exc:
            print(f"agent-preflight error: {exc}", file=sys.stderr)
            return 2
        if not patches:
            sys.stdout.write("agent-preflight codemod: no applicable GPT-6.2 rewrites found.\n")
            return 0
        for p in patches:
            sys.stdout.write(p.diff)
        action = "Applied" if args.fix else "Previewed"
        sys.stdout.write(f"agent-preflight codemod: {action} {sum(p.replacements_count for p in patches)} replacement(s) across {len(patches)} file(s).\n")
        return 0

    try:
        only_rel: set[str] | None = None
        if args.staged or str(args.diff):
            only_rel = _git_changed_files(str(args.diff), bool(args.staged), Path.cwd().resolve())
        baseline_fps = _load_baseline(baseline_arg)
        report = scan_paths(
            targets=targets,
            excludes=excludes,
            disabled_rules=disabled,
            baseline_fingerprints=baseline_fps,
            extra_retirements=custom_retirements or None,
            only_rel_paths=only_rel,
        )
    except (FileNotFoundError, OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"agent-preflight error: {exc}", file=sys.stderr)
        return 2

    if (wb := str(args.write_baseline)):
        _write_baseline(wb, report)

    rendered = format_report(report, str(args.format))
    if (out_file := str(args.output)):
        out_path = Path(out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
    else:
        sys.stdout.write(rendered)

    if (sarif_out := str(args.sarif_out)):
        sarif_path = Path(sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        with sarif_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(sarif_to_json(report))

    if (gh_output := str(args.github_output)):
        gh_out = Path(gh_output)
        gh_out.parent.mkdir(parents=True, exist_ok=True)
        with gh_out.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"findings-count={report.total_count}\n")
            fh.write(f"errors-count={report.error_count}\n")
            fh.write(f"warnings-count={report.warning_count}\n")
            fh.write(f"files-scanned={report.files_scanned}\n")
            if sarif_out:
                fh.write(f"sarif-file={sarif_out}\n")

    return 1 if report.should_fail(fail_on_val) else 0


if __name__ == "__main__":
    raise SystemExit(main())
