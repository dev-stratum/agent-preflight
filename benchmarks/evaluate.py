"""Standalone offline benchmark harness verifying 8-language precision, recall, and cross-file taint."""

from __future__ import annotations

import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_preflight.extra_lang_scanner import is_extra_lang_target, scan_extra_language_source  # noqa: E402
from agent_preflight.import_graph import ProjectSymbolGraph  # noqa: E402
from agent_preflight.manifest_scanner import is_manifest_target, scan_manifest_source  # noqa: E402
from agent_preflight.polyglot_scanner import scan_clike_source  # noqa: E402
from agent_preflight.py_scanner import scan_python_source  # noqa: E402

REF_DATE = date(2026, 12, 21)

EXPECTED_VULNERABLE_RULES: dict[str, set[str]] = {
    "openai_legacy_and_taint.py": {
        "APF001", "APF002", "APF003", "APF004", "APF005", "APF006", "APF007", "APF008",
        "APF101", "APF102", "APF103", "APF104",
        "APF201", "APF202", "APF203", "APF204",
        "APF301", "APF302", "APF303",
    },
    "finetune_dalle_persistent.py": {"APF001", "APF003", "APF008"},
    "anthropic_api_breaks.py": {"APF001", "APF003", "APF004", "APF009"},
    "mcp_oauth_client.py": {"APF306"},
    "cross_file_sink.py": set(),
    "cross_file_source.py": {"APF201"},
    "ts_cross_sink.ts": set(),
    "ts_cross_source.ts": {"APF201"},
    "agent_client.ts": {"APF001", "APF002", "APF003", "APF006", "APF009", "APF101", "APF102", "APF201", "APF204"},
    "mcp_gateway.go": {"APF101", "APF102", "APF201", "APF204"},
    "tool_runner.rs": {"APF104", "APF201"},
    "unsafe.mcp.json": {"APF301", "APF302", "APF303", "APF306"},
    "poisoned_SKILL.md": {"APF305"},
    "unsafe_workflow.yml": {"APF304"},
    ".claude/settings.local.json": {"APF307"},
    "comment_poisoned_SKILL.md": {"APF305", "APF307"},
    "deploy_agent.sh": {"APF301", "APF307", "APF308"},
    "Dockerfile": {"APF302", "APF308"},
    "AgentClient.java": {"APF001", "APF101", "APF201"},
    "AgentService.cs": {"APF001", "APF101", "APF201"},
}


def _scan_dir(folder: Path) -> tuple[dict[str, set[str]], dict[str, list[object]]]:
    files = sorted(item for item in folder.rglob("*") if item.is_file())
    graph = ProjectSymbolGraph.build(files, root_dir=folder)
    rule_map: dict[str, set[str]] = {}
    finding_map: dict[str, list[object]] = {}
    for target in files:
        rel_key = target.relative_to(folder).as_posix()
        raw_src = target.read_text(encoding="utf-8")
        str_vars, num_vars, callee_sums = graph.resolve_for_file(target)
        ext = target.suffix.lower()
        if ext == ".py":
            found, _ = scan_python_source(
                raw_src, target.as_posix(), initial_str_vars=str_vars,
                initial_num_vars=num_vars, callee_summaries=callee_sums, reference_date=REF_DATE,
            )
        elif ext in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            found, _ = scan_clike_source(
                raw_src, target.as_posix(), lang="js", initial_str_vars=str_vars,
                initial_num_vars=num_vars, callee_summaries=callee_sums, reference_date=REF_DATE,
            )
        elif ext == ".go":
            found, _ = scan_clike_source(
                raw_src, target.as_posix(), lang="go", initial_str_vars=str_vars,
                initial_num_vars=num_vars, callee_summaries=callee_sums, reference_date=REF_DATE,
            )
        elif ext == ".rs":
            found, _ = scan_clike_source(
                raw_src, target.as_posix(), lang="rs", initial_str_vars=str_vars,
                initial_num_vars=num_vars, callee_summaries=callee_sums, reference_date=REF_DATE,
            )
        elif is_extra_lang_target(target):
            found = scan_extra_language_source(raw_src, target.as_posix(), reference_date=REF_DATE)
        elif is_manifest_target(target):
            found = scan_manifest_source(raw_src, target.as_posix())
        else:
            found = []
        rule_map[rel_key] = {item.rule_id for item in found}
        finding_map[rel_key] = list(found)
    return (rule_map, finding_map)


def evaluate(strict: bool = False) -> tuple[int, int, int, float, float, float]:
    """Run benchmark corpus and return (tp, fp, fn, precision, recall, elapsed_ms)."""
    start_ns = time.perf_counter_ns()
    vuln_dir = Path(__file__).resolve().parent / "vulnerable"
    clean_dir = Path(__file__).resolve().parent / "clean"
    vuln_rules, vuln_findings = _scan_dir(vuln_dir)
    clean_rules, _clean_findings = _scan_dir(clean_dir)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

    tp = 0
    fn = 0
    fp = 0
    details: list[str] = []

    for rel_key, expected in EXPECTED_VULNERABLE_RULES.items():
        actual = vuln_rules.get(rel_key, set())
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        tp += len(expected & actual)
        fn += len(missing)
        fp += len(extra)
        if missing:
            details.append(f"MISS {rel_key}: {missing}")
        if extra:
            details.append(f"EXTRA {rel_key}: {extra}")

    has_py_cross = any(
        any("cross_file_sink.py" in hop.file_path for hop in getattr(item, "taint_hops", ()))
        for item in vuln_findings.get("cross_file_source.py", [])
    )
    if not has_py_cross:
        details.append("MISS Python cross-file taint hop referencing cross_file_sink.py")
        fn += 1

    has_ts_cross = any(
        any("ts_cross_sink.ts" in hop.file_path for hop in getattr(item, "taint_hops", ()))
        for item in vuln_findings.get("ts_cross_source.ts", [])
    )
    if not has_ts_cross:
        details.append("MISS TypeScript cross-file taint hop referencing ts_cross_sink.ts")
        fn += 1

    for rel_key, actual in clean_rules.items():
        if actual:
            fp += len(actual)
            details.append(f"CLEAN_FP {rel_key}: {sorted(actual)}")

    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 100.0
    print(f"Benchmark: TP={tp} FP={fp} FN={fn} Precision={precision:.1f}% Recall={recall:.1f}% Elapsed={elapsed_ms:.1f}ms")
    for line_msg in details:
        print(f"  {line_msg}")
    if strict and (fp > 0 or fn > 0 or not has_py_cross or not has_ts_cross):
        raise SystemExit(1)
    return (tp, fp, fn, precision, recall, elapsed_ms)


if __name__ == "__main__":
    evaluate(strict="--strict" in sys.argv)
