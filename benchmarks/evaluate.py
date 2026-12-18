from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agent_preflight.cli import scan_paths  # noqa: E402


EXPECTED_VULNERABLE_RULES: dict[str, set[str]] = {
    "agent_unsafe.py": {"APF001", "APF002", "APF003", "APF004", "APF006", "APF201", "APF203"},
    "agent_unsafe.ts": {"APF001", "APF002", "APF003", "APF004", "APF101", "APF102", "APF201", "APF203", "APF204"},
    "mcp_server_unsafe.go": {"APF101", "APF102", "APF201", "APF203", "APF204"},
    "tool_runner_unsafe.rs": {"APF001", "APF101", "APF102", "APF103", "APF104", "APF201", "APF203", "APF204"},
    "unsafe.mcp.json": {"APF301", "APF302", "APF303"},
    "poisoned_SKILL.md": {"APF305"},
    "unsafe_workflow.yml": {"APF304"},
}


@dataclass(frozen=True, slots=True)
class BenchmarkMetrics:
    true_positives: int
    false_positives: int
    false_negatives: int
    expected_total: int

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 1.0

    @property
    def recall(self) -> float:
        return self.true_positives / self.expected_total if self.expected_total else 1.0


def evaluate_corpus(benchmarks_dir: Path | None = None) -> BenchmarkMetrics:
    base = benchmarks_dir or Path(__file__).resolve().parent
    vuln_dir = base / "vulnerable"
    clean_dir = base / "clean"

    vuln_report = scan_paths([str(vuln_dir)], anchor_dir=base, excludes=())
    clean_report = scan_paths([str(clean_dir)], anchor_dir=base, excludes=())

    by_file: dict[str, set[str]] = {}
    for finding in vuln_report.findings:
        fname = Path(finding.file_path).name
        by_file.setdefault(fname, set()).add(finding.rule_id)

    tp = 0
    fn = 0
    expected_total = 0
    for fname, expected_rules in EXPECTED_VULNERABLE_RULES.items():
        observed = by_file.get(fname, set())
        expected_total += len(expected_rules)
        tp += len(expected_rules & observed)
        fn += len(expected_rules - observed)

    fp = clean_report.total_count
    return BenchmarkMetrics(tp, fp, fn, expected_total)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate agent-preflight precision and recall on the polyglot benchmark corpus.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if precision < 1.0 or recall < 1.0.")
    args = parser.parse_args(argv)

    metrics = evaluate_corpus()
    print(
        f"Benchmark Results: TP={metrics.true_positives}/{metrics.expected_total}, "
        f"FP={metrics.false_positives}, FN={metrics.false_negatives}, "
        f"Precision={metrics.precision:.1%}, Recall={metrics.recall:.1%}"
    )
    if args.strict and (metrics.false_positives > 0 or metrics.false_negatives > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
