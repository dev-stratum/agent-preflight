from __future__ import annotations

from pathlib import Path

from agent_preflight.cli import scan_paths
from benchmarks.evaluate import evaluate_corpus

BENCH_DIR = Path(__file__).resolve().parent.parent / "benchmarks"


def test_polyglot_benchmark_precision_and_recall() -> None:
    metrics = evaluate_corpus(BENCH_DIR)
    assert metrics.expected_total > 0
    assert metrics.false_positives == 0
    assert metrics.false_negatives == 0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0


def test_integrations_scan_with_zero_findings() -> None:
    integrations_dir = BENCH_DIR.parent / "integrations"
    report = scan_paths([str(integrations_dir)], anchor_dir=BENCH_DIR.parent)
    assert report.files_scanned == 3
    assert report.total_count == 0
