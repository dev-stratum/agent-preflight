from __future__ import annotations

from pathlib import Path

from benchmarks.evaluate import evaluate_corpus

BENCH_DIR = Path(__file__).resolve().parent.parent / "benchmarks"


def test_polyglot_benchmark_precision_and_recall() -> None:
    metrics = evaluate_corpus(BENCH_DIR)
    assert metrics.expected_total > 0
    assert metrics.false_positives == 0
    assert metrics.false_negatives == 0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
