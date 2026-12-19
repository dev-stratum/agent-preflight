from __future__ import annotations

import json
import sys
from pathlib import Path

from agent_preflight.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.evaluate import evaluate  # noqa: E402


def test_benchmark_suite_strict_zero_fp_zero_fn() -> None:
    _tp, fp, fn, precision, recall, _ms = evaluate(strict=True)
    assert fp == 0
    assert fn == 0
    assert precision == 100.0
    assert recall == 100.0


def test_integrations_reference_adapters_zero_findings(capsys: object) -> None:
    rc = main(["--format", "json", "--fail-on", "note", str(REPO_ROOT / "integrations")])
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    payload = json.loads(captured.out)
    assert payload["files_scanned"] == 3
    assert payload["findings"] == []
