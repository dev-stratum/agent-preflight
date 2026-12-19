from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from agent_preflight.cli import main
from agent_preflight.models import Category, Finding, ScanReport, Severity, TaintHop
from agent_preflight.sarif import (
    CODEX_CSV_HEADERS,
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    format_github_annotations,
    format_markdown_pr,
    validate_codex_csv,
    validate_codex_findings_json,
)


def _sample_report() -> ScanReport:
    return ScanReport(
        findings=[
            Finding(
                rule_id="APF201",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="Tainted input reaches os.system.",
                file_path="src/app.py",
                line=12,
                column=5,
                end_line=12,
                snippet="os.system(cmd)",
                remediation="Use subprocess.run with shell=False.",
                cwe_id="CWE-78",
                confidence="high",
                taint_hops=(
                    TaintHop("src/routes.py", 4, "cmd", "source"),
                    TaintHop("src/app.py", 12, "os.system", "sink"),
                ),
            )
        ],
        files_scanned=2,
    )


def test_codex_csv_matches_live_13_column_schema() -> None:
    csv_text = build_codex_csv(_sample_report())
    assert validate_codex_csv(csv_text) == []
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(rows[0]) == CODEX_CSV_HEADERS
    assert rows[0] == [
        "occurrence_id", "finding_id", "title", "summary", "severity", "confidence",
        "status", "close_reason", "note", "remediation", "path", "start_line", "end_line",
    ]
    assert rows[1][0].startswith("occ_")
    assert rows[1][1].startswith("csf_")
    assert rows[1][4] == "critical"
    assert rows[1][6] == "open"
    assert rows[1][7] == ""


def test_codex_json_matches_live_v1_schema() -> None:
    doc = build_codex_findings_json(_sample_report())
    assert validate_codex_findings_json(doc) == []
    assert doc["documentType"] == "codex-security.findings"
    assert doc["schemaVersion"] == "1.0"
    findings = doc["findings"]
    assert isinstance(findings, list) and len(findings) == 1
    assert findings[0]["ruleId"] == "agent-preflight/apf201"


def test_sarif_codeflows_and_github_and_markdown_pr() -> None:
    report = _sample_report()
    sarif = build_sarif_report(report)
    runs = sarif["runs"]
    assert isinstance(runs, list)
    results = runs[0]["results"]
    assert "codeFlows" in results[0]
    gha = format_github_annotations(report)
    assert gha.startswith("::error file=src/app.py,line=12")
    md = format_markdown_pr(report)
    assert "| `error` | `APF201` |" in md


def test_cli_verify_codex_schema_flag(tmp_path: Path, capsys: object) -> None:
    bad_file = tmp_path / "bad.py"
    bad_file.write_text("import os\ndef f(cmd):\n    os.system(cmd)\n", encoding="utf-8")
    code = main(["--format", "codex-json", "--verify-codex-schema", "--fail-on", "none", str(bad_file)])
    assert code == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    parsed = json.loads(captured.out)
    assert validate_codex_findings_json(parsed) == []
