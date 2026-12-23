from __future__ import annotations

import json
from pathlib import Path

from agent_preflight.attack_chains import correlate_attack_chains, format_attack_chains_markdown
from agent_preflight.cli import main
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.html_report import render_html_report
from agent_preflight.inventory import McpServerEntry, ModelUsage, build_inventory
from agent_preflight.manifest_scanner import is_manifest_target, scan_manifest_source
from agent_preflight.models import Category, Finding, ScanReport, Severity
from agent_preflight.owasp_asi import compute_asi_posture, format_asi_markdown, map_rule_to_asi
from agent_preflight.rules import RULES
from agent_preflight.sarif import build_sarif_report, validate_codex_csv, validate_codex_findings_json

REPO_ROOT = Path(__file__).resolve().parent.parent


def _f(rule_id: str, file_path: str, line: int = 1, sev: Severity = Severity.ERROR) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=sev,
        category=Category.SECURITY,
        message=f"Synthetic {rule_id}",
        file_path=file_path,
        line=line,
        remediation="Fix.",
    )


def test_owasp_asi_covers_all_25_rules_and_scores_clean_100() -> None:
    assert len(RULES) == 25
    for rule_id in RULES:
        assert map_rule_to_asi(rule_id), f"Missing OWASP ASI mapping for {rule_id}"

    clean = compute_asi_posture(ScanReport(files_scanned=5), chain_count=0)
    assert clean.score == 100 and clean.grade == "A"
    assert "100/100" in format_asi_markdown(clean)


def test_attack_chains_synthesize_all_five_patterns() -> None:
    report = ScanReport(
        findings=[
            _f("APF305", "SKILL.md"),
            _f("APF301", ".mcp.json"),
            _f("APF306", ".mcp.json"),
            _f("APF304", ".github/workflows/bad.yml"),
            _f("APF201", "app.py"),
            _f("APF204", "app.py"),
            _f("APF008", "agent.py", sev=Severity.WARNING),
            _f("APF303", "codex.toml"),
            _f("APF302", "app.py"),
        ],
        files_scanned=6,
    )
    chains = correlate_attack_chains(report)
    ids = {ch.chain_id for ch in chains}
    assert ids == {"CHAIN-001", "CHAIN-002", "CHAIN-003", "CHAIN-004", "CHAIN-005"}
    md = format_attack_chains_markdown(chains)
    assert "CHAIN-001" in md and "CHAIN-005" in md

    posture = compute_asi_posture(report, chain_count=len(chains))
    assert posture.score < 50 and posture.grade in ("D", "F")
    assert correlate_attack_chains(ScanReport(files_scanned=2)) == []


def test_cyclonedx_16_aibom_generation_and_validation() -> None:
    from agent_preflight.inventory import InventoryReport

    inv = InventoryReport(
        files_scanned=3,
        models=[ModelUsage("gpt-6.3-astra", "openai", False, None, "active", None, None, None, ("app.py:4",))],
        mcp_servers=[McpServerEntry("fs", ".mcp.json", "stdio", "npx @scope/fs@1.2.3", True)],
        agent_skills=["SKILL.md"],
    )
    cdx1 = build_cyclonedx_aibom(inv, repo_root=REPO_ROOT)
    cdx2 = build_cyclonedx_aibom(inv, repo_root=REPO_ROOT)
    assert validate_cyclonedx_aibom(cdx1) == []
    assert cdx1["serialNumber"] == cdx2["serialNumber"]
    assert cdx1["specVersion"] == "1.6"
    comps = cdx1["components"]
    assert isinstance(comps, list) and len(comps) == 3


def test_codex_requirements_and_readonly_deny_read_checks() -> None:
    assert is_manifest_target(Path("requirements.toml")) is True
    assert is_manifest_target(Path(".codex/requirements.toml")) is True

    bad_req = scan_manifest_source('sandbox_mode = "read-only"\n', ".codex/requirements.toml")
    assert {item.rule_id for item in bad_req} == {"APF307"}

    bad_ro = scan_manifest_source('sandbox_mode = "read-only"\n', "codex.toml")
    assert {item.rule_id for item in bad_ro} == {"APF307"}

    good_req = scan_manifest_source(
        'sandbox_mode = "read-only"\n[permissions]\ndeny_read = ["**/.env*", "**/id_*", "**/.aws/**", "**/.kube/**"]\n',
        ".codex/requirements.toml",
    )
    assert good_req == []


def test_posture_cyclonedx_sarif_html_doctor_and_7_artifact_bundle(tmp_path: Path, capsys: object) -> None:
    assert main(["doctor", "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert doc["ok"] is True
    assert doc["owasp_asi_coverage_ok"] is True
    assert doc["cyclonedx_schema_ok"] is True

    assert main(["inventory", "--no-config", "--format", "cyclonedx", str(REPO_ROOT / "benchmarks" / "vulnerable")]) == 0
    cdx_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert validate_cyclonedx_aibom(cdx_out) == []
    assert len(cdx_out["components"]) >= 5

    assert main(["posture", "--no-config", "--format", "json", str(REPO_ROOT / "benchmarks" / "clean")]) == 0
    clean_p = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert clean_p["files_scanned"] == 20
    assert clean_p["score"] == 100 and clean_p["grade"] == "A"
    assert clean_p["attack_chains"] == []

    bundle = tmp_path / "b7"
    assert main(["--no-config", "--bundle-out", str(bundle), "--fail-on", "none", str(REPO_ROOT / "benchmarks" / "vulnerable")]) == 0
    expected_artifacts = (
        "report.html",
        "report.sarif",
        "codex-findings.csv",
        "codex-findings.json",
        "ai-bom.md",
        "aibom.cdx.json",
        "owasp-asi-scorecard.md",
    )
    for name in expected_artifacts:
        assert (bundle / name).is_file(), f"Missing bundle artifact: {name}"
    assert validate_codex_csv((bundle / "codex-findings.csv").read_text(encoding="utf-8")) == []
    assert validate_codex_findings_json(json.loads((bundle / "codex-findings.json").read_text(encoding="utf-8"))) == []
    assert validate_cyclonedx_aibom(json.loads((bundle / "aibom.cdx.json").read_text(encoding="utf-8"))) == []

    html_txt = (bundle / "report.html").read_text(encoding="utf-8")
    assert "<script" not in html_txt.lower()
    assert "OWASP Agentic Top 10" in html_txt
    assert "Synthesized Attack Chains" in html_txt

    sarif_obj = json.loads((bundle / "report.sarif").read_text(encoding="utf-8"))
    rules = sarif_obj["runs"][0]["tool"]["driver"]["rules"]
    assert any(any(t.startswith("external/owasp-asi/") for t in r["properties"]["tags"]) for r in rules)

    # Direct helper check
    inv = build_inventory([REPO_ROOT / "benchmarks" / "clean" / "openai_modern.py"], root_dir=REPO_ROOT)
    rendered = render_html_report(ScanReport(files_scanned=1), inventory=inv, chains=[], posture=compute_asi_posture(ScanReport(files_scanned=1)))
    assert "100/100" in rendered
    assert build_sarif_report(ScanReport(files_scanned=0))["version"] == "2.1.0"
