from __future__ import annotations

from pathlib import Path

from agent_preflight.cli import main
from agent_preflight.models import TOOL_VERSION
from agent_preflight.structured_data import parse_yaml_lite

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_docs_and_pyproject_consistency() -> None:
    contrib = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "APF308" in contrib
    assert "APF306" not in contrib
    assert "src integrations sdks" in contrib

    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "Changelog =" in pyproject

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Limitations & Non-Goals" in readme
    assert "cs dependency alerts" in readme
    assert f"@v{TOOL_VERSION}" in readme
    assert f"rev: v{TOOL_VERSION}" in readme

    skill = (REPO_ROOT / ".codex" / "skills" / "agent-preflight" / "SKILL.md").read_text(encoding="utf-8")
    assert "posture --format markdown" in skill
    assert "cyclonedx" in skill


def test_action_and_release_workflows_valid() -> None:
    action_raw = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    action_doc = parse_yaml_lite(action_raw)
    assert isinstance(action_doc.data, dict)
    for key in ("command", "bundle-out", "verify-deny-diff", "no-config"):
        assert key in action_raw
    for out_key in ("owasp-asi-score", "owasp-asi-grade"):
        assert out_key in action_raw

    rel_raw = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "\t" not in rel_raw
    rel_doc = parse_yaml_lite(rel_raw)
    assert isinstance(rel_doc.data, dict) and "jobs" in rel_doc.data
    assert "SHA256SUMS.txt" in rel_raw
    assert "aibom.cdx.json" in rel_raw
    assert "owasp-asi-scorecard.md" in rel_raw


def test_github_output_includes_owasp_asi_score_and_grade(tmp_path: Path) -> None:
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("def add(x: int, y: int) -> int:\n    return x + y\n", encoding="utf-8")
    gh_out = tmp_path / "gh_out.txt"
    rc = main(["--no-config", "--format", "github", "--github-output", str(gh_out), str(clean_file)])
    assert rc == 0
    written = gh_out.read_text(encoding="utf-8")
    assert "owasp_asi_score=100" in written
    assert "owasp_asi_grade=A" in written
