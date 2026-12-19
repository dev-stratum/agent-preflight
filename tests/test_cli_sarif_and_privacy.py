from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

from agent_preflight.cli import _find_project_config, _parse_unified_diff_hunks, main

REPO_ROOT = Path(__file__).resolve().parent.parent
BANNED_NETWORK_AND_311_IMPORTS = {
    "urllib", "http", "socket", "ftplib", "smtplib",
    "requests", "httpx", "aiohttp", "tomllib",
}
ALLOWED_EMAILS = {
    "335769801+dev-stratum@users.noreply.github.com",
}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
REAL_SK_RE = re.compile(r"\b" + "sk" + r"-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b")
BANNED_PATHS = (
    f"C:{chr(92)}",
    f"D:{chr(92)}",
    f"{chr(47)}home{chr(47)}",
    f"{chr(47)}Users{chr(47)}",
    "%" + "USERPROFILE" + "%",
)


def test_dogfood_repo_zero_findings_and_zero_network_or_third_party_imports() -> None:
    py_typed = REPO_ROOT / "src" / "agent_preflight" / "py.typed"
    assert py_typed.read_bytes() == b"\n"

    src_dir = REPO_ROOT / "src" / "agent_preflight"
    for py_file in sorted(src_dir.glob("*.py")):
        raw_src = py_file.read_text(encoding="utf-8")
        assert "StrEnum" not in raw_src, f"Python 3.11+ StrEnum found in {py_file.name}"
        assert "datetime.UTC" not in raw_src, f"Python 3.11+ datetime.UTC found in {py_file.name}"
        tree = ast.parse(raw_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top not in BANNED_NETWORK_AND_311_IMPORTS, f"Banned import {top} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                assert top not in BANNED_NETWORK_AND_311_IMPORTS, f"Banned import {top} in {py_file.name}"

    rc = main([
        "--fail-on", "note",
        "--format", "text",
        str(REPO_ROOT / "src"),
        str(REPO_ROOT / "integrations"),
        str(REPO_ROOT / "AGENTS.md"),
        str(REPO_ROOT / "SECURITY.md"),
        str(REPO_ROOT / "CONTRIBUTING.md"),
        str(REPO_ROOT / ".codex"),
        str(REPO_ROOT / ".github" / "workflows"),
    ])
    assert rc == 0


def test_repository_zero_pii_and_zero_machine_path_leaks() -> None:
    roots = [
        REPO_ROOT / "src",
        REPO_ROOT / "tests",
        REPO_ROOT / "benchmarks",
        REPO_ROOT / "integrations",
        REPO_ROOT / ".github",
        REPO_ROOT / ".codex",
    ]
    files_to_check: list[Path] = []
    for top_item in REPO_ROOT.iterdir():
        if top_item.is_file() and top_item.name != "v030_full.txt":
            files_to_check.append(top_item)
    for folder in roots:
        if not folder.exists():
            continue
        for sub in folder.rglob("*"):
            if not sub.is_file():
                continue
            if any(part == "__pycache__" or part.endswith(".egg-info") for part in sub.parts):
                continue
            files_to_check.append(sub)

    for item in files_to_check:
        try:
            content = item.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for marker in BANNED_PATHS:
            assert marker not in content, f"Banned path marker {marker!r} in {item}"
        assert REAL_SK_RE.search(content) is None, f"Literal secret pattern in {item}"
        for email in EMAIL_RE.findall(content):
            if email.endswith("@example.com") or email in ALLOWED_EMAILS:
                continue
            raise AssertionError(f"Unexpected email {email!r} in {item}")


def test_parent_walk_preflight_config_and_hunk_parser(tmp_path: Path) -> None:
    (tmp_path / ".preflight.json").write_text('{"fail_on": "warning"}', encoding="utf-8")
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    assert _find_project_config(nested) == (tmp_path / ".preflight.json").resolve()

    diff_txt = "\n".join([
        "+++ b/src/demo.py",
        "@@ -4,0 +5,2 @@ def fn():",
        "+line5",
        "+line6",
    ])
    hunks = _parse_unified_diff_hunks(diff_txt)
    assert hunks == {"src/demo.py": {5, 6}}


def test_hunk_level_staged_diff_ignores_untouched_lines(tmp_path: Path, monkeypatch: object) -> None:
    subprocess.run(["git", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "dev-stratum"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "335769801+dev-stratum@users.noreply.github.com"],
        cwd=str(tmp_path),
        check=True,
        capture_output=True,
    )
    target = tmp_path / "app.py"
    target.write_text('import os\ndef old(cmd):\n    os.system(cmd)\n\ndef safe():\n    return 1\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)

    # Modify ONLY the safe function; old untouched APF201 must not fail --staged.
    target.write_text('import os\ndef old(cmd):\n    os.system(cmd)\n\ndef safe():\n    return 2\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(tmp_path), check=True, capture_output=True)
    monkeypatch.chdir(tmp_path)  # type: ignore[attr-defined]
    assert main(["--staged", "--fail-on", "error", "."]) == 0
