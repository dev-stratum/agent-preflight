from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_gitattributes_hides_sdk_manifest_noise_from_linguist() -> None:
    ga = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "sdks/**/*.json -linguist-detectable" in ga
    assert "sdks/**/*.toml -linguist-detectable" in ga
    assert "sdks/**/*.mod -linguist-detectable" in ga


def test_sdks_readme_and_crisp_main_readme_hero() -> None:
    sdks_md = (REPO_ROOT / "sdks" / "README.md").read_text(encoding="utf-8")
    assert "TypeScript" in sdks_md and "Go" in sdks_md and "Rust" in sdks_md
    assert "npm install" not in sdks_md.lower()
    assert "cargo add" not in sdks_md.lower()

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    blocks = readme.split("\n\n")
    tagline = blocks[2]
    assert len(tagline) < 120
    assert "**" not in tagline
    assert "## At a Glance" in readme
    assert "sdks/README.md" in readme
