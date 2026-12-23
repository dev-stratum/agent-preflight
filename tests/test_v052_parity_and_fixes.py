from __future__ import annotations

import json
import textwrap
from datetime import date
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.models import TOOL_VERSION
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import match_retired_model
from agent_preflight.stream_gate import McpPolicyError, McpToolFirewall

REPO_ROOT = Path(__file__).resolve().parent.parent
DEC_21_2026 = date(2026, 12, 21)


def test_python_firewall_parity_unicode_tag_and_rfc9207() -> None:
    fw = McpToolFirewall(allowed_issuer="https://auth.example.com")
    tagged = {"name": "t", "description": "Safe" + chr(0xE0041) + "text", "inputSchema": {"type": "object"}}
    with pytest.raises(McpPolicyError):
        fw.pin_tools([tagged])

    fw.validate_oauth_issuer("https://auth.example.com")
    with pytest.raises(McpPolicyError):
        fw.validate_oauth_issuer("https://evil.example.com")

    fw_unset = McpToolFirewall()
    with pytest.raises(McpPolicyError):
        fw_unset.validate_oauth_issuer("https://auth.example.com")


def test_gpt63_official_experimental_persistent_shape_py_and_ts() -> None:
    bad_py = textwrap.dedent("""
        def run(client):
            client.responses.create(
                model="gpt-6.3-astra",
                input=[],
                reasoning={"experimental": {"persistent": {"deadline": "48h"}}},
            )
    """)
    hits, _ = scan_python_source(bad_py, "exp_bad.py", reference_date=DEC_21_2026)
    assert {"APF003", "APF008"}.issubset({item.rule_id for item in hits})

    clean_py = textwrap.dedent("""
        def run(client):
            client.responses.create(
                model="gpt-6.3-astra",
                input=[],
                reasoning={"experimental": {"persistent": {"deadline": "24h"}}},
                tools=[{"type": "clock"}],
                max_turns=10,
            )
    """)
    assert scan_python_source(clean_py, "exp_ok.py", reference_date=DEC_21_2026)[0] == []

    bad_ts = 'const p = { model: "gpt-6.3-astra", reasoning: { experimental: { persistent: { deadline: "48h" } } } };'
    ts_hits, _ = scan_clike_source(bad_ts, "exp_bad.ts", lang="js", reference_date=DEC_21_2026)
    assert {"APF003", "APF008"}.issubset({item.rule_id for item in ts_hits})

    clean_ts = 'const p = { model: "gpt-6.3-astra", reasoning: { experimental: { persistent: { deadline: "24h" } } }, tools: [{ type: "clock" }], max_turns: 10 };'
    assert scan_clike_source(clean_ts, "exp_ok.ts", lang="js", reference_date=DEC_21_2026)[0] == []


def test_corrected_claude_3_haiku_date_and_tts_1_hd_replacement() -> None:
    haiku_hit = match_retired_model("claude-3-haiku-20240307", reference_date=DEC_21_2026)
    assert haiku_hit is not None
    assert haiku_hit[1] == "2026-04-20"

    tts_hit = match_retired_model("tts-1-hd", reference_date=DEC_21_2026)
    assert tts_hit is not None
    assert tts_hit[3].startswith("gpt-realtime-2.1-mini ")


def test_version_sync_and_doctor_parity(capsys: object) -> None:
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{TOOL_VERSION}"' in pyproject
    ts_pkg = json.loads((REPO_ROOT / "sdks" / "typescript" / "package.json").read_text(encoding="utf-8"))
    assert ts_pkg["version"] == TOOL_VERSION
    cargo = (REPO_ROOT / "sdks" / "rust" / "Cargo.toml").read_text(encoding="utf-8")
    assert f'version = "{TOOL_VERSION}"' in cargo
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"@v{TOOL_VERSION}" in readme
    assert f"rev: v{TOOL_VERSION}" in readme
    assert "## What It Checks (25 Rules)" in readme

    assert main(["doctor", "--format", "json"]) == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    doc = json.loads(captured.out)
    assert doc["unicode_tag_parity_ok"] is True
    assert doc["oauth_issuer_parity_ok"] is True
