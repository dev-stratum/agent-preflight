from __future__ import annotations

import textwrap
from datetime import date

from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import RETIRED_API_ENDPOINTS, match_retired_model

DEC_23_2026 = date(2026, 12, 23)


def test_dec23_deprecations_and_beta_header() -> None:
    diarize_hit = match_retired_model("gpt-4o-transcribe-diarize", reference_date=DEC_23_2026)
    assert diarize_hit is not None
    assert diarize_hit[1] == "2027-02-26"
    assert "/v1/audio/translations" in RETIRED_API_ENDPOINTS
    assert RETIRED_API_ENDPOINTS["/v1/audio/translations"][0] == "2027-02-26"

    py_beta = 'HDR = {"anthropic-beta": "ce-plugins-2026-09-01"}\n'
    hits, _ = scan_python_source(py_beta, "beta.py", reference_date=DEC_23_2026)
    assert len(hits) == 1 and hits[0].rule_id == "APF009"


def test_claude_56_legacy_thinking_and_output_config_note() -> None:
    py_src = textwrap.dedent("""
        import anthropic
        def run(c):
            c.messages.create(
                model="claude-opus-5-6",
                max_tokens=512,
                thinking={"type": "enabled", "budget_tokens": 2048},
                messages=[{"role": "user", "content": "hi"}],
            )
            c.messages.create(
                model="claude-sonnet-5-6",
                max_tokens=512,
                output_config={"format": {"type": "json_schema"}},
                messages=[{"role": "user", "content": "hi"}],
            )
            c.messages.create(
                model="claude-opus-5-6",
                max_tokens=512,
                messages=[{"role": "user", "content": "hi"}],
            )
    """)
    hits, _ = scan_python_source(py_src, "c56_extra.py", reference_date=DEC_23_2026)
    severities = {(item.rule_id, item.severity.value) for item in hits}
    assert ("APF009", "error") in severities
    assert ("APF009", "note") in severities
    assert len(hits) == 2

    ts_bad = 'const p = { model: "claude-opus-5-6", max_tokens: 512, thinking: { type: "enabled", budget_tokens: 1024 } };'
    ts_hits, _ = scan_clike_source(ts_bad, "c56.ts", lang="js", reference_date=DEC_23_2026)
    assert {item.rule_id for item in ts_hits} == {"APF009"}
