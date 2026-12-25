from __future__ import annotations

import textwrap
from datetime import date
from pathlib import Path

from agent_preflight.models import TOOL_VERSION
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import match_retired_model

REPO_ROOT = Path(__file__).resolve().parent.parent
DEC_23_2026 = date(2026, 12, 23)


def test_openai_snapshot_dates_full_jan20_batch_and_image_replacements() -> None:
    early = match_retired_model("gpt-4o-2024-05-13", reference_date=DEC_23_2026)
    assert early is not None and early[1] == "2026-10-23" and early[2] == "shutdown"

    ft_early = match_retired_model("ft:gpt-4o-2024-05-13:acme:prod:1", reference_date=DEC_23_2026)
    assert ft_early is not None and ft_early[1] == "2026-10-23" and ft_early[2] == "shutdown"

    later = match_retired_model("gpt-4o-2024-08-06", reference_date=DEC_23_2026)
    assert later is not None and later[1] == "2027-01-14" and later[2] == "imminent"
    assert later[3].startswith("gpt-6-luna ")

    g51 = match_retired_model("gpt-5.1", reference_date=DEC_23_2026)
    assert g51 is not None and g51[3].startswith("gpt-6.2-sol ")

    for audio_id in ("gpt-audio-mini-2025-12-15", "gpt-4o-audio", "gpt-4o-mini-audio"):
        hit = match_retired_model(audio_id, reference_date=DEC_23_2026)
        assert hit is not None and hit[1] == "2027-01-20" and hit[3].startswith("gpt-audio-1.5 ")

    for rt_id in ("gpt-4o-realtime", "gpt-realtime-mini", "gpt-4o-mini-realtime"):
        hit = match_retired_model(rt_id, reference_date=DEC_23_2026)
        assert hit is not None and hit[1] == "2027-01-20"

    img1 = match_retired_model("gpt-image-1", reference_date=DEC_23_2026)
    assert img1 is not None and img1[3].startswith("gpt-image-2.5-sunburst ")
    img15 = match_retired_model("gpt-image-1.5", reference_date=DEC_23_2026)
    assert img15 is not None and img15[3].startswith("gpt-image-2.6-sunburst ")


def test_claude_between_tools_matrix_schema_stop_reason_and_thinking_delta() -> None:
    py_src = textwrap.dedent("""
        import anthropic
        EV = "thinking_delta"
        def run(c):
            c.messages.create(
                model="claude-sonnet-5-6",
                max_tokens=512,
                thinking={"type": "between_tools"},
                output_config={"format": {"type": "json_schema"}},
                messages=[{"role": "user", "content": "hi"}],
            )
            c.messages.create(
                model="claude-opus-5-5",
                max_tokens=512,
                thinking={"type": "between_tools"},
                messages=[{"role": "user", "content": "hi"}],
            )
    """)
    hits, _ = scan_python_source(py_src, "s56.py", reference_date=DEC_23_2026)
    bt_errors = [h for h in hits if h.rule_id == "APF009" and h.severity.value == "error" and "between_tools" in h.message]
    assert len(bt_errors) == 2
    assert any(h.rule_id == "APF009" and h.severity.value == "note" and "schema_enforcement_failed" in h.message for h in hits)
    assert any(h.rule_id == "APF009" and h.severity.value == "note" and "keepalives" in h.message for h in hits)

    py_55 = 'MODEL = "claude-sonnet-5-5"\nEV = "thinking_delta"\n'
    assert scan_python_source(py_55, "s55.py", reference_date=DEC_23_2026)[0] == []

    ts_bt = 'const a = { model: "claude-opus-5-5", max_tokens: 512, thinking: { type: "between_tools" } }; const b = { model: "claude-opus-5-6", max_tokens: 512, thinking: { type: "between_tools" } }; const ev = "thinking_delta";'
    ts_hits, _ = scan_clike_source(ts_bt, "s56.ts", lang="js", reference_date=DEC_23_2026)
    assert len([h for h in ts_hits if h.rule_id == "APF009" and h.severity.value == "error" and "between_tools" in h.message]) == 2
    assert any(h.rule_id == "APF009" and h.severity.value == "note" and "keepalives" in h.message for h in ts_hits)


def test_action_maps_github_format_and_readme_mentions_0150() -> None:
    action_txt = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert 'SUB_FMT="${APF_FORMAT}"' in action_txt
    assert 'SUB_FMT="markdown"' in action_txt

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "0.15.0" in readme
    assert f"@v{TOOL_VERSION}" in readme
    assert f"rev: v{TOOL_VERSION}" in readme
