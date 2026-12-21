from __future__ import annotations

import json
import textwrap
from datetime import date

from agent_preflight.extra_lang_scanner import scan_extra_language_source
from agent_preflight.manifest_scanner import scan_manifest_source
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import match_retired_model

DEC_21_2026 = date(2026, 12, 21)


def test_claude_56_always_on_thinking_and_haiku_55_cliff() -> None:
    py_src = textwrap.dedent("""
        import anthropic
        def run(c):
            c.messages.create(
                model="claude-opus-5-6",
                max_tokens=512,
                thinking={"type": "disabled"},
                messages=[{"role": "user", "content": "hi"}],
            )
            c.messages.create(
                model="claude-haiku-5-5",
                max_tokens=1024,
                max_input_tokens=150000,
                messages=[{"role": "user", "content": "hi"}],
            )
            c.messages.create(
                model="claude-haiku-5-5",
                max_tokens=1024,
                max_input_tokens=50000,
                messages=[{"role": "user", "content": "hi"}],
            )
    """)
    hits, _ = scan_python_source(py_src, "c56.py", reference_date=DEC_21_2026)
    ids = [item.rule_id for item in hits]
    assert ids.count("APF009") == 1
    assert ids.count("APF007") == 1

    ts_src = 'const p = { model: "claude-sonnet-5-6", max_tokens: 256, thinking: { type: "disabled" } };'
    ts_hits, _ = scan_clike_source(ts_src, "c56.ts", lang="js", reference_date=DEC_21_2026)
    assert {item.rule_id for item in ts_hits} == {"APF009"}


def test_gpt63_persistent_mode_effort_conflict() -> None:
    bad = textwrap.dedent("""
        def run(client):
            client.responses.create(
                model="gpt-6.3-astra",
                input=[],
                reasoning={"mode": "persistent", "effort": "medium"},
                max_turns=10,
            )
    """)
    hits, _ = scan_python_source(bad, "p.py", reference_date=DEC_21_2026)
    assert {item.rule_id for item in hits} == {"APF003"}

    good = textwrap.dedent("""
        def run(client):
            client.responses.create(
                model="gpt-6.3-astra",
                input=[],
                reasoning={"mode": "persistent"},
                max_turns=10,
            )
    """)
    clean_hits, _ = scan_python_source(good, "p_ok.py", reference_date=DEC_21_2026)
    assert clean_hits == []


def test_stale_anthropic_beta_headers_and_fail_open_opt_out() -> None:
    py_beta = 'HDR = {"anthropic-beta": "files-api-2025-04-14"}\nHDR2 = {"anthropic-beta": "skills-2025-10-02"}\n'
    py_hits, _ = scan_python_source(py_beta, "b.py", reference_date=DEC_21_2026)
    assert len(py_hits) == 2 and {item.rule_id for item in py_hits} == {"APF009"}

    cfg_hits = scan_manifest_source(
        json.dumps({"env": {"CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR": "1"}}),
        ".claude/settings.local.json",
    )
    assert {item.rule_id for item in cfg_hits} == {"APF307"}

    wf_hits = scan_manifest_source(
        "name: T\non: push\nenv:\n  CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR: '1'\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
        ".github/workflows/t.yml",
    )
    assert {item.rule_id for item in wf_hits} == {"APF307"}

    sh_hits = scan_extra_language_source("export CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1\n", "run.sh")
    assert {item.rule_id for item in sh_hits} == {"APF307"}


def test_updated_dec21_official_replacements() -> None:
    assert "gpt-6.1-terra" in (match_retired_model("gpt-5-mini", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
    assert "gpt-6.2-sol" in (match_retired_model("gpt-5-pro", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
    assert "gpt-live-transcribe" in (match_retired_model("whisper-1", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
    assert "gpt-audio-1.5" in (match_retired_model("gpt-audio", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
    assert "gpt-image-2.5-sunburst" in (match_retired_model("gpt-image-1.5", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
    assert "claude-sonnet-5-6" in (match_retired_model("claude-sonnet-4-5", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
    assert "claude-opus-5-6" in (match_retired_model("claude-opus-4-5", reference_date=DEC_21_2026) or ("", "", "", ""))[3]
