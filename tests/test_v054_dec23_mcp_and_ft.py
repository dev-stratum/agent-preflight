from __future__ import annotations

import textwrap
from datetime import date

from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import RETIRED_API_ENDPOINTS

DEC_23_2026 = date(2026, 12, 23)


def test_mcp_2026_removed_rpcs_py_ts_and_middleware_guard() -> None:
    py_bad = 'REQ = {"method": "logging/setLevel"}\nREQ2 = {"method": "notifications/initialized"}\nREQ3 = {"method": "resources/subscribe"}\n'
    hits, _ = scan_python_source(py_bad, "mcp_bad.py", reference_date=DEC_23_2026)
    assert len(hits) == 3 and {item.rule_id for item in hits} == {"APF306"}

    py_mw = 'def check(m):\n    if m == "logging/setLevel":\n        raise ValueError("removed")\n'
    assert scan_python_source(py_mw, "mw.py", reference_date=DEC_23_2026)[0] == []

    ts_bad = 'const msg = { method: "notifications/roots/list_changed" };'
    ts_hits, _ = scan_clike_source(ts_bad, "mcp_bad.ts", lang="js", reference_date=DEC_23_2026)
    assert {item.rule_id for item in ts_hits} == {"APF306"}


def test_openai_self_serve_finetuning_shutdown() -> None:
    assert "/v1/fine_tuning/jobs" in RETIRED_API_ENDPOINTS
    assert RETIRED_API_ENDPOINTS["/v1/fine_tuning/jobs"][0] == "2026-12-15"

    py_ft = textwrap.dedent("""
        def start(client):
            return client.fine_tuning.jobs.create(training_file="file-1", model="gpt-4o-mini")
    """)
    hits, _ = scan_python_source(py_ft, "ft.py", reference_date=DEC_23_2026)
    assert any(item.rule_id == "APF001" and "fine_tuning.jobs.create" in item.message for item in hits)


def test_anthropic_x_api_key_scoping_and_bedrock_mantle_note() -> None:
    generic = 'HEADERS = {"X-Api-Key": env_val}\n'
    assert scan_python_source(generic, "generic.py", reference_date=DEC_23_2026)[0] == []

    anth = textwrap.dedent("""
        import anthropic
        HEADERS = {"X-Api-Key": env_val}
        def call(c):
            ep = "bedrock-mantle"
            return c.messages.create(model="claude-opus-5-6", max_tokens=256, messages=[{"role": "user", "content": ep}])
    """)
    hits, _ = scan_python_source(anth, "anth.py", reference_date=DEC_23_2026)
    assert len(hits) == 2 and {item.rule_id for item in hits} == {"APF009"}
    assert {item.severity.value for item in hits} == {"note"}
