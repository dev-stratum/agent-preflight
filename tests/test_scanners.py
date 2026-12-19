from __future__ import annotations

import textwrap
from datetime import date
from pathlib import Path

from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import match_retired_model, resolve_retirement_status

DEC_19_2026 = date(2026, 12, 19)


def test_retirement_dates_openai_and_anthropic() -> None:
    status_o3, sev_o3, _ = resolve_retirement_status("2026-12-11", DEC_19_2026)
    assert status_o3 == "shutdown"
    assert sev_o3.value == "error"

    status_4o, sev_4o, days_4o = resolve_retirement_status("2027-01-14", DEC_19_2026)
    assert status_4o == "imminent"
    assert sev_4o.value == "warning"
    assert days_4o == 26

    hit_sonnet = match_retired_model("claude-sonnet-4-5-20250929", reference_date=DEC_19_2026)
    assert hit_sonnet is not None
    assert hit_sonnet[2] == "shutdown"

    hit_opus45 = match_retired_model("claude-opus-4-5", reference_date=DEC_19_2026)
    assert hit_opus45 is not None
    assert hit_opus45[2] == "deprecated"

    # Must not falsely match active newer releases.
    assert match_retired_model("claude-opus-4-6", reference_date=DEC_19_2026) is None
    assert match_retired_model("claude-sonnet-5-5", reference_date=DEC_19_2026) is None
    assert match_retired_model("gpt-6.3-astra", reference_date=DEC_19_2026) is None


def test_gpt63_instructions_and_luna_hard_negative() -> None:
    bad_src = textwrap.dedent("""
        def run(client):
            client.responses.create(
                model="gpt-6.3-astra",
                instructions="System prompt",
                input=[{"role": "user", "content": "hi"}],
                reasoning={"mode": "pro", "effort": "none"},
                service_tier="ultrafast",
            )
    """)
    findings, _ = scan_python_source(bad_src, "app.py", reference_date=DEC_19_2026)
    ids = {item.rule_id for item in findings}
    assert {"APF003", "APF006"}.issubset(ids)

    good_luna = textwrap.dedent("""
        def run(client):
            return client.chat.completions.create(
                model="gpt-6-luna",
                messages=[{"role": "user", "content": "hi"}],
                tools=[{"type": "function"}],
                reasoning_effort="none",
            )
    """)
    clean_findings, _ = scan_python_source(good_luna, "luna.py", reference_date=DEC_19_2026)
    assert clean_findings == []


def test_anthropic_2026_10_21_and_secret_detection() -> None:
    dummy_key = "sk-" + "ant-" + "dummy" + "0000000000000"
    src = textwrap.dedent(f"""
        import anthropic
        KEY = "{dummy_key}"
        def run(c):
            c.messages.create(
                model="claude-sonnet-5-5",
                max_tokens=256,
                temperature=1.0,
                output_format={{"type": "json_schema"}},
                messages=[
                    {{"role": "user", "content": [{{"type": "text", "text": "x", "citations": ["c1"]}}]}},
                    {{"role": "assistant", "content": [{{"type": "document"}}]}},
                ],
            )
    """)
    findings, _ = scan_python_source(src, "claude_app.py", reference_date=DEC_19_2026)
    ids = {item.rule_id for item in findings}
    assert {"APF003", "APF009", "APF302"}.issubset(ids)


def test_cross_file_constants_and_taint_flow(tmp_path: Path) -> None:
    consts = tmp_path / "models.py"
    consts.write_text('LEGACY_MODEL = "gpt-5.1"\n', encoding="utf-8")
    sink = tmp_path / "sink_mod.py"
    sink.write_text("import os\ndef exec_it(shell_val):\n    return os.system(shell_val)\n", encoding="utf-8")
    caller = tmp_path / "caller.py"
    caller.write_text(
        textwrap.dedent("""
            from models import LEGACY_MODEL
            from sink_mod import exec_it
            def handle(command, client):
                client.responses.create(model=LEGACY_MODEL, input=[])
                return exec_it(command)
        """),
        encoding="utf-8",
    )
    graph = ProjectSymbolGraph.build([consts, sink, caller], root_dir=tmp_path)
    s_vars, n_vars, sums = graph.resolve_for_file(caller)
    findings, _ = scan_python_source(
        caller.read_text(encoding="utf-8"),
        caller.as_posix(),
        initial_str_vars=s_vars,
        initial_num_vars=n_vars,
        callee_summaries=sums,
        reference_date=DEC_19_2026,
    )
    ids = {item.rule_id for item in findings}
    assert {"APF001", "APF201"}.issubset(ids)
    taint_finding = next(item for item in findings if item.rule_id == "APF201")
    assert any("sink_mod.py" in hop.file_path for hop in taint_finding.taint_hops)


def test_polyglot_rust_lifetime_and_go_receiver() -> None:
    rs_src = "pub fn pick<'a>(input_val: &'a str) -> Result<&'a str, &'static str> { Ok(input_val) }\n"
    rs_findings, _ = scan_clike_source(rs_src, "lib.rs", lang="rs", reference_date=DEC_19_2026)
    assert rs_findings == []

    go_src = textwrap.dedent("""
        package demo
        import "os/exec"
        func (s *Svc) Run(cmd string) {
            c := exec.Command(cmd)
            _ = c
        }
    """)
    go_findings, _ = scan_clike_source(go_src, "svc.go", lang="go", reference_date=DEC_19_2026)
    ids = {item.rule_id for item in go_findings}
    assert "APF201" in ids
    assert "APF102" not in ids


def test_middleware_comparison_does_not_false_positive_mcp_session_id() -> None:
    src = textwrap.dedent("""
        def reject_legacy(header_name):
            if header_name.lower() == "mcp-session-id":
                raise ValueError("deprecated")
    """)
    findings, _ = scan_python_source(src, "mw.py", reference_date=DEC_19_2026)
    assert findings == []
