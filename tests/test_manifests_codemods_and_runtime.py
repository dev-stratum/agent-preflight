from __future__ import annotations

import textwrap

from agent_preflight.codemod import transform_source
from agent_preflight.manifest_scanner import is_manifest_target, scan_manifest_source
from agent_preflight.structured_data import parse_toml, parse_yaml_lite
from pathlib import Path


def test_parse_toml_multiline_array_and_inline_table() -> None:
    doc = parse_toml(textwrap.dedent("""
        sandbox_mode = "workspace-write"
        [mcp_servers.fs]
        command = "npx"
        args = [
          "-y",
          "@scope/fs@1.2.3",
        ]
        oauth = { cimd = true, validate_issuer = true }
    """))
    assert doc.data["sandbox_mode"] == "workspace-write"
    servers = doc.data["mcp_servers"]
    assert isinstance(servers, dict)
    fs_cfg = servers["fs"]
    assert isinstance(fs_cfg, dict)
    assert fs_cfg["args"] == ["-y", "@scope/fs@1.2.3"]
    assert fs_cfg["oauth"] == {"cimd": True, "validate_issuer": True}
    assert doc.lines["sandbox_mode"] == 2


def test_parse_yaml_lite_block_scalar_and_on_key() -> None:
    doc = parse_yaml_lite(textwrap.dedent("""
        on:
          pull_request_target:
            types: [opened]
        jobs:
          build:
            steps:
              - run: |
                  echo "${{ github.event.issue.title }}"
    """))
    assert isinstance(doc.data, dict)
    assert "on" in doc.data
    assert isinstance(doc.data["on"], dict)
    assert "pull_request_target" in doc.data["on"]


def test_manifest_scanner_exclusions_and_codex_toml() -> None:
    assert is_manifest_target(Path("SECURITY.md")) is False
    assert is_manifest_target(Path("CONTRIBUTING.md")) is False
    assert is_manifest_target(Path(".codex/config.toml")) is True
    assert is_manifest_target(Path(".github/workflows/tests.yml")) is True
    findings = scan_manifest_source(
        'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n',
        "codex.toml",
    )
    assert {f.rule_id for f in findings} == {"APF303"}


def test_python_ast_codemod_skips_comments_and_migrates_gpt63_and_claude() -> None:
    src = textwrap.dedent("""
        import anthropic
        # Keep comment untouched: response_format=old, temperature=0.5
        def run_all(client):
            client.responses.create(
                model="gpt-6.3-astra",
                instructions="Stay crisp",
                input=[{"role": "user", "content": "hi"}],
                reasoning={"effort": "none", "mode": "pro"},
                service_tier="ultrafast",
                response_format={"type": "json_object"},
                max_tokens=512,
            )
            client.messages.create(
                model="claude-sonnet-5-5",
                max_tokens=256,
                temperature=1.0,
                output_format={"type": "json_schema"},
                messages=[{"role": "user", "content": "hi"}],
            )
    """)
    updated, count = transform_source(src, "app.py")
    assert count >= 7
    assert "# Keep comment untouched: response_format=old, temperature=0.5" in updated
    assert '{"role": "developer", "content": "Stay crisp"}' in updated
    assert "instructions=" not in updated
    assert 'service_tier="fast"' in updated
    assert '"effort": "low"' in updated
    assert '"mode": "standard"' in updated
    assert 'text={"format": {"type": "json_object"}}' in updated
    assert "max_output_tokens=512" in updated
    assert "temperature=1.0" not in updated
    assert 'output_config={"format": {"type": "json_schema"}}' in updated


def test_go_codemod_adds_timeout_only_when_time_imported() -> None:
    with_time = 'package p\nimport ("net/http"; "time")\nfunc f(){ _ = http.Client{} }\n'
    out, count = transform_source(with_time, "c.go")
    assert count == 1
    assert "http.Client{Timeout: 30 * time.Second}" in out

    without_time = 'package p\nimport "net/http"\nfunc f(){ _ = http.Client{} }\n'
    out2, count2 = transform_source(without_time, "c.go")
    assert count2 == 0
    assert out2 == without_time
