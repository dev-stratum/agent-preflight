from __future__ import annotations

import textwrap
from datetime import date

from agent_preflight.js_scanner import scan_js_source
from agent_preflight.models import Severity
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.rules import ModelRetirement, resolve_retirement_status


def test_date_aware_lifecycle_resolution_and_anthropic_rules() -> None:
    record = ModelRetirement("o3-pro", "2026-12-11", "imminent", "gpt-6.2-astra", Severity.ERROR)
    st_before, sev_before = resolve_retirement_status(record, reference_date=date(2026, 12, 10))
    st_on, sev_on = resolve_retirement_status(record, reference_date=date(2026, 12, 11))
    assert (st_before, sev_before) == ("imminent", Severity.ERROR)
    assert (st_on, sev_on) == ("shutdown", Severity.ERROR)

    source = textwrap.dedent(
        """
        client.responses.create(model="o3-pro", input="hi")
        client.responses.create(model="gpt-5.3-codex", input="hi")
        anthropic_client.messages.create(model="claude-3-5-sonnet-20241022", max_tokens=200, messages=[])
        anthropic_client.messages.create(model="claude-sonnet-4-6", output_format={"type": "json_schema"}, messages=[])
        """
    ).lstrip("\n")
    findings, _ = scan_python_source(source, "app.py", reference_date=date(2026, 12, 11))
    assert len([f for f in findings if f.rule_id == "APF001"]) == 3
    assert any(f.rule_id == "APF003" and "output_config" in f.message for f in findings)
    assert any(f.rule_id == "APF004" and "max_tokens" in f.message for f in findings)


def test_python_gpt62_agents_sdk_and_unbounded_loops() -> None:
    source = textwrap.dedent(
        """
        model_id = "gpt-6.2-sol"
        client.chat.completions.create(model=model_id, tools=[{"type": "function"}], messages=[])
        client.responses.create(
            model="gpt-6.2-astra",
            reasoning={"effort": "none"},
            temperature=0.4,
            service_tier="flex",
            response_format={"type": "json_object"},
            max_tokens=1024,
            prompt_cache_retention="24h",
            messages=[{"role": "user", "content": "hi"}],
        )
        t = codex_tool(name="codex")
        a = Agent(name="helper", instructions="Help")
        while True:
            Runner.run_sync(a, "loop")
        """
    ).lstrip("\n")
    findings, _ = scan_python_source(source, "migrate.py")
    assert {"APF002", "APF003", "APF004", "APF006", "APF008", "APF104"} <= {f.rule_id for f in findings}


def test_python_taint_flows_and_sanitizers() -> None:
    bad_source = textwrap.dedent(
        """
        import sqlite3, subprocess
        from pathlib import Path

        def handle(cmd, query, file_path, target_url):
            wrapped = f"echo {cmd}"
            subprocess.run(wrapped, shell=True)
            eval(cmd)
            sqlite3.connect("db").execute(f"SELECT * FROM items WHERE q = {query}")
            Path(file_path).read_text()
            requests.get(target_url)
        """
    ).lstrip("\n")
    findings, _ = scan_python_source(bad_source, "taint.py")
    assert {"APF201", "APF202", "APF203", "APF204"} <= {f.rule_id for f in findings}
    apf201 = [f for f in findings if f.rule_id == "APF201"][0]
    assert len(apf201.taint_trace) >= 2

    safe_source = textwrap.dedent(
        """
        import shlex, subprocess
        from pathlib import Path
        from urllib.parse import urlparse

        def handle_safe(cmd, file_path, target_url):
            safe_cmd = shlex.quote(cmd)
            subprocess.run(safe_cmd, shell=True)
            base = Path("./workspace").resolve()
            resolved = (base / file_path).resolve()
            resolved.relative_to(base)
            resolved.read_text()
            if urlparse(target_url).netloc == "api.example.com":
                requests.get(target_url)
        """
    ).lstrip("\n")
    safe_findings, _ = scan_python_source(safe_source, "safe_taint.py")
    assert not any(f.rule_id in {"APF201", "APF202", "APF203", "APF204"} for f in safe_findings)


def test_python_safe_patterns_abstract_classes_and_suppressions() -> None:
    source = textwrap.dedent(
        """
        from abc import ABC, abstractmethod
        DEPRECATED_MODELS = {"o3-pro", "gpt-5-pro", "gpt-5.1"}
        class Base(ABC):
            @abstractmethod
            def run(self) -> None:
                raise NotImplementedError
        def safe(history):
            history.append({"role": "user", "content": "hi"})
            # preflight: ignore[APF001]
            legacy_model = "gpt-5.1"
            try:
                step()
            except ValueError:  # preflight: ignore
                pass
            return legacy_model
        """
    ).lstrip("\n")
    findings, suppressed = scan_python_source(source, "safe.py")
    assert findings == []
    assert suppressed == 2


def test_typescript_taint_agents_sdk_and_suppressions() -> None:
    ts_bad = textwrap.dedent(
        """
        async function runAgent(cmd: string, filePath: string, targetUrl: string, messages: any[]) {
          const callerTimeoutMs = 5000;
          await client.chat.completions.create({ model: "gpt-6.2-sol", tools: [{ type: "function" }], messages });
          await client.responses.create({
            model: "gpt-6.2-astra",
            reasoning: { effort: "none" },
            response_format: { type: "json_object" },
            max_tokens: 800,
            instructions: "Hi",
            input: messages,
          });
          const c = codexTool({ name: "c" });
          exec(cmd);
          eval(cmd);
          fs.readFileSync(filePath);
          await fetch(targetUrl, { signal: AbortSignal.timeout(15000) });
          try { await work(); } catch (err) {}
          throw new Error("Not implemented");
        }
        """
    ).lstrip("\n")
    findings, _ = scan_js_source(ts_bad, "agent.tsx")
    assert {"APF002", "APF003", "APF004", "APF006", "APF008", "APF101", "APF102", "APF103", "APF201", "APF202", "APF203", "APF204"} <= {f.rule_id for f in findings}


def test_go_and_rust_scanners_and_taint() -> None:
    go_bad = textwrap.dedent(
        """
        package main
        func runTool(cmd string, filePath string, targetURL string) {
            c := &http.Client{}
            _ = os.WriteFile(filePath, []byte("x"), 0644)
            exec.Command("sh", "-c", cmd)
            _, _ = os.ReadFile(filePath)
            http.Get(targetURL)
            if err != nil {}
            req := map[string]any{"model": "o3-pro", "max_input_tokens": 300000}
            _ = req
            _ = c
        }
        """
    ).lstrip("\n")
    go_findings, _ = scan_clike_source(go_bad, "server.go", lang="go")
    assert {"APF001", "APF007", "APF101", "APF102", "APF201", "APF203", "APF204"} <= {f.rule_id for f in go_findings}

    rust_bad = textwrap.dedent(
        """
        fn run_worker<'a>(cmd: &'a str, file_path: &'a str, url: &'a str) {
            let model = "gpt-5-pro";
            let val = parse_json().unwrap();
            Command::new("sh").arg("-c").arg(cmd);
            let _ = std::fs::read_to_string(file_path);
            reqwest::get(url);
            todo!("finish later");
        }

        #[cfg(test)]
        mod tests {
            #[test]
            fn ok_in_test() {
                let x = Some(1).unwrap();
            }
        }
        """
    ).lstrip("\n")
    rust_findings, _ = scan_clike_source(rust_bad, "worker.rs", lang="rust")
    assert {"APF001", "APF101", "APF102", "APF103", "APF104", "APF201", "APF203", "APF204"} <= {f.rule_id for f in rust_findings}
    assert not any(f.line > 10 for f in rust_findings)
