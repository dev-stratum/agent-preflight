import os
import subprocess
import requests


def legacy_openai(client, cmd, body, file_path, url, messages):
    client.chat.completions.create(model="gpt-4o", messages=messages)
    client.chat.completions.create(
        model="gpt-6.2-astra",
        messages=messages,
        tools=[{"type": "function"}],
    )
    client.responses.create(
        model="gpt-6.3-astra",
        instructions="Always be concise.",
        input=messages,
        reasoning={"effort": "none", "mode": "pro"},
        service_tier="ultrafast",
        temperature=0.4,
        response_format={"type": "json_object"},
        max_input_tokens=300000,
    )
    messages.pop(0)
    codex_tool()
    os.system(cmd)
    eval(body)
    open(file_path)
    requests.get(url)
    subprocess.run(["npx", "-y", "@scope/mcp-helper"])
    _tok = "ghp_000000000000000000000000000000000000"
    _ep = "http://mcp.example.com/rpc"
    try:
        return _tok + _ep
    except Exception:
        pass


def stub_step():
    pass


def forever_agent():
    while True:
        stub_step()
