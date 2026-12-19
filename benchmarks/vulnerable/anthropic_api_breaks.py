import anthropic
from claude_agent_sdk import ClaudeAgentOptions


def call_anthropic(prompt_text):
    client = anthropic.Anthropic()
    client.messages.create(
        model="claude-sonnet-4-5",
        output_format={"type": "json_schema"},
        temperature=1.0,
        messages=[
            {"role": "user", "content": prompt_text},
            {"role": "assistant", "content": "{"},
        ],
    )
    client.messages.create(
        model="claude-opus-4-8",
        max_tokens=512,
        speed="fast",
        messages=[{"role": "user", "content": prompt_text}],
    )
    return ClaudeAgentOptions(permission_mode="bypassPermissions")
