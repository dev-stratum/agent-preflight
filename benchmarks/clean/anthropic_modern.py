import anthropic


def call_claude_modern(user_text):
    client = anthropic.Anthropic()
    return client.messages.create(
        model="claude-sonnet-5-5",
        max_tokens=1024,
        output_config={"format": {"type": "json_schema"}},
        messages=[{"role": "user", "content": user_text}],
    )
