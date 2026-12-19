def run_modern(client, user_prompt):
    resp = client.responses.create(
        model="gpt-6.3-astra",
        input=[
            {"role": "developer", "content": "Be accurate and concise."},
            {"role": "user", "content": user_prompt},
        ],
        reasoning={"effort": "low"},
        max_output_tokens=1024,
        prompt_cache_options={"ttl": "30m"},
        service_tier="fast",
    )
    # Hard negative: gpt-6-luna allows tools on chat.completions with reasoning_effort="none".
    luna = client.chat.completions.create(
        model="gpt-6-luna",
        messages=[{"role": "user", "content": user_prompt}],
        tools=[{"type": "function"}],
        reasoning_effort="none",
    )
    return (resp, luna)
