def run_legacy_assets(client, user_prompt):
    client.responses.create(
        model="ft:gpt-4o-2024-08-06:acme:prod:abc123",
        input=[{"role": "user", "content": user_prompt}],
    )
    client.images.generate(model="dall-e-3", prompt=user_prompt)
    client.responses.create(
        model="gpt-6.3-astra",
        input=[{"role": "user", "content": user_prompt}],
        reasoning={"mode": "persistent", "effort": "medium"},
    )
