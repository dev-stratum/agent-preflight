async function runSafe(history: any[]) {
  history.push({ role: "user", content: "hi" });
  await client.responses.create({
    model: "gpt-6.2-astra",
    reasoning: { effort: "low" },
    text: { format: { type: "json_object" } },
    max_output_tokens: 1024,
    prompt_cache_options: { ttl: "30m" },
    input: [{ role: "developer", content: "Static prompt" }, ...history],
  });
}
