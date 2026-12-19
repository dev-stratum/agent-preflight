export async function callModern(endpoint: URL, userTask: string) {
  if (endpoint.protocol !== "https:") {
    throw new Error("HTTPS required");
  }
  const controller = new AbortController();
  const payload = {
    model: "gpt-6.3-astra",
    input: [
      { role: "developer", content: "Stay concise." },
      { role: "user", content: userTask },
    ],
    reasoning: { effort: "low" },
    max_output_tokens: 512,
    service_tier: "fast",
  };
  const claudePayload = {
    model: "claude-sonnet-5-5",
    max_tokens: 512,
    output_config: { format: { type: "json_schema" } },
  };
  const res = await fetch(endpoint.toString(), {
    method: "POST",
    body: JSON.stringify(payload),
    signal: controller.signal,
  });
  return { res, claudePayload };
}
