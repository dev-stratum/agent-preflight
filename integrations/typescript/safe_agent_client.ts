export interface ResponseMessage {
  role: "developer" | "user" | "assistant";
  content: string;
}

export interface ResponsesPayload {
  model: string;
  input: ResponseMessage[];
  reasoning: { effort: "low" | "medium" | "high" | "xhigh" };
  max_output_tokens: number;
  text: { format: { type: "json_schema"; name: string; schema: Record<string, unknown> } };
  prompt_cache_options: { ttl: "30m" };
  service_tier: "fast";
}

export interface ClaudeMessagePayload {
  model: string;
  max_tokens: number;
  output_config: { format: { type: "json_schema"; schema: Record<string, unknown> } };
  messages: Array<{ role: "user" | "assistant"; content: string }>;
}

const DEFAULT_TIMEOUT_MS = 30_000;

export function buildGpt63Payload(systemGuide: string, userTask: string): ResponsesPayload {
  return {
    model: "gpt-6.3-astra",
    input: [
      { role: "developer", content: systemGuide },
      { role: "user", content: userTask },
    ],
    reasoning: { effort: "low" },
    max_output_tokens: 1024,
    text: {
      format: {
        type: "json_schema",
        name: "summary_result",
        schema: {
          type: "object",
          properties: { summary: { type: "string" } },
          required: ["summary"],
          additionalProperties: false,
        },
      },
    },
    prompt_cache_options: { ttl: "30m" },
    service_tier: "fast",
  };
}

export function buildClaude55Payload(userTask: string): ClaudeMessagePayload {
  return {
    model: "claude-sonnet-5-5",
    max_tokens: 1024,
    output_config: {
      format: {
        type: "json_schema",
        schema: {
          type: "object",
          properties: { summary: { type: "string" } },
          required: ["summary"],
          additionalProperties: false,
        },
      },
    },
    messages: [{ role: "user", content: userTask }],
  };
}

export async function postJsonWithTimeout(
  endpoint: URL,
  bodyData: unknown,
  authHeaderValue: string,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<unknown> {
  if (endpoint.protocol !== "https:") {
    throw new Error("Only HTTPS endpoints are permitted.");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(endpoint.toString(), {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: authHeaderValue,
      },
      body: JSON.stringify(bodyData),
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`Upstream returned HTTP ${resp.status}`);
    }
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}
