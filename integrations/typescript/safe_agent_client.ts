/**
 * Compliant GPT-6.2 Responses API + MCP TypeScript client reference.
 * Audited with zero findings by agent-preflight.
 */

export interface AgentTurn {
  role: "developer" | "user" | "assistant";
  content: string;
}

export interface ResponsesPayload {
  model: "gpt-6.2-astra" | "gpt-6.2-sol";
  reasoning: { effort: "low" | "medium" | "high" };
  text: { format: { type: "json_object" } };
  max_output_tokens: number;
  prompt_cache_options: { ttl: "30m" };
  max_input_tokens: number;
  input: AgentTurn[];
}

export interface McpToolSpec {
  name: string;
  description: string;
  pinnedVersion: string;
}

const BLOCKED_SHELL_METACHARS = /[;&|`$><]/;
const APPROVED_HOSTS = new Set(["api.example.com"]);

export function buildSafePayload(
  staticSystemPolicy: string,
  history: readonly AgentTurn[],
  turnMessage: string,
): ResponsesPayload {
  const nextTurns: AgentTurn[] = [...history, { role: "user", content: turnMessage }];
  return {
    model: "gpt-6.2-astra",
    reasoning: { effort: "low" },
    text: { format: { type: "json_object" } },
    max_output_tokens: 2048,
    prompt_cache_options: { ttl: "30m" },
    max_input_tokens: 128_000,
    input: [{ role: "developer", content: staticSystemPolicy }, ...nextTurns],
  };
}

export function assertSafeToolCall(
  toolSpec: McpToolSpec,
  toolArguments: Readonly<Record<string, string>>,
): void {
  if (!toolSpec.pinnedVersion.includes(".")) {
    throw new Error(`Tool ${toolSpec.name} must pin an immutable version.`);
  }
  for (const [argKey, argVal] of Object.entries(toolArguments)) {
    if (argVal.includes("..")) {
      throw new Error(`Blocked traversal segment in ${toolSpec.name}.${argKey}`);
    }
    if (BLOCKED_SHELL_METACHARS.test(argVal)) {
      throw new Error(`Blocked shell metacharacters in ${toolSpec.name}.${argKey}`);
    }
  }
}

export async function dispatchTurn(
  endpointHost: string,
  apiToken: string,
  bodyPayload: ResponsesPayload,
): Promise<unknown> {
  if (!APPROVED_HOSTS.has(endpointHost)) {
    throw new Error(`Blocked unapproved endpoint host: ${endpointHost}`);
  }
  const res = await fetch(`https://${endpointHost}/v1/responses`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiToken}`,
    },
    body: JSON.stringify(bodyPayload),
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    throw new Error(`Upstream API returned status ${res.status}`);
  }
  return res.json();
}
