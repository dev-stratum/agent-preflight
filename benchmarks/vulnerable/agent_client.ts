import { exec } from "node:child_process";

export async function runAgent(cmd: string, url: string) {
  const oldCall = { model: "gpt-4o" };
  const chatTool = await client.chat.completions.create({
    model: "gpt-6.2-astra",
    tools: [{ type: "function" }],
    instructions: "Stay concise",
    temperature: 0.5,
  });
  const claudeReq = {
    model: "claude-sonnet-4-5",
    output_format: { type: "json_schema" },
    temperature: 0.2,
    max_tokens: 256,
  };
  try {
    exec(cmd);
    await fetch(url);
  } catch {}
  return { oldCall, chatTool, claudeReq };
}
