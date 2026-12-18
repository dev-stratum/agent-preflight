async function runUnsafe(cmd: string, filePath: string, targetUrl: string, messages: any[]) {
  const callerTimeoutMs = 2000;
  await client.chat.completions.create({ model: "gpt-6.2-sol", tools: [{ type: "function" }], messages });
  await client.responses.create({ model: "gpt-5-pro", reasoning: { effort: "minimal" }, max_tokens: 400, input: messages });
  exec(cmd);
  fs.readFileSync(filePath);
  await fetch(targetUrl, { signal: AbortSignal.timeout(10000) });
  try { await work(); } catch (err) {}
}
