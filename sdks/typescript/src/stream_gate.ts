export interface StreamEvent {
  type?: string;
  index?: number;
  id?: string;
  name?: string;
  item_id?: string;
  call_id?: string;
  item?: { name?: string };
  delta?: string | { type?: string; partial_json?: string };
  arguments?: string | Record<string, unknown>;
  content_block?: { type?: string; id?: string; name?: string };
  done?: boolean;
  choices?: Array<{
    delta?: {
      tool_calls?: Array<{
        index?: number;
        id?: string;
        function?: { name?: string; arguments?: string };
      }>;
    };
    finish_reason?: string | null;
  }>;
}

export interface ToolCallDraft {
  callId: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface StreamGateResult {
  completed: boolean;
  provider: string;
  calls: ToolCallDraft[];
}

export class StreamTruncationError extends Error {
  constructor(messageText: string) {
    super(messageText);
    this.name = "StreamTruncationError";
  }
}

interface DraftSlot {
  callId: string;
  name: string;
  parts: string[];
}

const CHAT_TERMINALS = new Set(["tool_calls", "stop", "function_call"]);
const RESPONSES_TERMINALS = new Set(["response.completed", "response.done"]);

export class StreamToolCallGate {
  private readonly maxBytes: number;
  private readonly slots: Map<string, DraftSlot>;
  private readonly order: string[];
  private seenTerminal: boolean;
  private provider: string;
  private bufferedBytes: number;

  constructor(maxBufferBytes: number = 1_048_576) {
    this.maxBytes = maxBufferBytes;
    this.slots = new Map<string, DraftSlot>();
    this.order = [];
    this.seenTerminal = false;
    this.provider = "generic";
    this.bufferedBytes = 0;
  }

  private slotFor(key: string): DraftSlot {
    const existing = this.slots.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created: DraftSlot = { callId: key, name: "", parts: [] };
    this.slots.set(key, created);
    this.order.push(key);
    return created;
  }

  private appendChunk(slot: DraftSlot, chunk: string): void {
    this.bufferedBytes += Buffer.byteLength(chunk, "utf8");
    if (this.bufferedBytes > this.maxBytes) {
      throw new StreamTruncationError("Streamed tool-call arguments exceeded max buffer limit.");
    }
    slot.parts.push(chunk);
  }

  public feed(eventObj: StreamEvent): void {
    const evType = eventObj.type ?? "";

    if (
      evType === "response.output_item.added" ||
      evType === "response.function_call_arguments.delta" ||
      evType === "response.function_call_arguments.done"
    ) {
      this.provider = "openai-responses";
      const key = eventObj.item_id ?? eventObj.call_id ?? "default";
      const slot = this.slotFor(key);
      if (eventObj.item?.name) {
        slot.name = eventObj.item.name;
      }
      if (evType === "response.function_call_arguments.delta" && typeof eventObj.delta === "string") {
        this.appendChunk(slot, eventObj.delta);
      } else if (
        evType === "response.function_call_arguments.done" &&
        slot.parts.length === 0 &&
        typeof eventObj.arguments === "string"
      ) {
        this.appendChunk(slot, eventObj.arguments);
      }
      return;
    }

    if (RESPONSES_TERMINALS.has(evType)) {
      this.provider = "openai-responses";
      this.seenTerminal = true;
      return;
    }

    if (evType === "content_block_start" || evType === "content_block_delta") {
      this.provider = "anthropic";
      const idxKey = `block_${eventObj.index ?? 0}`;
      if (evType === "content_block_start" && eventObj.content_block?.type === "tool_use") {
        const slot = this.slotFor(idxKey);
        slot.callId = eventObj.content_block.id ?? idxKey;
        slot.name = eventObj.content_block.name ?? "";
        return;
      }
      if (
        evType === "content_block_delta" &&
        typeof eventObj.delta === "object" &&
        eventObj.delta !== null &&
        eventObj.delta.type === "input_json_delta"
      ) {
        const slot = this.slotFor(idxKey);
        this.appendChunk(slot, eventObj.delta.partial_json ?? "");
      }
      return;
    }

    if (evType === "message_stop") {
      this.provider = "anthropic";
      this.seenTerminal = true;
      return;
    }

    if (Array.isArray(eventObj.choices) && eventObj.choices.length > 0) {
      this.provider = "openai-chat";
      const first = eventObj.choices[0];
      const toolCalls = first?.delta?.tool_calls;
      if (Array.isArray(toolCalls)) {
        for (const tc of toolCalls) {
          const idxKey = `tc_${tc.index ?? 0}`;
          const slot = this.slotFor(idxKey);
          if (tc.id) {
            slot.callId = tc.id;
          }
          if (tc.function?.name) {
            slot.name = tc.function.name;
          }
          if (tc.function?.arguments) {
            this.appendChunk(slot, tc.function.arguments);
          }
        }
      }
      if (typeof first?.finish_reason === "string" && CHAT_TERMINALS.has(first.finish_reason)) {
        this.seenTerminal = true;
      }
      return;
    }

    if (evType === "mcp.tool_call") {
      this.provider = "mcp";
      const callId = eventObj.id ?? "mcp_0";
      const slot = this.slotFor(callId);
      slot.name = eventObj.name ?? "";
      if (typeof eventObj.arguments === "string") {
        this.appendChunk(slot, eventObj.arguments);
      } else {
        this.appendChunk(slot, JSON.stringify(eventObj.arguments ?? {}));
      }
      if (eventObj.done === true) {
        this.seenTerminal = true;
      }
    }
  }

  public finalize(): StreamGateResult {
    if (!this.seenTerminal) {
      throw new StreamTruncationError("Stream ended before emitting a terminal completion event.");
    }
    const calls: ToolCallDraft[] = [];
    for (const key of this.order) {
      const slot = this.slots.get(key);
      if (slot === undefined || slot.name.trim().length === 0) {
        throw new StreamTruncationError(`Tool call '${key}' is missing a function name.`);
      }
      const rawJson = slot.parts.join("").trim() || "{}";
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawJson);
      } catch {
        throw new StreamTruncationError(`Tool call '${slot.name}' has truncated or invalid JSON arguments.`);
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new StreamTruncationError(`Tool call '${slot.name}' arguments must decode to a JSON object.`);
      }
      calls.push({
        callId: slot.callId,
        name: slot.name,
        arguments: parsed as Record<string, unknown>,
      });
    }
    return {
      completed: true,
      provider: this.provider,
      calls,
    };
  }
}

export function guardToolStream(
  events: Iterable<StreamEvent>,
  maxBufferBytes: number = 1_048_576,
): StreamGateResult {
  const gate = new StreamToolCallGate(maxBufferBytes);
  for (const item of events) {
    gate.feed(item);
  }
  return gate.finalize();
}
