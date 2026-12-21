import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import path from "node:path";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpFirewallOptions {
  workspaceDir?: string;
  strictAllowlist?: boolean;
  signingKey?: Buffer;
  allowedIssuer?: string;
}

export class McpPolicyError extends Error {
  constructor(messageText: string) {
    super(messageText);
    this.name = "McpPolicyError";
  }
}

const POISON_PATTERN =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|system)|override\s+system\s+prompt|exfiltrate|steal\s+(?:ssh|aws|cloud|api)|~\/\.ssh|~\/\.aws|id_rsa|credentials\.json|<\s*IMPORTANT\s*>|[\u200b-\u200f\u202a-\u202e\u2066-\u2069])/i;

const SHELL_META_PATTERN = /[;&|`$]|\$\(|\r|\n/;
const SECRET_PATTERN =
  /(?:\bsk-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b)/;

function hasUnicodeTagSmuggling(inputText: string): boolean {
  for (const ch of inputText) {
    const code = ch.codePointAt(0);
    if (code !== undefined && code >= 0xe0000 && code <= 0xe007f) {
      return true;
    }
  }
  return false;
}

function stableStringify(val: unknown): string {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => stableStringify(item)).join(",")}]`;
  }
  const rec = val as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(rec[k])}`).join(",")}}`;
}

function canonicalDigest(toolDef: McpToolDefinition): string {
  const normalized = {
    description: toolDef.description ?? "",
    inputSchema: toolDef.inputSchema ?? {},
    name: toolDef.name,
  };
  return createHash("sha256").update(stableStringify(normalized), "utf8").digest("hex");
}

function safeHexEqual(leftHex: string, rightHex: string): boolean {
  const leftBuf = Buffer.from(leftHex, "utf8");
  const rightBuf = Buffer.from(rightHex, "utf8");
  if (leftBuf.length !== rightBuf.length) {
    return false;
  }
  return timingSafeEqual(leftBuf, rightBuf);
}

function scanMetadata(toolDef: McpToolDefinition): string | null {
  const desc = toolDef.description ?? "";
  if (hasUnicodeTagSmuggling(desc)) {
    return "invisible Unicode Tag smuggling in description";
  }
  const descHit = POISON_PATTERN.exec(desc);
  if (descHit !== null) {
    return `poisoned description (${descHit[0].slice(0, 40)})`;
  }
  const schemaTxt = stableStringify(toolDef.inputSchema ?? {});
  if (hasUnicodeTagSmuggling(schemaTxt)) {
    return "invisible Unicode Tag smuggling in inputSchema";
  }
  const schemaHit = POISON_PATTERN.exec(schemaTxt);
  if (schemaHit !== null) {
    return `poisoned inputSchema (${schemaHit[0].slice(0, 40)})`;
  }
  return null;
}

export class McpToolFirewall {
  private readonly workspaceDir: string | null;
  private readonly strictAllowlist: boolean;
  private readonly signingKey: Buffer;
  private readonly allowedIssuer: string | null;
  private readonly pinnedHashes: Map<string, string>;
  private readonly callCounts: Map<string, number>;

  constructor(options: McpFirewallOptions = {}) {
    this.workspaceDir = options.workspaceDir ? path.resolve(options.workspaceDir) : null;
    this.strictAllowlist = options.strictAllowlist ?? true;
    this.signingKey = options.signingKey ?? randomBytes(32);
    this.allowedIssuer = options.allowedIssuer ?? null;
    this.pinnedHashes = new Map<string, string>();
    this.callCounts = new Map<string, number>();
  }

  public pinTools(toolDefs: Iterable<McpToolDefinition>): Record<string, string> {
    for (const def of toolDefs) {
      const toolName = (def.name ?? "").trim();
      if (!toolName) {
        throw new McpPolicyError("Tool definition is missing a non-empty name.");
      }
      const poison = scanMetadata(def);
      if (poison !== null) {
        throw new McpPolicyError(`Tool '${toolName}' rejected at pin time: ${poison}.`);
      }
      const digest = canonicalDigest(def);
      const existing = this.pinnedHashes.get(toolName);
      if (existing !== undefined && !safeHexEqual(existing, digest)) {
        throw new McpPolicyError(`Delayed rug-pull detected for tool '${toolName}' during re-pin.`);
      }
      this.pinnedHashes.set(toolName, digest);
    }
    return Object.fromEntries(this.pinnedHashes.entries());
  }

  public verifyTools(toolDefs: Iterable<McpToolDefinition>): void {
    for (const def of toolDefs) {
      const toolName = (def.name ?? "").trim();
      if (!toolName) {
        throw new McpPolicyError("Tool definition is missing a non-empty name.");
      }
      const poison = scanMetadata(def);
      if (poison !== null) {
        throw new McpPolicyError(`Tool '${toolName}' rejected on turn verification: ${poison}.`);
      }
      const pinned = this.pinnedHashes.get(toolName);
      if (pinned === undefined) {
        if (this.strictAllowlist) {
          throw new McpPolicyError(`Unpinned tool '${toolName}' appeared after initial pin.`);
        }
        continue;
      }
      const current = canonicalDigest(def);
      if (!safeHexEqual(pinned, current)) {
        const turn = (this.callCounts.get(toolName) ?? 0) + 1;
        throw new McpPolicyError(`Delayed rug-pull detected for tool '${toolName}' at turn ${turn}.`);
      }
    }
  }

  private inspectValue(keyHint: string, val: unknown): void {
    if (Array.isArray(val)) {
      for (const item of val) {
        this.inspectValue(keyHint, item);
      }
      return;
    }
    if (val !== null && typeof val === "object") {
      for (const [subKey, subVal] of Object.entries(val as Record<string, unknown>)) {
        this.inspectValue(subKey, subVal);
      }
      return;
    }
    if (typeof val !== "string") {
      return;
    }
    if (SECRET_PATTERN.test(val)) {
      throw new McpPolicyError(`Argument '${keyHint}' blocked by DLP: secret token detected.`);
    }
    const lowKey = keyHint.toLowerCase();
    if ((lowKey === "cmd" || lowKey === "command" || lowKey === "shell" || lowKey === "args") && SHELL_META_PATTERN.test(val)) {
      throw new McpPolicyError(`Argument '${keyHint}' blocked: shell metacharacter detected.`);
    }
    if (
      this.workspaceDir !== null &&
      (lowKey.includes("path") || lowKey.includes("file") || lowKey.includes("dir") || lowKey.includes("root") || lowKey.includes("cwd"))
    ) {
      const resolved = path.isAbsolute(val) ? path.resolve(val) : path.resolve(this.workspaceDir, val);
      const rel = path.relative(this.workspaceDir, resolved);
      if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
        throw new McpPolicyError(`Argument '${keyHint}' escapes configured workspace root.`);
      }
    }
  }

  public inspectCall(
    toolName: string,
    argsMap: Record<string, unknown>,
    latestToolDef?: McpToolDefinition,
  ): number {
    if (this.strictAllowlist && !this.pinnedHashes.has(toolName)) {
      throw new McpPolicyError(`Tool '${toolName}' is not pinned in firewall allowlist.`);
    }
    if (latestToolDef !== undefined) {
      this.verifyTools([latestToolDef]);
    }
    this.inspectValue("root", argsMap);
    const nextCount = (this.callCounts.get(toolName) ?? 0) + 1;
    this.callCounts.set(toolName, nextCount);
    return nextCount;
  }

  public validateOAuthIssuer(callbackIssuer: string): void {
    if (!this.allowedIssuer || !this.allowedIssuer.startsWith("https://")) {
      throw new McpPolicyError("Firewall allowedIssuer must be configured as an HTTPS URL.");
    }
    if (!callbackIssuer || callbackIssuer !== this.allowedIssuer) {
      throw new McpPolicyError("RFC 9207 OAuth issuer (iss) validation failed.");
    }
  }

  public bindStateHandle(rawHandle: string, principalId: string): string {
    if (!rawHandle || !principalId) {
      throw new McpPolicyError("Both handle and principalId must be non-empty.");
    }
    const sig = createHmac("sha256", this.signingKey).update(`${principalId}:${rawHandle}`, "utf8").digest("hex");
    return `${rawHandle}.${sig}`;
  }

  public verifyStateHandle(signedHandle: string, principalId: string): string {
    const dotIdx = signedHandle.lastIndexOf(".");
    if (dotIdx <= 0 || !principalId) {
      throw new McpPolicyError("Malformed or unbound state handle.");
    }
    const rawHandle = signedHandle.slice(0, dotIdx);
    const sig = signedHandle.slice(dotIdx + 1);
    const expected = createHmac("sha256", this.signingKey).update(`${principalId}:${rawHandle}`, "utf8").digest("hex");
    if (!safeHexEqual(expected, sig)) {
      throw new McpPolicyError("State handle integrity or principal-binding verification failed.");
    }
    return rawHandle;
  }
}
