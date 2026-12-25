# Native Zero-Dependency Runtime SDKs

These SDKs provide matching in-process implementations of **`StreamToolCallGate`** and **`McpToolFirewall`** with zero external dependencies and no third-party registry publishing.

| Runtime | Directory | External Deps | Offline Test Command |
| :--- | :--- | :--- | :--- |
| TypeScript | `sdks/typescript/` | None (Node built-ins only) | `node --test sdks/typescript/test/firewall.test.ts` *(Node 22 uses `--experimental-strip-types`)* |
| Go | `sdks/go/` | None (zero `require` lines) | `cd sdks/go && go vet ./... && go test -v ./...` |
| Rust | `sdks/rust/` | None (pure stdlib FIPS 180-4 SHA-256 / HMAC) | `cd sdks/rust && cargo test --offline` |

## Parity Guarantees

- Fail-closed streaming tool-call buffering across OpenAI Chat/Responses, Anthropic Messages, and MCP events.
- Turn-by-turn SHA-256 tool definition pinning (blocks delayed rug-pull mutations).
- Prompt-poisoning and invisible Unicode Tag (`U+E0000`–`U+E007F`) scanning on descriptions and schemas.
- Argument DLP, shell metacharacter filtering, and workspace path containment.
- RFC 9207 OAuth `iss` validation and constant-time HMAC-SHA256 principal-bound state handles.
