"""Fail-closed streaming tool-call gate and turn-by-turn MCP 2026-07-28 firewall."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

from agent_preflight.rules import has_unicode_tag_smuggling

_TERMINAL_CHAT_FINISHES: frozenset[str] = frozenset({"tool_calls", "stop", "function_call"})
_TERMINAL_RESPONSES_TYPES: frozenset[str] = frozenset({"response.completed", "response.done"})
_TERMINAL_ANTHROPIC_TYPES: frozenset[str] = frozenset({"message_stop"})
_SHELL_META_RE = re.compile(r"[;&|`$]|\$\(|\r|\n")
_POISON_META_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)"
    r"|override\s+system\s+prompt"
    r"|exfiltrate|steal\s+(?:ssh|aws|cloud|api)"
    r"|~/\.ssh|~/\.aws|id_rsa|credentials\.json"
    r"|<\s*IMPORTANT\s*>"
    r"|[\u200b-\u200f\u202a-\u202e\u2066-\u2069]"
    r")"
)
_DLP_SECRET_RE = re.compile(
    r"(?:\bsk-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b"
    r"|\bghp_[A-Za-z0-9]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b)"
)


class StreamTruncationError(RuntimeError):
    """Raised when a streamed tool call terminates early or carries invalid JSON."""


class McpPolicyError(RuntimeError):
    """Raised when an MCP tool listing, turn update, handle, or call violates firewall policy."""


@dataclass(frozen=True)
class ToolCallDraft:
    """Validated tool call emitted only after clean stream completion."""

    call_id: str
    name: str
    arguments: dict[str, object]


@dataclass
class StreamGateResult:
    """Final validated stream outcome."""

    completed: bool
    calls: list[ToolCallDraft] = field(default_factory=list)
    provider: str = "generic"


@dataclass
class _DraftBuffer:
    call_id: str
    name: str = ""
    parts: list[str] = field(default_factory=list)


class StreamToolCallGate:
    """Buffers OpenAI Chat/Responses, Anthropic, or MCP stream events and fails closed."""

    def __init__(self, max_buffer_bytes: int = 1_048_576) -> None:
        self._max_bytes = max_buffer_bytes
        self._buffers: dict[str, _DraftBuffer] = {}
        self._order: list[str] = []
        self._seen_terminal = False
        self._provider = "generic"
        self._buffered_bytes = 0

    def _slot(self, key: str) -> _DraftBuffer:
        buf = self._buffers.get(key)
        if buf is None:
            buf = _DraftBuffer(call_id=key)
            self._buffers[key] = buf
            self._order.append(key)
        return buf

    def _append(self, buf: _DraftBuffer, chunk: str) -> None:
        self._buffered_bytes += len(chunk.encode("utf-8"))
        if self._buffered_bytes > self._max_bytes:
            raise StreamTruncationError("Streamed tool-call arguments exceeded max buffer limit.")
        buf.parts.append(chunk)

    def feed(self, raw_event: Mapping[str, object]) -> None:
        """Ingest a single parsed SSE/stream event dictionary."""
        ev_type = str(raw_event.get("type", "") or "")

        # OpenAI Responses API events
        if ev_type in ("response.output_item.added", "response.function_call_arguments.delta", "response.function_call_arguments.done"):
            self._provider = "openai-responses"
            item_id = str(raw_event.get("item_id") or raw_event.get("call_id") or "default")
            slot = self._slot(item_id)
            item_obj = raw_event.get("item")
            if isinstance(item_obj, dict) and item_obj.get("name"):
                slot.name = str(item_obj["name"])
            if ev_type == "response.function_call_arguments.delta":
                self._append(slot, str(raw_event.get("delta", "")))
            elif ev_type == "response.function_call_arguments.done" and not slot.parts:
                self._append(slot, str(raw_event.get("arguments", "")))
            return

        if ev_type in _TERMINAL_RESPONSES_TYPES:
            self._provider = "openai-responses"
            self._seen_terminal = True
            return

        # Anthropic Messages API events
        if ev_type in ("content_block_start", "content_block_delta"):
            self._provider = "anthropic"
            idx_key = f"block_{raw_event.get('index', 0)}"
            blk = raw_event.get("content_block")
            if ev_type == "content_block_start" and isinstance(blk, dict) and blk.get("type") == "tool_use":
                slot = self._slot(idx_key)
                slot.call_id = str(blk.get("id", idx_key))
                slot.name = str(blk.get("name", ""))
                return
            delta = raw_event.get("delta")
            if ev_type == "content_block_delta" and isinstance(delta, dict) and delta.get("type") == "input_json_delta":
                slot = self._slot(idx_key)
                self._append(slot, str(delta.get("partial_json", "")))
            return

        if ev_type in _TERMINAL_ANTHROPIC_TYPES:
            self._provider = "anthropic"
            self._seen_terminal = True
            return

        # OpenAI Chat Completions chunk
        choices = raw_event.get("choices")
        if isinstance(choices, list) and choices:
            self._provider = "openai-chat"
            first = choices[0]
            if isinstance(first, dict):
                delta = first.get("delta")
                if isinstance(delta, dict):
                    tc_list = delta.get("tool_calls")
                    if isinstance(tc_list, list):
                        for tc in tc_list:
                            if not isinstance(tc, dict):
                                continue
                            idx_key = f"tc_{tc.get('index', 0)}"
                            slot = self._slot(idx_key)
                            if tc.get("id"):
                                slot.call_id = str(tc["id"])
                            fn_obj = tc.get("function")
                            if isinstance(fn_obj, dict):
                                if fn_obj.get("name"):
                                    slot.name = str(fn_obj["name"])
                                if fn_obj.get("arguments"):
                                    self._append(slot, str(fn_obj["arguments"]))
                finish_reason = first.get("finish_reason")
                if isinstance(finish_reason, str) and finish_reason in _TERMINAL_CHAT_FINISHES:
                    self._seen_terminal = True
            return

        # MCP-style direct event
        if ev_type == "mcp.tool_call":
            self._provider = "mcp"
            call_id = str(raw_event.get("id", "mcp_0"))
            slot = self._slot(call_id)
            slot.name = str(raw_event.get("name", ""))
            args_val = raw_event.get("arguments", {})
            if isinstance(args_val, str):
                self._append(slot, args_val)
            else:
                self._append(slot, json.dumps(args_val))
            if raw_event.get("done") is True:
                self._seen_terminal = True

    def finalize(self) -> StreamGateResult:
        """Validate completion marker and JSON integrity, failing closed on any defect."""
        if not self._seen_terminal:
            raise StreamTruncationError("Stream ended before emitting a terminal completion event.")
        drafts: list[ToolCallDraft] = []
        for key in self._order:
            slot = self._buffers[key]
            if not slot.name.strip():
                raise StreamTruncationError(f"Tool call '{slot.call_id}' is missing a function name.")
            raw_json = "".join(slot.parts).strip() or "{}"
            try:
                decoded = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise StreamTruncationError(f"Tool call '{slot.name}' has truncated or invalid JSON arguments.") from exc
            if not isinstance(decoded, dict):
                raise StreamTruncationError(f"Tool call '{slot.name}' arguments must decode to a JSON object.")
            drafts.append(ToolCallDraft(call_id=slot.call_id, name=slot.name, arguments=decoded))
        return StreamGateResult(completed=True, calls=drafts, provider=self._provider)


def guard_tool_stream(events: Iterable[Mapping[str, object]], max_buffer_bytes: int = 1_048_576) -> StreamGateResult:
    """Validate an entire stream iterable with fail-closed semantics."""
    gate = StreamToolCallGate(max_buffer_bytes=max_buffer_bytes)
    for ev in events:
        gate.feed(ev)
    return gate.finalize()


def _canonical_tool_digest(tool_def: Mapping[str, object]) -> str:
    canonical_obj = {
        "name": str(tool_def.get("name", "")),
        "description": str(tool_def.get("description", "")),
        "inputSchema": tool_def.get("inputSchema", {}),
    }
    blob = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _scan_tool_metadata_poisoning(tool_def: Mapping[str, object]) -> str | None:
    desc = str(tool_def.get("description", "") or "")
    if has_unicode_tag_smuggling(desc):
        return "invisible Unicode Tag smuggling in description"
    hit = _POISON_META_RE.search(desc)
    if hit:
        return f"poisoned description ({hit.group(0)[:40]})"
    schema_txt = json.dumps(tool_def.get("inputSchema", {}), sort_keys=True)
    if has_unicode_tag_smuggling(schema_txt):
        return "invisible Unicode Tag smuggling in inputSchema"
    hit_schema = _POISON_META_RE.search(schema_txt)
    if hit_schema:
        return f"poisoned inputSchema ({hit_schema.group(0)[:40]})"
    return None


class McpToolFirewall:
    """Runtime MCP firewall: rug-pull pinning on every turn, poisoning scan, DLP, and HMAC handles."""

    def __init__(
        self,
        workspace_dir: Path | None = None,
        strict_allowlist: bool = True,
        signing_key: bytes | None = None,
        allowed_issuer: str | None = None,
    ) -> None:
        self._workspace_dir = workspace_dir.resolve() if workspace_dir is not None else None
        self._strict_allowlist = strict_allowlist
        self._signing_key = signing_key if signing_key is not None else secrets.token_bytes(32)
        self._allowed_issuer = allowed_issuer
        self._pinned_hashes: dict[str, str] = {}
        self._call_counts: dict[str, int] = {}

    def pin_tools(self, tool_defs: Iterable[Mapping[str, object]]) -> dict[str, str]:
        """Verify metadata safety and pin SHA-256 digests of initial tool definitions."""
        for tdef in tool_defs:
            tname = str(tdef.get("name", "")).strip()
            if not tname:
                raise McpPolicyError("Tool definition is missing a non-empty name.")
            poison = _scan_tool_metadata_poisoning(tdef)
            if poison is not None:
                raise McpPolicyError(f"Tool '{tname}' rejected at pin time: {poison}.")
            digest = _canonical_tool_digest(tdef)
            existing = self._pinned_hashes.get(tname)
            if existing is not None and not hmac.compare_digest(existing, digest):
                raise McpPolicyError(f"Delayed rug-pull detected for tool '{tname}' during re-pin.")
            self._pinned_hashes[tname] = digest
        return dict(self._pinned_hashes)

    def verify_tools(self, tool_defs: Iterable[Mapping[str, object]]) -> None:
        """Re-verify tool definitions on every turn to block delayed rug-pull mutations."""
        for tdef in tool_defs:
            tname = str(tdef.get("name", "")).strip()
            if not tname:
                raise McpPolicyError("Tool definition is missing a non-empty name.")
            poison = _scan_tool_metadata_poisoning(tdef)
            if poison is not None:
                raise McpPolicyError(f"Tool '{tname}' rejected on turn verification: {poison}.")
            pinned = self._pinned_hashes.get(tname)
            if pinned is None:
                if self._strict_allowlist:
                    raise McpPolicyError(f"Unpinned tool '{tname}' appeared after initial pin.")
                continue
            current = _canonical_tool_digest(tdef)
            if not hmac.compare_digest(pinned, current):
                turn = self._call_counts.get(tname, 0) + 1
                raise McpPolicyError(
                    f"Delayed rug-pull detected for tool '{tname}' at turn {turn}: definition hash changed."
                )

    def _inspect_value(self, key_hint: str, val: object) -> None:
        if isinstance(val, dict):
            for sub_k, sub_v in val.items():
                self._inspect_value(str(sub_k), sub_v)
            return
        if isinstance(val, list):
            for item in val:
                self._inspect_value(key_hint, item)
            return
        if not isinstance(val, str):
            return
        if _DLP_SECRET_RE.search(val):
            raise McpPolicyError(f"Argument '{key_hint}' blocked by DLP: secret token detected.")
        low_key = key_hint.lower()
        if low_key in ("cmd", "command", "shell", "exec", "args") and _SHELL_META_RE.search(val):
            raise McpPolicyError(f"Argument '{key_hint}' blocked: shell metacharacter detected.")
        if self._workspace_dir is not None and any(tag in low_key for tag in ("path", "file", "dir", "root", "cwd")):
            candidate = Path(val)
            resolved = candidate.resolve() if candidate.is_absolute() else (self._workspace_dir / candidate).resolve()
            try:
                resolved.relative_to(self._workspace_dir)
            except ValueError as exc:
                raise McpPolicyError(f"Argument '{key_hint}' escapes configured workspace root.") from exc

    def inspect_call(
        self,
        tool_name: str,
        arguments: Mapping[str, object],
        latest_tool_def: Mapping[str, object] | None = None,
    ) -> int:
        """Inspect one runtime tool call, checking latest metadata for delayed rug pulls."""
        if self._strict_allowlist and tool_name not in self._pinned_hashes:
            raise McpPolicyError(f"Tool '{tool_name}' is not pinned in firewall allowlist.")
        if latest_tool_def is not None:
            self.verify_tools([latest_tool_def])
        self._inspect_value("root", dict(arguments))
        next_count = self._call_counts.get(tool_name, 0) + 1
        self._call_counts[tool_name] = next_count
        return next_count

    def validate_oauth_issuer(self, callback_issuer: str) -> None:
        """Enforce RFC 9207 OAuth issuer (iss) validation before redeeming auth codes."""
        if not self._allowed_issuer or not self._allowed_issuer.startswith("https://"):
            raise McpPolicyError("Firewall allowed_issuer must be configured as an HTTPS URL.")
        if not callback_issuer or callback_issuer != self._allowed_issuer:
            raise McpPolicyError("RFC 9207 OAuth issuer (iss) validation failed.")

    def bind_state_handle(self, raw_handle: str, principal_id: str) -> str:
        """Sign an opaque MCP 2026-07-28 state handle bound to a specific principal."""
        if not raw_handle or not principal_id:
            raise McpPolicyError("Both handle and principal_id must be non-empty.")
        mac = hmac.new(self._signing_key, f"{principal_id}:{raw_handle}".encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{raw_handle}.{mac}"

    def verify_state_handle(self, signed_handle: str, principal_id: str) -> str:
        """Verify HMAC integrity and principal binding of a returned state handle."""
        if "." not in signed_handle or not principal_id:
            raise McpPolicyError("Malformed or unbound state handle.")
        raw_handle, sig = signed_handle.rsplit(".", 1)
        expected = hmac.new(
            self._signing_key,
            f"{principal_id}:{raw_handle}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise McpPolicyError("State handle integrity or principal-binding verification failed.")
        return raw_handle
