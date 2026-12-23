"""Unified TS/TSX/JS, Go, and Rust scanner with expiring owner suppressions and cross-file taint."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timezone

from agent_preflight.clike_lexer import CLikeToken, tokenize_clike
from agent_preflight.models import Category, Finding, FunctionSummary, Severity, TaintHop
from agent_preflight.rules import (
    CLAUDE_HAIKU_55_CLIFF_THRESHOLD,
    CONTEXT_CLIFF_TOKEN_THRESHOLD,
    DEPRECATED_ANTHROPIC_BETAS,
    DEPRECATED_MCP_METHODS,
    GPT6_LUNA_MODEL,
    GPT62_PLUS_MODELS,
    GPT62_UNSUPPORTED_PARAMS,
    GPT63_MODELS,
    NO_MINIMAL_REASONING_MODELS,
    NO_NONE_REASONING_MODELS,
    RESPONSES_ONLY_TOOL_MODELS,
    RETIRED_API_ENDPOINTS,
    ULTRAFAST_DOUBLING_DATE,
    has_unicode_tag_smuggling,
    is_always_on_thinking_claude,
    is_anthropic_model,
    match_retired_model,
    normalize_model_key,
    resolve_retirement_status,
)

_SUPPRESS_RE = re.compile(r"//\s*preflight:\s*ignore(?:\[([A-Z0-9,\s]+)\])?([^\r\n]*)", re.IGNORECASE)
_OWNER_RE = re.compile(r"\bowner=([^\s]+)", re.IGNORECASE)
_EXPIRES_RE = re.compile(r"\bexpires=(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)
_TAINT_PARAM_RE = re.compile(
    r"^(?:path|filePath|file_path|filename|url|targetUrl|target_url|cmd|command|query|body|payload|req|request|userInput|user_input|toolArgs|tool_args|rawTarget)$",
    re.IGNORECASE,
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/API key", re.compile(r"\bsk-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b")),
    ("GitHub PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)
_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_NON_LOOPBACK_HTTP_RE = re.compile(r"(?i)^http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])")


@dataclass(frozen=True)
class _Suppression:
    rule_ids: set[str] | None
    owner: str = ""
    expires: date | None = None


def _parse_suppressions(raw_lines: list[str]) -> dict[int, _Suppression]:
    suppressed: dict[int, _Suppression] = {}
    for idx, line_txt in enumerate(raw_lines, start=1):
        hit = _SUPPRESS_RE.search(line_txt)
        if not hit:
            continue
        raw_ids = hit.group(1)
        tail = hit.group(2) or ""
        ids = {part.strip().upper() for part in raw_ids.split(",") if part.strip()} if raw_ids else None
        owner_hit = _OWNER_RE.search(tail)
        exp_hit = _EXPIRES_RE.search(tail)
        exp_date: date | None = None
        if exp_hit:
            try:
                exp_date = date.fromisoformat(exp_hit.group(1))
            except ValueError:
                exp_date = None
        suppressed[idx] = _Suppression(
            rule_ids=ids,
            owner=owner_hit.group(1) if owner_hit else "",
            expires=exp_date,
        )
    return suppressed


def _check_suppression(suppressed: dict[int, _Suppression], line_no: int, rule_id: str, today: date) -> tuple[bool, str]:
    for cand in (line_no, line_no - 1):
        entry = suppressed.get(cand)
        if entry is None:
            continue
        if entry.rule_ids is not None and rule_id not in entry.rule_ids:
            continue
        if entry.expires is not None and today > entry.expires:
            owner_txt = f" (owner={entry.owner})" if entry.owner else ""
            return (False, f" [EXPIRED suppression on {entry.expires.isoformat()}{owner_txt}]")
        return (True, "")
    return (False, "")


def _match_brace_end(tokens: list[CLikeToken], open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j].kind == "PUNCT" and tokens[j].value == "{":
            depth += 1
        elif tokens[j].kind == "PUNCT" and tokens[j].value == "}":
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


def _match_paren_end(tokens: list[CLikeToken], open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j].kind == "PUNCT" and tokens[j].value == "(":
            depth += 1
        elif tokens[j].kind == "PUNCT" and tokens[j].value == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


def _skip_rust_test_ranges(tokens: list[CLikeToken]) -> set[int]:
    skipped: set[int] = set()
    i = 0
    while i < len(tokens) - 4:
        if (
            tokens[i].value == "#" and tokens[i + 1].value == "["
            and tokens[i + 2].value == "cfg" and tokens[i + 3].value == "(" and tokens[i + 4].value == "test"
        ):
            j = i + 5
            while j < len(tokens) and tokens[j].value != "{":
                j += 1
            if j < len(tokens):
                end_b = _match_brace_end(tokens, j)
                skipped.update(range(j, end_b + 1))
                i = end_b + 1
                continue
        i += 1
    return skipped


def _extract_fn_params(tokens: list[CLikeToken], start_idx: int, lang: str) -> list[str]:
    i = start_idx
    if lang == "go" and i < len(tokens) and tokens[i].value == "(":
        rec_end = _match_paren_end(tokens, i)
        if rec_end + 2 < len(tokens) and tokens[rec_end + 1].kind == "IDENT" and tokens[rec_end + 2].value == "(":
            i = rec_end + 2
    if lang == "rs":
        while i < len(tokens) and tokens[i].value != "(":
            if tokens[i].value == "<":
                depth = 1
                i += 1
                while i < len(tokens) and depth > 0:
                    if tokens[i].value == "<":
                        depth += 1
                    elif tokens[i].value == ">":
                        depth -= 1
                    i += 1
                continue
            i += 1
    else:
        while i < len(tokens) and tokens[i].value != "(":
            if tokens[i].value in ("{", ";"):
                return []
            i += 1
    if i >= len(tokens) or tokens[i].value != "(":
        return []
    end_p = _match_paren_end(tokens, i)
    params: list[str] = []
    chunk: list[CLikeToken] = []
    depth = 0
    for k in range(i + 1, end_p):
        tok = tokens[k]
        if tok.value in ("(", "[", "{", "<"):
            depth += 1
        elif tok.value in (")", "]", "}", ">"):
            depth = max(0, depth - 1)
        elif tok.value == "," and depth == 0:
            if chunk and chunk[0].kind == "IDENT":
                params.append(chunk[0].value)
            chunk = []
            continue
        chunk.append(tok)
    if chunk and chunk[0].kind == "IDENT":
        params.append(chunk[0].value)
    return params


def _split_arg_groups(tokens: list[CLikeToken], open_paren: int, close_paren: int) -> list[list[CLikeToken]]:
    groups: list[list[CLikeToken]] = []
    cur: list[CLikeToken] = []
    depth = 0
    for k in range(open_paren + 1, close_paren):
        tok = tokens[k]
        if tok.value in ("(", "[", "{"):
            depth += 1
        elif tok.value in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif tok.value == "," and depth == 0:
            groups.append(cur)
            cur = []
            continue
        cur.append(tok)
    if cur:
        groups.append(cur)
    return groups


def _find_obj_prop(tokens: list[CLikeToken], open_brace: int, close_brace: int, key_name: str) -> int | None:
    depth = 0
    for i in range(open_brace + 1, close_brace):
        tok = tokens[i]
        if tok.value in ("{", "[", "("):
            depth += 1
        elif tok.value in ("}", "]", ")"):
            depth = max(0, depth - 1)
        elif (depth == 0 and tok.value == key_name) or (depth == 0 and tok.kind == "STR" and tok.str_value == key_name):
            if i + 1 < close_brace and tokens[i + 1].value == ":":
                return i + 2
    return None


def _resolve_str_tok(tok: CLikeToken, str_env: dict[str, str]) -> str | None:
    if tok.kind == "STR":
        return tok.str_value
    if tok.kind == "IDENT":
        return str_env.get(tok.value)
    return None


def scan_clike_source(
    raw_src: str,
    file_label: str,
    lang: str = "js",
    *,
    initial_str_vars: dict[str, str] | None = None,
    initial_num_vars: dict[str, int] | None = None,
    callee_summaries: dict[str, FunctionSummary] | None = None,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> tuple[list[Finding], int]:
    """Scan TS/TSX/JS, Go, or Rust code and return (findings, suppressed_count)."""
    today = reference_date if reference_date is not None else datetime.now(timezone.utc).date()
    raw_lines = raw_src.splitlines()
    suppressed_map = _parse_suppressions(raw_lines)
    findings: list[Finding] = []
    suppressed_count = 0

    def emit(
        rule_id: str,
        sev: Severity,
        cat: Category,
        msg: str,
        line_no: int,
        remediation: str,
        *,
        col: int = 1,
        cwe: str | None = None,
        conf: str = "high",
        taint_hops: tuple[TaintHop, ...] = (),
    ) -> None:
        nonlocal suppressed_count
        is_sup, exp_note = _check_suppression(suppressed_map, line_no, rule_id, today)
        if is_sup:
            suppressed_count += 1
            return
        final_sev = Severity.ERROR if exp_note else sev
        snippet = raw_lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(raw_lines) else ""
        reach = "cross-file" if any(h.file_path != file_label for h in taint_hops) else "direct"
        findings.append(Finding(
            rule_id=rule_id,
            severity=final_sev,
            category=cat,
            message=msg + exp_note,
            file_path=file_label,
            line=max(1, line_no),
            column=max(1, col),
            snippet=snippet,
            remediation=remediation,
            cwe_id=cwe,
            confidence=conf,
            taint_hops=taint_hops,
            reachability=reach,
            verify_command=f"python -m agent_preflight --only-rules {rule_id} .",
            evidence=snippet,
        ))

    tokens = tokenize_clike(raw_src, lang=lang)
    rust_test_skip = _skip_rust_test_ranges(tokens) if lang == "rs" else set()
    str_env: dict[str, str] = dict(initial_str_vars or {})
    num_env: dict[str, int] = dict(initial_num_vars or {})
    summaries: dict[str, FunctionSummary] = dict(callee_summaries or {})
    raw_low = raw_src.lower()
    has_ssrf_guard_file = (
        'protocol !== "https:"' in raw_low
        or 'protocol != "https:"' in raw_low
        or 'scheme != "https"' in raw_low
        or 'scheme !== "https"' in raw_low
        or "allowed_hosts" in raw_low
    )
    has_oauth_ctx = any(k in raw_low for k in ("exchange_code", "exchangecode", "token_endpoint", "/oauth/token"))
    has_iss_check = any(k in raw_low for k in ("validateoauthissuer", "validate_issuer", "allowedissuer", "expectedissuer", '"iss"'))
    has_hmac_verify = any(k in raw_low for k in ("hmac.equal", "timingsafeequal", "verify_state_handle", "verifystatehandle"))
    has_responses_ctx = "responses.create" in raw_low or "responses.stream" in raw_low
    has_chat_ctx = "chat.completions.create" in raw_low

    for i in range(len(tokens) - 3):
        t0, t1, t2, t3 = tokens[i], tokens[i + 1], tokens[i + 2], tokens[i + 3]
        if t0.kind == "IDENT" and t0.value in ("const", "let", "var") and t1.kind == "IDENT" and t2.value in ("=", ":="):
            if t3.kind == "STR":
                str_env[t1.value] = t3.str_value
            elif t3.kind == "NUM" and t3.value.replace("_", "").isdigit():
                num_env[t1.value] = int(t3.value.replace("_", ""))

    for i, tok in enumerate(tokens):
        if i in rust_test_skip:
            continue

        if tok.kind == "STR":
            sval = tok.str_value
            prev_is_cmp = i > 0 and tokens[i - 1].value in ("==", "!=", "===", "!==")
            if has_unicode_tag_smuggling(sval):
                emit("APF307", Severity.ERROR, Category.SECURITY, "Invisible Unicode Tag sequence (U+E0000..U+E007F) in string literal.", tok.line, "Remove invisible Unicode Tag characters.", col=tok.col, cwe="CWE-74")
            if _HIDDEN_UNICODE_RE.search(sval):
                emit("APF305", Severity.ERROR, Category.SECURITY, "Hidden bidirectional or zero-width Unicode character in string literal.", tok.line, "Remove invisible Unicode characters.", col=tok.col, cwe="CWE-74")
            for label, pat in _SECRET_PATTERNS:
                if pat.search(sval):
                    emit("APF302", Severity.ERROR, Category.SECURITY, f"Hardcoded {label} detected in source.", tok.line, "Load secrets from environment variables.", col=tok.col, cwe="CWE-798")
            for ep, (ep_date, ep_msg) in RETIRED_API_ENDPOINTS.items():
                if ep in sval:
                    status, sev, _days = resolve_retirement_status(ep_date, today)
                    emit("APF001", sev, Category.MIGRATION, f"Endpoint '{ep}' {status} ({ep_date}): {ep_msg}", tok.line, ep_msg, col=tok.col)
            mcp_msg = DEPRECATED_MCP_METHODS.get(sval.strip().lower())
            if not prev_is_cmp and mcp_msg is not None:
                emit("APF306", Severity.WARNING, Category.SECURITY, f"Deprecated MCP RPC '{sval.strip()}': {mcp_msg}", tok.line, mcp_msg, col=tok.col, cwe="CWE-345")
            if not prev_is_cmp and sval.strip().lower() == "thinking_delta" and ("claude-opus-5-6" in raw_low or "claude-sonnet-5-6" in raw_low):
                emit("APF009", Severity.NOTE, Category.MIGRATION, "Thinking summaries no longer stream on Claude Opus 5.6 / Sonnet 5.6 (empty thinking_delta keepalives arrive ~1/sec; full summary arrives at block end).", tok.line, "Reset idle timeouts on any event and opt into beta display='titles' for live progress.", col=tok.col)
            if not prev_is_cmp and sval.strip().lower() == "x-api-key" and ("api.anthropic.com" in raw_low or "claude-" in raw_low):
                emit("APF009", Severity.NOTE, Category.MIGRATION, "Anthropic API 2026-10-21 SDK majors send Authorization: Bearer instead of X-Api-Key.", tok.line, "Confirm compatibility with Authorization: Bearer when upgrading to SDK 2.0 / 2026-10-21.", col=tok.col)
            if not prev_is_cmp and sval.strip().lower() == "mcp-session-id":
                emit("APF306", Severity.WARNING, Category.SECURITY, "Deprecated 'Mcp-Session-Id' header used (removed in MCP 2026-07-28).", tok.line, "Use stateless MCP requests with HMAC-bound state handles.", col=tok.col, cwe="CWE-345")
            if _NON_LOOPBACK_HTTP_RE.match(sval.strip()) and ("mcp" in sval.lower() or "/sse" in sval.lower()):
                emit("APF303", Severity.ERROR, Category.SECURITY, f"Unencrypted non-loopback MCP endpoint '{sval[:80]}'.", tok.line, "Switch to HTTPS.", col=tok.col, cwe="CWE-319")
            if not prev_is_cmp and "requeststate" in sval.lower() and not has_hmac_verify:
                emit("APF306", Severity.WARNING, Category.SECURITY, "MCP requestState referenced without HMAC integrity check.", tok.line, "Verify requestState with constant-time HMAC.", col=tok.col, cwe="CWE-345", conf="medium")
            if sval.lower().rstrip("/").endswith("/sse") and "mcp" in raw_low:
                emit("APF306", Severity.WARNING, Category.SECURITY, "Legacy HTTP+SSE MCP endpoint deprecated in MCP 2026-07-28.", tok.line, "Migrate to stateless Streamable HTTP.", col=tok.col, cwe="CWE-345")
            beta_msg = DEPRECATED_ANTHROPIC_BETAS.get(sval.strip().lower())
            if not prev_is_cmp and beta_msg is not None:
                emit("APF009", Severity.WARNING, Category.MIGRATION, f"Stale anthropic-beta header '{sval.strip()}': {beta_msg}", tok.line, beta_msg, col=tok.col)

        if lang == "rs" and tok.kind == "PUNCT" and tok.value == "." and i + 2 < len(tokens):
            meth = tokens[i + 1]
            if meth.kind == "IDENT" and meth.value in ("unwrap", "expect") and tokens[i + 2].value == "(":
                emit("APF104", Severity.WARNING, Category.RELIABILITY, f"Rust '.{meth.value}()' can panic in production.", meth.line, "Propagate errors with '?' or match/unwrap_or_else.", col=meth.col, cwe="CWE-248")

        if lang == "go" and tok.kind == "IDENT" and tok.value == "http" and i + 3 < len(tokens):
            if tokens[i + 1].value == "." and tokens[i + 2].value == "Client" and tokens[i + 3].value == "{":
                end_b = _match_brace_end(tokens, i + 3)
                if _find_obj_prop(tokens, i + 3, end_b, "Timeout") is None:
                    emit("APF101", Severity.WARNING, Category.RELIABILITY, "Go http.Client omits explicit Timeout.", tok.line, "Set http.Client{Timeout: 15 * time.Second}.", col=tok.col, cwe="CWE-400")

        if lang == "go" and tok.kind == "IDENT" and tok.value == "_" and i + 3 < len(tokens):
            if tokens[i + 1].value == "=" and tokens[i + 2].kind == "IDENT":
                is_call = False
                for look in range(i + 2, min(i + 6, len(tokens))):
                    if tokens[look].value == "(":
                        is_call = True
                        break
                    if tokens[look].value in (";", "}", "\n"):
                        break
                prev_comma = i > 0 and tokens[i - 1].value == ","
                is_hash_write = prev_comma and tokens[i + 2].value in ("mac", "hash", "buf", "sb", "h")
                if is_call and not is_hash_write:
                    emit("APF102", Severity.WARNING, Category.RELIABILITY, "Go error return value discarded via '_ = ...()'.", tok.line, "Check and handle returned errors explicitly.", col=tok.col, cwe="CWE-390", conf="medium")

        if lang == "js" and tok.kind == "IDENT" and tok.value == "catch":
            k = i + 1
            if k < len(tokens) and tokens[k].value == "(":
                k = _match_paren_end(tokens, k) + 1
            if k < len(tokens) and tokens[k].value == "{":
                end_b = _match_brace_end(tokens, k)
                if end_b == k + 1:
                    emit("APF102", Severity.WARNING, Category.RELIABILITY, "Empty catch block silently swallows errors.", tok.line, "Log, handle, or rethrow caught errors.", col=tok.col, cwe="CWE-390")

        if tok.kind == "IDENT" and tok.value == "while" and i + 3 < len(tokens):
            if tokens[i + 1].value == "(" and tokens[i + 2].value == "true" and tokens[i + 3].value == ")":
                k = i + 4
                if k < len(tokens) and tokens[k].value == "{":
                    end_b = _match_brace_end(tokens, k)
                    body_vals = {tokens[m].value for m in range(k + 1, end_b)}
                    if not (body_vals & {"break", "return", "throw", "panic"}):
                        emit("APF104", Severity.WARNING, Category.RELIABILITY, "Unbounded 'while (true)' loop lacks break/return.", tok.line, "Add an explicit step budget or termination guard.", col=tok.col, cwe="CWE-835", conf="medium")

        if tok.kind == "PUNCT" and tok.value == "{":
            end_b = _match_brace_end(tokens, i)
            if end_b - i > 200:
                continue
            model_idx = _find_obj_prop(tokens, i, end_b, "model")
            if model_idx is not None and model_idx < end_b:
                model_val = _resolve_str_tok(tokens[model_idx], str_env)
                if model_val is not None:
                    hit = match_retired_model(model_val, extra_retirements=extra_retirements, reference_date=today)
                    if hit is not None:
                        _key, sunset_iso, status, repl_note, sev, delta_days = hit
                        timing = f"shut down on {sunset_iso}" if status == "shutdown" else f"retires in {delta_days}d ({sunset_iso})"
                        emit("APF001", sev, Category.MIGRATION, f"Model '{model_val}' {timing}; migrate to {repl_note}.", tokens[model_idx].line, f"Replace '{model_val}' with {repl_note.split(' (', 1)[0]}.", col=tokens[model_idx].col)

                    model_norm = normalize_model_key(model_val)
                    tools_idx = _find_obj_prop(tokens, i, end_b, "tools")
                    if has_chat_ctx and tools_idx is not None:
                        if model_norm in RESPONSES_ONLY_TOOL_MODELS:
                            emit("APF002", Severity.ERROR, Category.MIGRATION, f"Model '{model_val}' does not support tools on chat.completions.", tokens[tools_idx].line, "Migrate to responses.create.", col=tokens[tools_idx].col)
                        elif model_norm == GPT6_LUNA_MODEL:
                            eff_i = _find_obj_prop(tokens, i, end_b, "reasoning_effort")
                            eff_v = _resolve_str_tok(tokens[eff_i], str_env) if eff_i is not None and eff_i < end_b else None
                            if eff_v != "none":
                                emit("APF002", Severity.ERROR, Category.MIGRATION, "gpt-6-luna supports chat.completions tools only with reasoning_effort='none'.", tokens[tools_idx].line, "Set reasoning_effort: 'none' or migrate to responses.create.", col=tokens[tools_idx].col)

                    if model_norm in GPT62_PLUS_MODELS:
                        for bad_p in GPT62_UNSUPPORTED_PARAMS:
                            p_i = _find_obj_prop(tokens, i, end_b, bad_p)
                            if p_i is not None:
                                emit("APF003", Severity.ERROR, Category.MIGRATION, f"Parameter '{bad_p}' is rejected on '{model_val}'.", tokens[p_i].line, f"Remove '{bad_p}'.", col=tokens[p_i].col)
                        inst_i = _find_obj_prop(tokens, i, end_b, "instructions")
                        if inst_i is not None:
                            emit("APF006", Severity.WARNING, Category.MIGRATION, f"Top-level 'instructions' is NOT prompt-cached on '{model_val}'.", tokens[inst_i].line, "Move reusable instructions into the first developer message in input.", col=tokens[inst_i].col)
                        pers_i = _find_obj_prop(tokens, i, end_b, "persistent")
                        if pers_i is not None and pers_i < end_b and tokens[pers_i].value == "true":
                            has_bounds = any(_find_obj_prop(tokens, i, end_b, bk) is not None for bk in ("max_turns", "max_steps", "timeout", "approval_policy"))
                            if not has_bounds:
                                emit("APF008", Severity.WARNING, Category.SECURITY, "Persistent autonomous mode omits max_turns, max_steps, timeout, or approval_policy bounds.", tokens[pers_i].line, "Add explicit turn/time/approval bounds.", col=tokens[pers_i].col, cwe="CWE-250")
                        r_i = _find_obj_prop(tokens, i, end_b, "reasoning")
                        if r_i is not None and r_i < end_b and tokens[r_i].value == "{":
                            r_end = _match_brace_end(tokens, r_i)
                            eff_i = _find_obj_prop(tokens, r_i, r_end, "effort")
                            if eff_i is not None and eff_i < r_end:
                                eff_v = _resolve_str_tok(tokens[eff_i], str_env)
                                if eff_v == "none" and model_norm in NO_NONE_REASONING_MODELS:
                                    emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects reasoning.effort='none'.", tokens[eff_i].line, "Use effort: 'low'.", col=tokens[eff_i].col)
                                elif eff_v == "minimal" and model_norm in NO_MINIMAL_REASONING_MODELS:
                                    emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects reasoning.effort='minimal'.", tokens[eff_i].line, "Use effort: 'low'.", col=tokens[eff_i].col)
                                elif eff_v == "minimal":
                                    emit("APF003", Severity.WARNING, Category.MIGRATION, f"Migrate reasoning.effort='minimal' to 'low' on '{model_val}'.", tokens[eff_i].line, "Use effort: 'low'.", col=tokens[eff_i].col)
                            mode_i = _find_obj_prop(tokens, r_i, r_end, "mode")
                            if mode_i is not None and mode_i < r_end and model_norm in GPT63_MODELS:
                                mv = _resolve_str_tok(tokens[mode_i], str_env)
                                if mv == "pro":
                                    emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra removed reasoning.mode='pro'.", tokens[mode_i].line, "Remove mode: 'pro' or switch to 'standard'.", col=tokens[mode_i].col)
                                elif mv == "persistent":
                                    if _find_obj_prop(tokens, r_i, r_end, "effort") is not None or _find_obj_prop(tokens, i, end_b, "reasoning_effort") is not None:
                                        emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra persistent reasoning requires effort / reasoning_effort to be unset.", tokens[mode_i].line, "Remove effort / reasoning_effort when mode='persistent'.", col=tokens[mode_i].col)
                                    has_bounds = any(_find_obj_prop(tokens, i, end_b, bk) is not None for bk in ("max_turns", "max_steps", "timeout", "approval_policy"))
                                    if not has_bounds:
                                        emit("APF008", Severity.WARNING, Category.SECURITY, "gpt-6.3-astra persistent mode omits turn/time/approval bounds.", tokens[mode_i].line, "Add explicit max_turns/timeout/approval_policy.", col=tokens[mode_i].col, cwe="CWE-250")
                            exp_i = _find_obj_prop(tokens, r_i, r_end, "experimental")
                            if exp_i is not None and exp_i < r_end and model_norm in GPT63_MODELS and tokens[exp_i].value == "{":
                                exp_end = _match_brace_end(tokens, exp_i)
                                pers_i = _find_obj_prop(tokens, exp_i, exp_end, "persistent")
                                if pers_i is not None and pers_i < exp_end and tokens[pers_i].value == "{":
                                    pers_end = _match_brace_end(tokens, pers_i)
                                    dl_i = _find_obj_prop(tokens, pers_i, pers_end, "deadline")
                                    dl_v = _resolve_str_tok(tokens[dl_i], str_env) if dl_i is not None and dl_i < pers_end else None
                                    if dl_v != "24h":
                                        emit("APF003", Severity.ERROR, Category.MIGRATION, f"gpt-6.3-astra reasoning.experimental.persistent.deadline must be '24h' (got {dl_v!r}).", tokens[pers_i].line, "Set deadline: '24h'.", col=tokens[pers_i].col)
                                    if _find_obj_prop(tokens, r_i, r_end, "effort") is not None or _find_obj_prop(tokens, i, end_b, "reasoning_effort") is not None:
                                        emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra persistent reasoning requires effort / reasoning_effort to be unset.", tokens[pers_i].line, "Remove effort / reasoning_effort when using persistent reasoning.", col=tokens[pers_i].col)
                                    tools_idx = _find_obj_prop(tokens, i, end_b, "tools")
                                    has_clock = False
                                    if tools_idx is not None:
                                        for t_k in range(tools_idx, end_b):
                                            if tokens[t_k].kind == "STR" and tokens[t_k].str_value.lower() == "clock":
                                                has_clock = True
                                                break
                                    if not has_clock:
                                        emit("APF003", Severity.WARNING, Category.MIGRATION, "gpt-6.3-astra persistent reasoning expects the hosted 'clock' tool in tools.", tokens[pers_i].line, "Include the hosted clock tool in tools.", col=tokens[pers_i].col)
                                    has_bounds = any(_find_obj_prop(tokens, i, end_b, bk) is not None for bk in ("max_turns", "max_steps", "timeout", "approval_policy"))
                                    if not has_bounds:
                                        emit("APF008", Severity.WARNING, Category.SECURITY, "gpt-6.3-astra persistent mode omits max_turns, max_steps, timeout, or approval_policy bounds.", tokens[pers_i].line, "Add explicit max_turns/timeout/approval_policy.", col=tokens[pers_i].col, cwe="CWE-250")
                        st_i = _find_obj_prop(tokens, i, end_b, "service_tier")
                        if st_i is not None and st_i < end_b:
                            st_v = _resolve_str_tok(tokens[st_i], str_env)
                            if st_v == "flex":
                                emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects service_tier='flex'.", tokens[st_i].line, "Remove service_tier='flex'.", col=tokens[st_i].col)
                            elif st_v == "ultrafast" and model_norm in GPT63_MODELS:
                                emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra rejects service_tier='ultrafast'.", tokens[st_i].line, "Switch to service_tier: 'fast'.", col=tokens[st_i].col)
                            elif st_v == "ultrafast" and model_norm.startswith("gpt-6.2"):
                                status, _s, days = resolve_retirement_status(ULTRAFAST_DOUBLING_DATE, today)
                                emit("APF007", Severity.ERROR if status == "shutdown" else Severity.WARNING, Category.MIGRATION, f"GPT-6.2 ultrafast doubles 3x->6x on 2027-03-01 ({days}d).", tokens[st_i].line, "Switch to service_tier: 'fast' or 'auto'.", col=tokens[st_i].col)

                    if has_responses_ctx:
                        for legacy_k, repl_k in (("response_format", "text.format"), ("max_tokens", "max_output_tokens"), ("prompt_cache_retention", "prompt_cache_options")):
                            if not is_anthropic_model(model_val):
                                lk_i = _find_obj_prop(tokens, i, end_b, legacy_k)
                                if lk_i is not None:
                                    emit("APF004", Severity.WARNING, Category.MIGRATION, f"Legacy '{legacy_k}' on responses.create; migrate to {repl_k}.", tokens[lk_i].line, f"Use {repl_k}.", col=tokens[lk_i].col)

                    if is_anthropic_model(model_val):
                        of_i = _find_obj_prop(tokens, i, end_b, "output_format")
                        if of_i is not None:
                            emit("APF003", Severity.ERROR, Category.MIGRATION, "Anthropic 'output_format' is deprecated; migrate to output_config.format.", tokens[of_i].line, "Use output_config: { format: ... }.", col=tokens[of_i].col)
                        if _find_obj_prop(tokens, i, end_b, "max_tokens") is None:
                            emit("APF004", Severity.WARNING, Category.MIGRATION, "Anthropic Messages payload omits required max_tokens.", tokens[model_idx].line, "Set max_tokens explicitly.", col=tokens[model_idx].col)
                        for rem_p in ("temperature", "top_p", "top_k"):
                            rp_i = _find_obj_prop(tokens, i, end_b, rem_p)
                            if rp_i is not None:
                                emit("APF009", Severity.ERROR, Category.MIGRATION, f"Anthropic API 2026-10-21 removes '{rem_p}' (HTTP 400).", tokens[rp_i].line, f"Remove '{rem_p}'.", col=tokens[rp_i].col)
                        if is_always_on_thinking_claude(model_val):
                            th_i = _find_obj_prop(tokens, i, end_b, "thinking")
                            if th_i is not None and th_i < end_b and tokens[th_i].value == "{":
                                th_end = _match_brace_end(tokens, th_i)
                                tt_i = _find_obj_prop(tokens, th_i, th_end, "type")
                                if tt_i is not None and tt_i < th_end and _resolve_str_tok(tokens[tt_i], str_env) == "disabled":
                                    emit("APF009", Severity.ERROR, Category.MIGRATION, f"Thinking is always on for '{model_val}'; thinking.type='disabled' fails.", tokens[tt_i].line, "Remove thinking: { type: 'disabled' }.", col=tokens[tt_i].col)
                                if _find_obj_prop(tokens, th_i, th_end, "budget_tokens") is not None or (tt_i is not None and tt_i < th_end and _resolve_str_tok(tokens[tt_i], str_env) == "enabled"):
                                    emit("APF009", Severity.ERROR, Category.MIGRATION, f"Legacy thinking.budget_tokens / type='enabled' returns HTTP 400 on '{model_val}'.", tokens[th_i].line, "Remove legacy thinking flags and tune output_config.effort.", col=tokens[th_i].col)
                        if model_norm.startswith(("claude-opus-5-6", "claude-sonnet-5-6", "claude-opus-5-5")):
                            th_bt = _find_obj_prop(tokens, i, end_b, "thinking")
                            if th_bt is not None and th_bt < end_b and tokens[th_bt].value == "{":
                                th_bt_end = _match_brace_end(tokens, th_bt)
                                tt_bt = _find_obj_prop(tokens, th_bt, th_bt_end, "type")
                                if tt_bt is not None and tt_bt < th_bt_end and _resolve_str_tok(tokens[tt_bt], str_env) == "between_tools":
                                    emit("APF009", Severity.ERROR, Category.MIGRATION, f"'{model_val}' returns HTTP 400 for thinking.type='between_tools'.", tokens[tt_bt].line, "Remove between_tools thinking mode and tune output_config.effort.", col=tokens[tt_bt].col)
                        for tok_k in ("max_input_tokens", "context_window", "max_tokens"):
                            tk_h = _find_obj_prop(tokens, i, end_b, tok_k)
                            if tk_h is not None and tk_h < end_b and model_norm.startswith("claude-haiku-5-5"):
                                raw_h = tokens[tk_h].value.replace("_", "")
                                val_h = int(raw_h) if tokens[tk_h].kind == "NUM" and raw_h.isdigit() else num_env.get(tokens[tk_h].value)
                                if val_h is not None and val_h > CLAUDE_HAIKU_55_CLIFF_THRESHOLD:
                                    emit("APF007", Severity.WARNING, Category.MIGRATION, f"claude-haiku-5-5 {tok_k}={val_h:,} exceeds 100,000-token tier (5x pricing jump).", tokens[tk_h].line, "Compact context below 100,000 tokens.", col=tokens[tk_h].col)

            for tok_k in ("max_input_tokens", "context_window", "max_output_tokens", "max_tokens"):
                tk_i = _find_obj_prop(tokens, i, end_b, tok_k)
                if tk_i is not None and tk_i < end_b:
                    raw_num = tokens[tk_i].value.replace("_", "")
                    val_n = int(raw_num) if tokens[tk_i].kind == "NUM" and raw_num.isdigit() else num_env.get(tokens[tk_i].value)
                    if val_n is not None and val_n > CONTEXT_CLIFF_TOKEN_THRESHOLD:
                        emit("APF007", Severity.WARNING, Category.MIGRATION, f"{tok_k}={val_n:,} exceeds 272,000-token pricing cliff.", tokens[tk_i].line, "Compact context below 272,000 tokens.", col=tokens[tk_i].col)

        if tok.kind == "IDENT" and tok.value in ("function", "func", "fn"):
            params = _extract_fn_params(tokens, i + 1, lang)
            b_idx = i + 1
            while b_idx < len(tokens) and tokens[b_idx].value not in ("{", ";"):
                b_idx += 1
            if b_idx >= len(tokens) or tokens[b_idx].value != "{":
                continue
            b_end = _match_brace_end(tokens, b_idx)
            tainted_vars = {p: TaintHop(file_label, tok.line, p, "source") for p in params if _TAINT_PARAM_RE.match(p)}
            if not tainted_vars:
                continue
            for m in range(b_idx + 1, b_end):
                mt = tokens[m]
                if mt.kind == "IDENT" and m + 2 < b_end and tokens[m + 1].value in ("=", ":="):
                    rhs = tokens[m + 2]
                    if rhs.kind == "IDENT" and rhs.value in tainted_vars:
                        tainted_vars[mt.value] = tainted_vars[rhs.value]

                if lang == "js" and mt.value in ("exec", "execSync", "spawnSync") and m + 2 < b_end and tokens[m + 1].value == "(":
                    arg_end = _match_paren_end(tokens, m + 1)
                    for a in range(m + 2, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, mt.value, "sink"))
                            emit("APF201", Severity.ERROR, Category.SECURITY, f"Tainted input reaches command sink '{mt.value}'.", mt.line, "Use execFile with fixed argv array.", col=mt.col, cwe="CWE-78", taint_hops=hops)
                            break
                elif lang == "js" and mt.value == "eval" and m + 2 < b_end and tokens[m + 1].value == "(":
                    arg_end = _match_paren_end(tokens, m + 1)
                    for a in range(m + 2, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, "eval", "sink"))
                            emit("APF202", Severity.ERROR, Category.SECURITY, "Tainted input reaches eval().", mt.line, "Remove eval() and parse data safely.", col=mt.col, cwe="CWE-94", taint_hops=hops)
                            break
                elif lang == "js" and mt.value in ("readFile", "readFileSync") and m + 2 < b_end and tokens[m + 1].value == "(":
                    arg_end = _match_paren_end(tokens, m + 1)
                    for a in range(m + 2, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, mt.value, "sink"))
                            emit("APF203", Severity.ERROR, Category.SECURITY, f"Tainted path reaches '{mt.value}' without root containment check.", mt.line, "Resolve path and assert it stays inside workspace root.", col=mt.col, cwe="CWE-22", taint_hops=hops)
                            break
                elif lang == "js" and mt.value == "fetch" and m + 2 < b_end and tokens[m + 1].value == "(" and not has_ssrf_guard_file:
                    arg_end = _match_paren_end(tokens, m + 1)
                    for a in range(m + 2, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, "fetch", "sink"))
                            emit("APF204", Severity.ERROR, Category.SECURITY, "Tainted URL reaches fetch() without HTTPS/host validation.", mt.line, "Validate URL.protocol === 'https:' and host allowlist.", col=mt.col, cwe="CWE-918", taint_hops=hops)
                            break
                elif lang == "go" and mt.value == "Command" and m >= 2 and tokens[m - 2].value == "exec" and m + 1 < b_end and tokens[m + 1].value == "(":
                    arg_end = _match_paren_end(tokens, m + 1)
                    for a in range(m + 2, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, "exec.Command", "sink"))
                            emit("APF201", Severity.ERROR, Category.SECURITY, "Tainted input reaches exec.Command.", mt.line, "Allowlist binary name and validate arguments.", col=mt.col, cwe="CWE-78", taint_hops=hops)
                            break
                elif lang == "go" and mt.value == "Get" and m >= 2 and tokens[m - 2].value == "http" and m + 1 < b_end and tokens[m + 1].value == "(" and not has_ssrf_guard_file:
                    arg_end = _match_paren_end(tokens, m + 1)
                    for a in range(m + 2, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, "http.Get", "sink"))
                            emit("APF204", Severity.ERROR, Category.SECURITY, "Tainted URL reaches http.Get without scheme/host check.", mt.line, "Parse URL, enforce HTTPS + allowlist, and use http.Client with Timeout.", col=mt.col, cwe="CWE-918", taint_hops=hops)
                            break
                elif lang == "rs" and mt.value == "Command" and m + 3 < b_end and tokens[m + 1].value == "::" and tokens[m + 2].value == "new" and tokens[m + 3].value == "(":
                    arg_end = _match_paren_end(tokens, m + 3)
                    for a in range(m + 4, arg_end):
                        if tokens[a].kind == "IDENT" and tokens[a].value in tainted_vars:
                            hops = (tainted_vars[tokens[a].value], TaintHop(file_label, mt.line, "Command::new", "sink"))
                            emit("APF201", Severity.ERROR, Category.SECURITY, "Tainted input reaches Command::new.", mt.line, "Allowlist command executables and validate args.", col=mt.col, cwe="CWE-78", taint_hops=hops)
                            break

                if mt.kind == "IDENT" and mt.value in summaries and m + 1 < b_end and tokens[m + 1].value == "(":
                    cal_sum = summaries[mt.value]
                    arg_end = _match_paren_end(tokens, m + 1)
                    groups = _split_arg_groups(tokens, m + 1, arg_end)
                    for p_idx, rule_id, sink_line, sink_label in cal_sum.sink_rules_by_param:
                        if p_idx >= len(groups):
                            continue
                        if rule_id == "APF204" and has_ssrf_guard_file:
                            continue
                        for a_tok in groups[p_idx]:
                            if a_tok.kind == "IDENT" and a_tok.value in tainted_vars:
                                cf_hops: tuple[TaintHop, ...] = (
                                    tainted_vars[a_tok.value],
                                    TaintHop(file_label, mt.line, f"{mt.value}()", "call"),
                                    TaintHop(cal_sum.file_path, sink_line, sink_label, "sink"),
                                )
                                cwe = {"APF201": "CWE-78", "APF202": "CWE-94", "APF203": "CWE-22", "APF204": "CWE-918"}.get(rule_id)
                                emit(rule_id, Severity.ERROR, Category.SECURITY, f"Cross-file taint flows via '{mt.value}()' into '{sink_label}'.", mt.line, f"Sanitize argument before calling '{mt.value}()' or validate inside callee.", col=mt.col, cwe=cwe, taint_hops=cf_hops)
                                break

    if lang == "js" and "fetch(" in raw_src and "signal" not in raw_src and "abortsignal" not in raw_low:
        for tok in tokens:
            if tok.kind == "IDENT" and tok.value == "fetch":
                emit("APF101", Severity.WARNING, Category.RELIABILITY, "fetch() call omits AbortSignal timeout.", tok.line, "Pass signal: AbortSignal.timeout(15_000) or AbortController.", col=tok.col, cwe="CWE-400", conf="medium")
                break

    if has_oauth_ctx and not has_iss_check:
        emit("APF306", Severity.WARNING, Category.SECURITY, "OAuth token-exchange flow lacks RFC 9207 'iss' issuer validation (MCP 2026-07-28).", 1, "Validate the OAuth callback 'iss' parameter before redeeming the code.", cwe="CWE-345", conf="medium")

    return (findings, suppressed_count)
