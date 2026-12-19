"""Python AST scanner covering APF001-APF009, APF101-APF104, APF201-APF204, and APF301-APF306."""

from __future__ import annotations

import ast
import re
from datetime import date

from agent_preflight.models import Category, Finding, FunctionSummary, Severity, TaintHop
from agent_preflight.rules import (
    CONTEXT_CLIFF_TOKEN_THRESHOLD,
    EU_RESIDENCY_TIER_MODELS,
    GPT6_LUNA_MODEL,
    GPT62_PLUS_MODELS,
    GPT62_UNSUPPORTED_PARAMS,
    GPT63_MODELS,
    NO_MINIMAL_REASONING_MODELS,
    NO_NONE_REASONING_MODELS,
    RESPONSES_ONLY_TOOL_MODELS,
    RETIRED_API_ENDPOINTS,
    ULTRAFAST_DOUBLING_DATE,
    is_anthropic_model,
    is_prefill_disallowed_claude,
    is_rule_table_name,
    match_retired_model,
    normalize_model_key,
    resolve_retirement_status,
)

_SUPPRESS_RE = re.compile(r"#\s*preflight:\s*ignore(?:\[([A-Z0-9,\s]+)\])?", re.IGNORECASE)
_TAINT_PARAM_RE = re.compile(
    r"^(?:path|file_path|filepath|filename|url|target_url|cmd|command|query|body|payload|req|request|event|message|text|prompt|user_input|tool_args|mcp_args)$",
    re.IGNORECASE,
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/API key", re.compile(r"\bsk-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b")),
    ("GitHub PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)
_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_NON_LOOPBACK_HTTP_RE = re.compile(r"(?i)^http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])")

_SANITIZER_CALLS: frozenset[str] = frozenset({
    "shlex.quote",
    "shlex.split",
    "os.path.basename",
    "basename",
    "int",
    "float",
    "uuid.UUID",
    "escape",
    "html.escape",
})
_SOURCE_CALLS: frozenset[str] = frozenset({
    "input",
    "get_user_input",
    "read_prompt",
    "fetch_prompt",
    "args.get",
    "form.get",
    "query_params.get",
    "json.loads",
    "request.get_json",
    "request.json",
})
_HTTP_TIMEOUT_CALLS: frozenset[str] = frozenset({
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.patch",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.delete",
    "httpx.request",
    "urllib.request.urlopen",
})
_VOLATILE_CALLS: frozenset[str] = frozenset({
    "datetime.now",
    "datetime.utcnow",
    "datetime.datetime.now",
    "time.time",
    "uuid.uuid4",
})


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        if base is not None:
            return f"{base}.{node.attr}"
    return None


def _parse_suppressions(raw_lines: list[str]) -> dict[int, set[str] | None]:
    suppressed: dict[int, set[str] | None] = {}
    for idx, line_txt in enumerate(raw_lines, start=1):
        hit = _SUPPRESS_RE.search(line_txt)
        if not hit:
            continue
        raw_ids = hit.group(1)
        if raw_ids:
            suppressed[idx] = {part.strip().upper() for part in raw_ids.split(",") if part.strip()}
        else:
            suppressed[idx] = None
    return suppressed


def _is_suppressed(suppressed: dict[int, set[str] | None], line_no: int, rule_id: str) -> bool:
    for cand in (line_no, line_no - 1):
        entry = suppressed.get(cand)
        if cand in suppressed:
            if entry is None or rule_id in entry:
                return True
    return False


def _dict_str_key_map(dict_node: ast.Dict) -> dict[str, ast.AST]:
    mapped: dict[str, ast.AST] = {}
    for k_node, v_node in zip(dict_node.keys, dict_node.values):
        if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
            mapped[k_node.value] = v_node
    return mapped


def _resolve_str(node: ast.AST, str_env: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return str_env.get(node.id)
    return None


def _resolve_int(node: ast.AST, num_env: dict[str, int]) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name):
        return num_env.get(node.id)
    return None


def _expr_contains_volatile(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = _dotted(sub.func)
            if name in _VOLATILE_CALLS:
                return True
    return False


def _is_abstract_or_protocol(func_node: ast.FunctionDef | ast.AsyncFunctionDef, class_stack: list[str]) -> bool:
    if any(cls.endswith("Protocol") or cls.endswith("Error") or cls.endswith("Exception") for cls in class_stack):
        return True
    for dec in func_node.decorator_list:
        dname = _dotted(dec)
        if dname and (dname.endswith("abstractmethod") or dname.endswith("overload")):
            return True
    return False


def _is_stub_body(stmts: list[ast.stmt]) -> bool:
    body = list(stmts)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    if len(body) != 1:
        return False
    only = body[0]
    if isinstance(only, ast.Pass):
        return True
    if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
        return True
    return False


def _has_loop_bound(loop_node: ast.While) -> bool:
    for sub in ast.walk(loop_node):
        if isinstance(sub, (ast.Break, ast.Return, ast.Raise)):
            return True
        if isinstance(sub, ast.Name) and any(tag in sub.id.lower() for tag in ("max_", "limit", "budget", "steps", "turns", "retries")):
            return True
    return False


def _is_ssrf_guard(test_node: ast.AST, var_name: str) -> bool:
    src = ast.unparse(test_node).lower()
    return (
        var_name.lower() in src
        and ("https" in src or "allowed_hosts" in src or "allowlist" in src or "scheme" in src)
    )


def _is_path_guard(test_node: ast.AST, var_name: str) -> bool:
    src = ast.unparse(test_node).lower()
    return var_name.lower() in src and ("is_relative_to" in src or "relative_to" in src or "startswith" in src)


def scan_python_source(
    raw_src: str,
    file_label: str,
    *,
    initial_str_vars: dict[str, str] | None = None,
    initial_num_vars: dict[str, int] | None = None,
    callee_summaries: dict[str, FunctionSummary] | None = None,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> tuple[list[Finding], int]:
    """Scan Python source code and return (findings, suppressed_count)."""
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
        if _is_suppressed(suppressed_map, line_no, rule_id):
            suppressed_count += 1
            return
        snippet = raw_lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(raw_lines) else ""
        findings.append(Finding(
            rule_id=rule_id,
            severity=sev,
            category=cat,
            message=msg,
            file_path=file_label,
            line=max(1, line_no),
            column=max(1, col),
            snippet=snippet,
            remediation=remediation,
            cwe_id=cwe,
            confidence=conf,
            taint_hops=taint_hops,
        ))

    try:
        tree = ast.parse(raw_src)
    except SyntaxError as exc:
        emit(
            "APF102",
            Severity.WARNING,
            Category.RELIABILITY,
            f"Python syntax error prevents full AST analysis: {exc.msg}.",
            exc.lineno or 1,
            "Fix syntax error so agent-preflight can verify the module.",
            conf="high",
        )
        return (findings, suppressed_count)

    str_env: dict[str, str] = dict(initial_str_vars or {})
    num_env: dict[str, int] = dict(initial_num_vars or {})
    summaries: dict[str, FunctionSummary] = dict(callee_summaries or {})

    has_anthropic_import = False
    has_claude_agent_sdk = False
    has_oauth_context = False
    has_issuer_check = False
    has_hmac_verify = False
    raw_low = raw_src.lower()
    if any(tok in raw_low for tok in ("exchange_code", "token_endpoint", "/oauth/token", "authorization_code")):
        has_oauth_context = True
    if any(tok in raw_low for tok in ("\"iss\"", "'iss'", "validate_issuer", "expected_issuer", "allowed_issuer")):
        has_issuer_check = True
    if any(tok in raw_low for tok in ("hmac.compare_digest", "compare_digest", "verify_state_handle")):
        has_hmac_verify = True

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "anthropic" or alias.name.startswith("anthropic."):
                    has_anthropic_import = True
                if alias.name == "claude_agent_sdk" or alias.name.startswith("claude_agent_sdk."):
                    has_claude_agent_sdk = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "anthropic" or node.module.startswith("anthropic."):
                has_anthropic_import = True
            if node.module == "claude_agent_sdk" or node.module.startswith("claude_agent_sdk."):
                has_claude_agent_sdk = True

    # First pass: collect top-level scalar constants (ignoring rule-table assignments)
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tname = node.targets[0].id
            if not is_rule_table_name(tname):
                if isinstance(node.value, ast.Constant):
                    if isinstance(node.value.value, str):
                        str_env[tname] = node.value.value
                    elif isinstance(node.value.value, int) and not isinstance(node.value.value, bool):
                        num_env[tname] = node.value.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            tname = node.target.id
            if not is_rule_table_name(tname) and isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str):
                    str_env[tname] = node.value.value
                elif isinstance(node.value.value, int) and not isinstance(node.value.value, bool):
                    num_env[tname] = node.value.value

    def check_model_id(raw_model: str, line_no: int) -> None:
        hit = match_retired_model(raw_model, extra_retirements=extra_retirements, reference_date=reference_date)
        if hit is not None:
            _key, sunset_iso, status, repl_note, sev, delta_days = hit
            timing = f"shut down on {sunset_iso}" if status == "shutdown" else f"retires in {delta_days}d ({sunset_iso})"
            emit(
                "APF001",
                sev,
                Category.MIGRATION,
                f"Model '{raw_model}' {timing}; migrate to {repl_note}.",
                line_no,
                f"Replace '{raw_model}' with a supported model such as {repl_note.split(' (', 1)[0]}.",
                conf="high",
            )

    def check_call(call_node: ast.Call, local_str: dict[str, str], local_num: dict[str, int]) -> None:
        name = _dotted(call_node.func) or ""
        kw_map = {kw.arg: kw for kw in call_node.keywords if kw.arg is not None}
        model_val: str | None = None
        if "model" in kw_map:
            model_val = _resolve_str(kw_map["model"].value, local_str)
            if model_val is not None:
                check_model_id(model_val, call_node.lineno)
        model_norm = normalize_model_key(model_val) if model_val else ""

        is_chat_completions = name.endswith("chat.completions.create")
        is_responses = name.endswith("responses.create") or name.endswith("responses.stream")
        is_messages = name.endswith("messages.create") or name.endswith("messages.stream")
        is_anthropic_call = (model_val is not None and is_anthropic_model(model_val)) or (has_anthropic_import and is_messages)

        # APF002: chat.completions + tools on Responses-only models (plus gpt-6-luna nuance)
        if is_chat_completions and ("tools" in kw_map or "functions" in kw_map or "tool_choice" in kw_map):
            if model_norm in RESPONSES_ONLY_TOOL_MODELS:
                emit(
                    "APF002",
                    Severity.ERROR,
                    Category.MIGRATION,
                    f"Model '{model_val}' does not support tools on chat.completions; use responses.create.",
                    call_node.lineno,
                    "Migrate tool-calling requests to client.responses.create.",
                    conf="high",
                )
            elif model_norm == GPT6_LUNA_MODEL:
                eff_val = _resolve_str(kw_map["reasoning_effort"].value, local_str) if "reasoning_effort" in kw_map else None
                if eff_val != "none":
                    emit(
                        "APF002",
                        Severity.ERROR,
                        Category.MIGRATION,
                        "gpt-6-luna supports tools on chat.completions only when reasoning_effort='none'.",
                        call_node.lineno,
                        "Set reasoning_effort='none' or migrate to responses.create.",
                        conf="high",
                    )

        # APF003: reasoning, sampling, service_tier, Claude output_format
        if model_norm in GPT62_PLUS_MODELS:
            for bad_param in GPT62_UNSUPPORTED_PARAMS:
                if bad_param in kw_map:
                    emit(
                        "APF003",
                        Severity.ERROR,
                        Category.MIGRATION,
                        f"Parameter '{bad_param}' is rejected on '{model_val}'.",
                        kw_map[bad_param].lineno or call_node.lineno,
                        f"Remove '{bad_param}' when calling '{model_val}'.",
                        conf="high",
                    )

        if "reasoning_effort" in kw_map:
            eff = _resolve_str(kw_map["reasoning_effort"].value, local_str)
            if eff == "none" and model_norm in NO_NONE_REASONING_MODELS:
                emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects reasoning_effort='none'.", call_node.lineno, "Use reasoning_effort='low'.", conf="high")
            elif eff == "minimal" and model_norm in NO_MINIMAL_REASONING_MODELS:
                emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects reasoning_effort='minimal'.", call_node.lineno, "Use reasoning_effort='low'.", conf="high")
            elif eff == "minimal" and model_norm in GPT62_PLUS_MODELS:
                emit("APF003", Severity.WARNING, Category.MIGRATION, f"Migrate reasoning_effort='minimal' to 'low' on '{model_val}'.", call_node.lineno, "Switch to reasoning_effort='low'.", conf="high")
            elif eff == "max" and is_chat_completions and model_norm in GPT63_MODELS:
                emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra rejects reasoning_effort='max' on chat.completions.", call_node.lineno, "Use 'xhigh' or migrate to responses.create.", conf="high")

        if "reasoning" in kw_map and isinstance(kw_map["reasoning"].value, ast.Dict):
            rmap = _dict_str_key_map(kw_map["reasoning"].value)
            if "effort" in rmap:
                eff = _resolve_str(rmap["effort"], local_str)
                if eff == "none" and model_norm in NO_NONE_REASONING_MODELS:
                    emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects reasoning.effort='none'.", call_node.lineno, "Set reasoning={'effort': 'low'}.", conf="high")
                elif eff == "minimal" and model_norm in NO_MINIMAL_REASONING_MODELS:
                    emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects reasoning.effort='minimal'.", call_node.lineno, "Set reasoning={'effort': 'low'}.", conf="high")
                elif eff == "minimal" and model_norm in GPT62_PLUS_MODELS:
                    emit("APF003", Severity.WARNING, Category.MIGRATION, f"Migrate reasoning.effort='minimal' to 'low' on '{model_val}'.", call_node.lineno, "Set reasoning={'effort': 'low'}.", conf="high")
            if "mode" in rmap and model_norm in GPT63_MODELS:
                mode_val = _resolve_str(rmap["mode"], local_str)
                if mode_val == "pro":
                    emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra removed reasoning.mode='pro'.", call_node.lineno, "Remove mode='pro' or switch to 'standard'.", conf="high")

        if "service_tier" in kw_map:
            tier_val = _resolve_str(kw_map["service_tier"].value, local_str)
            if tier_val == "flex" and model_norm in GPT62_PLUS_MODELS:
                emit("APF003", Severity.ERROR, Category.MIGRATION, f"'{model_val}' rejects service_tier='flex'.", call_node.lineno, "Remove service_tier='flex'.", conf="high")
            if tier_val == "ultrafast" and model_norm in GPT63_MODELS:
                emit("APF003", Severity.ERROR, Category.MIGRATION, "gpt-6.3-astra does not support service_tier='ultrafast'.", call_node.lineno, "Switch to service_tier='fast' or 'auto'.", conf="high")
            elif tier_val == "ultrafast" and model_norm.startswith("gpt-6.2"):
                status, _sev, days = resolve_retirement_status(ULTRAFAST_DOUBLING_DATE, reference_date)
                sev_u = Severity.ERROR if status == "shutdown" else Severity.WARNING
                msg_u = (
                    "GPT-6.2 service_tier='ultrafast' pricing doubled to 6x Standard on 2027-03-01."
                    if status == "shutdown"
                    else f"GPT-6.2 service_tier='ultrafast' doubles from 3x to 6x Standard in {days}d (2027-03-01)."
                )
                emit("APF007", sev_u, Category.MIGRATION, msg_u, call_node.lineno, "Evaluate switching to service_tier='fast' or 'auto'.", conf="high")
            if tier_val in ("fast", "priority") and model_norm in EU_RESIDENCY_TIER_MODELS and "eu" in raw_low:
                emit("APF004", Severity.WARNING, Category.MIGRATION, f"EU data residency deprecates service_tier='{tier_val}' on '{model_val}' (2027-01-11).", call_node.lineno, "Migrate to standard tier or newer residency-supported model.", conf="medium")

        # APF004 & APF006: Responses legacy params + GPT-6.2/6.3 uncached instructions
        if is_responses:
            for legacy_kw, repl_kw in (
                ("response_format", "text={'format': ...}"),
                ("max_tokens", "max_output_tokens"),
                ("messages", "input"),
                ("prompt_cache_retention", "prompt_cache_options={'ttl': '30m'}"),
            ):
                if legacy_kw in kw_map:
                    emit("APF004", Severity.WARNING, Category.MIGRATION, f"Legacy parameter '{legacy_kw}' used on responses.create; replace with {repl_kw}.", kw_map[legacy_kw].lineno or call_node.lineno, f"Use {repl_kw}.", conf="high")

            if "instructions" in kw_map:
                if model_norm in GPT62_PLUS_MODELS:
                    emit(
                        "APF006",
                        Severity.WARNING,
                        Category.MIGRATION,
                        f"Top-level 'instructions' is NOT prompt-cached on '{model_val}' (appended after input).",
                        kw_map["instructions"].lineno or call_node.lineno,
                        "Move reusable system instructions into the first {'role': 'developer', 'content': ...} item inside input.",
                        conf="high",
                    )
                if _expr_contains_volatile(kw_map["instructions"].value):
                    emit(
                        "APF006",
                        Severity.WARNING,
                        Category.MIGRATION,
                        "Volatile timestamp/UUID inside 'instructions' invalidates prompt cache on every call.",
                        kw_map["instructions"].lineno or call_node.lineno,
                        "Keep prefix static and append volatile metadata at the end of user input.",
                        conf="high",
                    )

        # APF007: >272K context pricing cliff
        for tok_kw in ("max_input_tokens", "context_window", "max_tokens", "max_output_tokens"):
            if tok_kw in kw_map:
                n_val = _resolve_int(kw_map[tok_kw].value, local_num)
                if n_val is not None and n_val > CONTEXT_CLIFF_TOKEN_THRESHOLD:
                    emit("APF007", Severity.WARNING, Category.MIGRATION, f"{tok_kw}={n_val:,} exceeds 272,000-token pricing cliff (2x input / 1.5x output).", kw_map[tok_kw].lineno or call_node.lineno, "Chunk/compact context below 272,000 tokens.", conf="high")

        # APF008: OpenAI Agents SDK / codex_tool / SandboxAgent Manifest
        if name.endswith("codex_tool"):
            if not any(k in kw_map for k in ("sandbox", "sandbox_options", "working_directory", "cwd")):
                emit("APF008", Severity.WARNING, Category.SECURITY, "codex_tool() omits explicit sandbox or working_directory bounds.", call_node.lineno, "Pass workspace-scoped sandbox options to codex_tool.", cwe="CWE-250", conf="medium")
        if name.endswith("SandboxAgent") or name.endswith("Manifest"):
            if "allow_symlinks" in kw_map and isinstance(kw_map["allow_symlinks"].value, ast.Constant) and kw_map["allow_symlinks"].value.value is True:
                emit("APF008", Severity.WARNING, Category.SECURITY, "Sandbox Manifest enables allow_symlinks=True, risking symlink escape.", call_node.lineno, "Keep allow_symlinks=False unless strictly validated.", cwe="CWE-59", conf="high")
            for k_perm in ("network", "filesystem"):
                if k_perm in kw_map and _resolve_str(kw_map[k_perm].value, local_str) in ("all", "unrestricted", "*"):
                    emit("APF008", Severity.ERROR, Category.SECURITY, f"Sandbox Manifest grants unrestricted {k_perm} access.", call_node.lineno, f"Scope {k_perm} permissions to explicit allowlists.", cwe="CWE-250", conf="high")

        # APF003 / APF004 / APF009: Anthropic Messages API & 2026-10-21 breaks & Agent SDK
        if is_anthropic_call:
            if "output_format" in kw_map:
                emit("APF003", Severity.ERROR, Category.MIGRATION, "Anthropic 'output_format' is deprecated; migrate to output_config={'format': ...}.", kw_map["output_format"].lineno or call_node.lineno, "Replace output_format with output_config={'format': ...}.", conf="high")
            if is_messages and "max_tokens" not in kw_map:
                emit("APF004", Severity.WARNING, Category.MIGRATION, "Anthropic messages.create() requires explicit max_tokens.", call_node.lineno, "Add max_tokens (e.g. max_tokens=1024).", conf="high")
            for removed_kw in ("temperature", "top_p", "top_k"):
                if removed_kw in kw_map:
                    emit("APF009", Severity.ERROR, Category.MIGRATION, f"Anthropic API 2026-10-21 removes '{removed_kw}' (HTTP 400 even at default values).", kw_map[removed_kw].lineno or call_node.lineno, f"Remove '{removed_kw}' from Anthropic messages.create().", conf="high")
            if model_norm.startswith("claude-opus-4-8") and "speed" in kw_map and _resolve_str(kw_map["speed"].value, local_str) == "fast":
                emit("APF009", Severity.ERROR, Category.MIGRATION, "claude-opus-4-8 speed='fast' was retired on 2026-11-30.", kw_map["speed"].lineno or call_node.lineno, "Remove speed='fast' or migrate to claude-opus-5-5.", conf="high")
            if "messages" in kw_map and isinstance(kw_map["messages"].value, ast.List) and kw_map["messages"].value.elts:
                elts = kw_map["messages"].value.elts
                last_elt = elts[-1]
                if isinstance(last_elt, ast.Dict):
                    lmap = _dict_str_key_map(last_elt)
                    if "role" in lmap and _resolve_str(lmap["role"], local_str) == "assistant":
                        if not model_val or is_prefill_disallowed_claude(model_val):
                            emit("APF009", Severity.ERROR, Category.MIGRATION, "Assistant message prefill returns HTTP 400 on Claude 4.6+ / 5.x models.", getattr(last_elt, "lineno", call_node.lineno), "Remove trailing assistant prefill and use structured output_config.", conf="high")
                for elt in elts:
                    if not isinstance(elt, ast.Dict):
                        continue
                    emap = _dict_str_key_map(elt)
                    role = _resolve_str(emap["role"], local_str) if "role" in emap else None
                    content = emap.get("content")
                    if isinstance(content, ast.List):
                        for blk in content.elts:
                            if not isinstance(blk, ast.Dict):
                                continue
                            bmap = _dict_str_key_map(blk)
                            btype = _resolve_str(bmap["type"], local_str) if "type" in bmap else None
                            if role == "assistant" and btype == "document":
                                emit("APF009", Severity.ERROR, Category.MIGRATION, "Anthropic API 2026-10-21 rejects document blocks inside assistant messages.", getattr(blk, "lineno", call_node.lineno), "Move document blocks to user messages.", conf="high")
                            if role == "user" and btype == "text" and "citations" in bmap:
                                cit = bmap["citations"]
                                if isinstance(cit, ast.List) and cit.elts:
                                    emit("APF009", Severity.ERROR, Category.MIGRATION, "Anthropic API 2026-10-21 rejects non-empty citations on user text blocks.", getattr(blk, "lineno", call_node.lineno), "Remove citations from user text blocks.", conf="high")

        if has_claude_agent_sdk or name.endswith("ClaudeAgentOptions"):
            pm = _resolve_str(kw_map["permission_mode"].value, local_str) if "permission_mode" in kw_map else None
            if pm == "bypassPermissions":
                emit("APF009", Severity.ERROR, Category.SECURITY, "Claude Agent SDK permission_mode='bypassPermissions' disables tool approval safeguards.", call_node.lineno, "Use explicit permission rules and PreSkillShellCommand hooks.", cwe="CWE-250", conf="high")

        # APF005: History prefix mutation
        if any(name.endswith(sfx) for sfx in (".pop", ".insert")) and any(name.startswith(pfx) for pfx in ("messages", "history", "input", "conversation")):
            if call_node.args and isinstance(call_node.args[0], ast.Constant) and call_node.args[0].value == 0:
                emit("APF005", Severity.WARNING, Category.RELIABILITY, f"Prefix mutation '{name}(0, ...)' drops cached GPT-6.2/6.3 reasoning items.", call_node.lineno, "Append messages instead of mutating index 0.", conf="medium")

        # APF101: Missing or None HTTP timeout
        if name in _HTTP_TIMEOUT_CALLS:
            if "timeout" not in kw_map:
                emit("APF101", Severity.WARNING, Category.RELIABILITY, f"Outbound call '{name}' omits an explicit timeout.", call_node.lineno, "Pass timeout=15.0 (or a bounded float/Timeout object).", cwe="CWE-400", conf="medium")
            elif isinstance(kw_map["timeout"].value, ast.Constant) and kw_map["timeout"].value.value is None:
                emit("APF101", Severity.WARNING, Category.RELIABILITY, f"Outbound call '{name}' sets timeout=None (unbounded wait).", call_node.lineno, "Set a finite timeout.", cwe="CWE-400", conf="high")

        # APF301: Unpinned npx/uvx subprocess list
        if name in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output") and call_node.args:
            first_arg = call_node.args[0]
            if isinstance(first_arg, ast.List) and len(first_arg.elts) >= 2:
                cmd0 = _resolve_str(first_arg.elts[0], local_str)
                if cmd0 in ("npx", "uvx", "pipx", "bunx"):
                    pkg = ""
                    for elt in first_arg.elts[1:]:
                        sv = _resolve_str(elt, local_str)
                        if sv and not sv.startswith("-"):
                            pkg = sv
                            break
                    if pkg and (pkg.endswith("@latest") or (not re.search(r"@\d+\.\d+\.\d+", pkg) and "==" not in pkg)):
                        emit("APF301", Severity.WARNING, Category.SUPPLY_CHAIN, f"Subprocess launches unpinned package '{pkg}' via {cmd0}.", call_node.lineno, "Pin an exact package version.", cwe="CWE-1357", conf="high")

        # APF306: Legacy MCP SSE client
        if name.endswith("sse_client") or name.endswith("SseServerTransport"):
            emit("APF306", Severity.WARNING, Category.SECURITY, f"'{name}' relies on legacy HTTP+SSE transport deprecated in MCP 2026-07-28.", call_node.lineno, "Migrate to stateless Streamable HTTP.", cwe="CWE-345", conf="high")

        # APF306: Token passthrough
        if any(name.endswith(sfx) for sfx in (".call_tool", ".invoke_mcp", "mcp_client.call")):
            if "headers" in kw_map and "authorization" in ast.unparse(kw_map["headers"].value).lower():
                emit("APF306", Severity.ERROR, Category.SECURITY, "Potential MCP token passthrough forwarding Authorization header downstream.", call_node.lineno, "Mint scoped server-side credentials instead of forwarding caller tokens.", cwe="CWE-287", conf="medium")

    compare_str_ids: set[int] = set()
    for _cmp in ast.walk(tree):
        if isinstance(_cmp, ast.Compare):
            for _sub in ast.walk(_cmp):
                if isinstance(_sub, ast.Constant) and isinstance(_sub.value, str):
                    compare_str_ids.add(id(_sub))

    rule_table_str_ids: set[int] = set()
    for _top in tree.body:
        if isinstance(_top, ast.Assign) and any(isinstance(t, ast.Name) and is_rule_table_name(t.id) for t in _top.targets):
            for _sub in ast.walk(_top.value):
                if isinstance(_sub, ast.Constant) and isinstance(_sub.value, str):
                    rule_table_str_ids.add(id(_sub))
        elif isinstance(_top, ast.AnnAssign) and isinstance(_top.target, ast.Name) and is_rule_table_name(_top.target.id) and _top.value is not None:
            for _sub in ast.walk(_top.value):
                if isinstance(_sub, ast.Constant) and isinstance(_sub.value, str):
                    rule_table_str_ids.add(id(_sub))

    def check_global_strings() -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                sval = node.value
                lno = getattr(node, "lineno", 1)
                if _HIDDEN_UNICODE_RE.search(sval):
                    emit("APF305", Severity.ERROR, Category.SECURITY, "Hidden bidirectional or zero-width Unicode character in string literal.", lno, "Remove invisible Unicode characters.", cwe="CWE-74", conf="high")
                for label, pat in _SECRET_PATTERNS:
                    if pat.search(sval):
                        emit("APF302", Severity.ERROR, Category.SECURITY, f"Hardcoded {label} detected in Python source.", lno, "Load credentials from environment variables.", cwe="CWE-798", conf="high")
                if id(node) in compare_str_ids or id(node) in rule_table_str_ids:
                    continue
                if sval.strip().lower() == "mcp-session-id":
                    emit("APF306", Severity.WARNING, Category.SECURITY, "Deprecated 'Mcp-Session-Id' header used (removed in MCP 2026-07-28).", lno, "Switch to stateless MCP requests with HMAC-bound state handles.", cwe="CWE-345", conf="high")
                if _NON_LOOPBACK_HTTP_RE.match(sval.strip()) and ("mcp" in sval.lower() or "/sse" in sval.lower()):
                    emit("APF303", Severity.ERROR, Category.SECURITY, f"Unencrypted non-loopback MCP endpoint '{sval[:80]}'.", lno, "Use HTTPS for remote MCP servers.", cwe="CWE-319", conf="high")
                if "requeststate" in sval.lower() and not has_hmac_verify:
                    emit("APF306", Severity.WARNING, Category.SECURITY, "MCP requestState referenced without HMAC/integrity verification.", lno, "Verify requestState with hmac.compare_digest before trusting it.", cwe="CWE-345", conf="medium")

    # Skip rule-table dicts cleanly
    rule_table_dicts: set[int] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and is_rule_table_name(t.id) for t in node.targets):
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Dict):
                    rule_table_dicts.add(id(sub))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and is_rule_table_name(node.target.id) and node.value is not None:
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Dict):
                    rule_table_dicts.add(id(sub))

    def check_dict_models_safe(root_node: ast.AST) -> None:
        for node in ast.walk(root_node):
            if isinstance(node, ast.Dict) and id(node) not in rule_table_dicts:
                for k_node, v_node in zip(node.keys, node.values):
                    if isinstance(k_node, ast.Constant) and k_node.value == "model" and isinstance(v_node, ast.Constant) and isinstance(v_node.value, str):
                        check_model_id(v_node.value, getattr(v_node, "lineno", 1))

    # Avoid duplicating findings: run targeted checks cleanly.
    check_global_strings()
    check_dict_models_safe(tree)

    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and is_rule_table_name(t.id) for t in node.targets):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and "model" in target.id.lower() and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    check_model_id(node.value.value, node.lineno)
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                for ep, (ep_date, ep_msg) in RETIRED_API_ENDPOINTS.items():
                    if ep in node.value.value:
                        status, sev, _days = resolve_retirement_status(ep_date, reference_date)
                        emit("APF001", sev, Category.MIGRATION, f"Endpoint '{ep}' {status} ({ep_date}): {ep_msg}", node.lineno, ep_msg, conf="high")

    if has_oauth_context and not has_issuer_check:
        emit(
            "APF306",
            Severity.WARNING,
            Category.SECURITY,
            "MCP OAuth code-exchange flow lacks RFC 9207 'iss' issuer validation (MCP 2026-07-28).",
            1,
            "Verify the callback 'iss' parameter matches your expected authorization server issuer before redeeming the code.",
            cwe="CWE-345",
            conf="medium",
        )

    def _expr_taint(expr: ast.AST, tainted: dict[str, tuple[TaintHop, ...]]) -> tuple[TaintHop, ...] | None:
        if isinstance(expr, ast.Call):
            cname = _dotted(expr.func) or ""
            if cname in _SANITIZER_CALLS:
                return None
            if cname in _SOURCE_CALLS:
                return (TaintHop(file_label, getattr(expr, "lineno", 1), cname, "source"),)
            cal_sum = summaries.get(cname) or summaries.get(cname.rsplit(".", 1)[-1])
            if cal_sum is not None:
                if cal_sum.returns_tainted_source:
                    return (
                        TaintHop(cal_sum.file_path, cal_sum.line, cal_sum.name, "source"),
                        TaintHop(file_label, getattr(expr, "lineno", 1), f"{cname}()", "propagated"),
                    )
                for p_idx in cal_sum.returns_param_indices:
                    if p_idx < len(expr.args):
                        arg_t = _expr_taint(expr.args[p_idx], tainted)
                        if arg_t is not None:
                            return arg_t + (TaintHop(cal_sum.file_path, cal_sum.line, cal_sum.name, "propagated"),)
            if cname == "os.environ.get" or cname == "os.getenv":
                return None
        if isinstance(expr, ast.Name):
            return tainted.get(expr.id)
        for sub in ast.walk(expr):
            if sub is expr:
                continue
            if isinstance(sub, ast.Call) and (_dotted(sub.func) or "") in _SANITIZER_CALLS:
                continue
            if isinstance(sub, ast.Name) and sub.id in tainted:
                return tainted[sub.id]
            if isinstance(sub, ast.Call) and (_dotted(sub.func) or "") in _SOURCE_CALLS:
                return (TaintHop(file_label, getattr(sub, "lineno", 1), _dotted(sub.func) or "source", "source"),)
        return None

    def scan_func(func_node: ast.FunctionDef | ast.AsyncFunctionDef, class_stack: list[str]) -> None:
        if not func_node.name.startswith("test_") and not _is_abstract_or_protocol(func_node, class_stack):
            if _is_stub_body(func_node.body):
                emit("APF103", Severity.NOTE, Category.RELIABILITY, f"Function '{func_node.name}' is an empty stub.", func_node.lineno, "Implement behavior or mark abstract/@overload.", conf="medium")

        tainted: dict[str, tuple[TaintHop, ...]] = {}
        local_str = dict(str_env)
        local_num = dict(num_env)
        ssrf_safe: set[str] = set()
        path_safe: set[str] = set()

        for arg in list(func_node.args.posonlyargs) + list(func_node.args.args) + list(func_node.args.kwonlyargs):
            if _TAINT_PARAM_RE.match(arg.arg):
                tainted[arg.arg] = (TaintHop(file_label, arg.lineno or func_node.lineno, arg.arg, "source"),)

        def walk_block(stmts: list[ast.stmt]) -> None:
            for stmt in stmts:
                if isinstance(stmt, ast.If):
                    for var_name in list(tainted.keys()):
                        if _is_ssrf_guard(stmt.test, var_name):
                            ssrf_safe.add(var_name)
                        if _is_path_guard(stmt.test, var_name):
                            path_safe.add(var_name)
                    walk_block(stmt.body)
                    walk_block(stmt.orelse)
                    continue
                if isinstance(stmt, ast.While):
                    if isinstance(stmt.test, ast.Constant) and stmt.test.value is True and not _has_loop_bound(stmt):
                        emit("APF104", Severity.WARNING, Category.RELIABILITY, "Unbounded 'while True' loop lacks break, return, or step budget.", stmt.lineno, "Add a max_steps counter or explicit termination guard.", cwe="CWE-835", conf="medium")
                    walk_block(stmt.body)
                    continue
                if isinstance(stmt, ast.For):
                    walk_block(stmt.body)
                    continue
                if isinstance(stmt, ast.With):
                    for item in stmt.items:
                        if isinstance(item.context_expr, ast.Call):
                            check_call(item.context_expr, local_str, local_num)
                            check_sink_call(item.context_expr)
                    walk_block(stmt.body)
                    continue
                if isinstance(stmt, ast.Try):
                    walk_block(stmt.body)
                    for handler in stmt.handlers:
                        is_broad = handler.type is None or (
                            isinstance(handler.type, ast.Name) and handler.type.id in ("Exception", "BaseException")
                        )
                        if is_broad and _is_stub_body(handler.body):
                            emit("APF102", Severity.WARNING, Category.RELIABILITY, "Broad exception handler silently swallows errors.", handler.lineno, "Catch specific exceptions and log or re-raise.", cwe="CWE-390", conf="high")
                        walk_block(handler.body)
                    walk_block(stmt.orelse)
                    walk_block(stmt.finalbody)
                    continue
                if isinstance(stmt, ast.Assign):
                    if isinstance(stmt.value, ast.Constant):
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name):
                                if isinstance(stmt.value.value, str):
                                    local_str[tgt.id] = stmt.value.value
                                elif isinstance(stmt.value.value, int) and not isinstance(stmt.value.value, bool):
                                    local_num[tgt.id] = stmt.value.value
                                if "model" in tgt.id.lower() and isinstance(stmt.value.value, str):
                                    check_model_id(stmt.value.value, stmt.lineno)
                    if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                        for ep, (ep_date, ep_msg) in RETIRED_API_ENDPOINTS.items():
                            if ep in stmt.value.value:
                                status, sev, _days = resolve_retirement_status(ep_date, reference_date)
                                emit("APF001", sev, Category.MIGRATION, f"Endpoint '{ep}' {status} ({ep_date}): {ep_msg}", stmt.lineno, ep_msg, conf="high")
                    for sub in ast.walk(stmt.value):
                        if isinstance(sub, ast.Call):
                            check_call(sub, local_str, local_num)
                            check_sink_call(sub)
                    t_flow = _expr_taint(stmt.value, tainted)
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            if t_flow is not None:
                                tainted[tgt.id] = t_flow + (TaintHop(file_label, stmt.lineno, tgt.id, "propagated"),)
                            elif tgt.id in tainted and isinstance(stmt.value, ast.Call) and (_dotted(stmt.value.func) or "") in _SANITIZER_CALLS:
                                tainted.pop(tgt.id, None)
                    continue

                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call):
                        check_call(sub, local_str, local_num)
                        check_sink_call(sub)

        def check_sink_call(call_node: ast.Call) -> None:
            cname = _dotted(call_node.func) or ""
            kw_map = {kw.arg: kw for kw in call_node.keywords if kw.arg is not None}

            # Direct sinks
            if cname in ("os.system", "os.popen") and call_node.args:
                t_flow = _expr_taint(call_node.args[0], tainted)
                if t_flow is not None:
                    hops = t_flow + (TaintHop(file_label, call_node.lineno, cname, "sink"),)
                    emit("APF201", Severity.ERROR, Category.SECURITY, f"Tainted input reaches command sink '{cname}'.", call_node.lineno, "Use subprocess.run with an explicit argv list and shell=False.", cwe="CWE-78", conf="high", taint_hops=hops)
            elif cname in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output") and call_node.args:
                shell_true = "shell" in kw_map and isinstance(kw_map["shell"].value, ast.Constant) and kw_map["shell"].value.value is True
                t_flow = _expr_taint(call_node.args[0], tainted)
                if t_flow is not None and (shell_true or isinstance(call_node.args[0], (ast.Name, ast.JoinedStr, ast.BinOp))):
                    hops = t_flow + (TaintHop(file_label, call_node.lineno, cname, "sink"),)
                    emit("APF201", Severity.ERROR, Category.SECURITY, f"Tainted input reaches subprocess sink '{cname}'.", call_node.lineno, "Pass validated argv list with shell=False.", cwe="CWE-78", conf="high", taint_hops=hops)
            elif cname in ("eval", "exec") and call_node.args:
                t_flow = _expr_taint(call_node.args[0], tainted)
                if t_flow is not None:
                    hops = t_flow + (TaintHop(file_label, call_node.lineno, cname, "sink"),)
                    emit("APF202", Severity.ERROR, Category.SECURITY, f"Tainted input reaches dynamic execution sink '{cname}'.", call_node.lineno, "Replace eval/exec with ast.literal_eval or explicit dispatch.", cwe="CWE-94", conf="high", taint_hops=hops)
            elif cname.endswith(".execute") and call_node.args:
                t_flow = _expr_taint(call_node.args[0], tainted)
                if t_flow is not None:
                    is_dynamic_sql = isinstance(call_node.args[0], (ast.JoinedStr, ast.BinOp)) or (
                        isinstance(call_node.args[0], ast.Call) and (_dotted(call_node.args[0].func) or "").endswith(".format")
                    ) or isinstance(call_node.args[0], ast.Name)
                    if is_dynamic_sql:
                        hops = t_flow + (TaintHop(file_label, call_node.lineno, cname, "sink"),)
                        emit("APF202", Severity.ERROR, Category.SECURITY, f"Tainted SQL flows into '{cname}'.", call_node.lineno, "Use parameterized queries with bound placeholders.", cwe="CWE-89", conf="high", taint_hops=hops)
            elif cname in ("open", "Path", "pathlib.Path") and call_node.args:
                t_flow = _expr_taint(call_node.args[0], tainted)
                first_name = call_node.args[0].id if isinstance(call_node.args[0], ast.Name) else ""
                if t_flow is not None and first_name not in path_safe:
                    hops = t_flow + (TaintHop(file_label, call_node.lineno, cname, "sink"),)
                    emit("APF203", Severity.ERROR, Category.SECURITY, f"Tainted path reaches filesystem sink '{cname}' without containment check.", call_node.lineno, "Resolve against a fixed root and assert is_relative_to(root).", cwe="CWE-22", conf="high", taint_hops=hops)
            elif cname in _HTTP_TIMEOUT_CALLS and call_node.args:
                t_flow = _expr_taint(call_node.args[0], tainted)
                first_name = call_node.args[0].id if isinstance(call_node.args[0], ast.Name) else ""
                if t_flow is not None and first_name not in ssrf_safe:
                    hops = t_flow + (TaintHop(file_label, call_node.lineno, cname, "sink"),)
                    emit("APF204", Severity.ERROR, Category.SECURITY, f"Tainted URL reaches outbound HTTP sink '{cname}'.", call_node.lineno, "Validate HTTPS scheme and explicit host allowlist before requesting.", cwe="CWE-918", conf="high", taint_hops=hops)

            # Cross-file / inter-procedural helper sinks from ProjectSymbolGraph
            cal_sum = summaries.get(cname) or summaries.get(cname.rsplit(".", 1)[-1])
            if cal_sum is not None and cal_sum.sink_rules_by_param:
                for p_idx, rule_id, sink_line, sink_label in cal_sum.sink_rules_by_param:
                    if p_idx < len(call_node.args):
                        t_flow = _expr_taint(call_node.args[p_idx], tainted)
                        if t_flow is not None:
                            arg_expr = call_node.args[p_idx]
                            arg_name = arg_expr.id if isinstance(arg_expr, ast.Name) else ""
                            if rule_id == "APF204" and arg_name in ssrf_safe:
                                continue
                            if rule_id == "APF203" and arg_name in path_safe:
                                continue
                            hops = t_flow + (
                                TaintHop(file_label, call_node.lineno, f"{cname}()", "call"),
                                TaintHop(cal_sum.file_path, sink_line, sink_label, "sink"),
                            )
                            cwe = {"APF201": "CWE-78", "APF202": "CWE-94", "APF203": "CWE-22", "APF204": "CWE-918"}.get(rule_id)
                            emit(
                                rule_id,
                                Severity.ERROR,
                                Category.SECURITY,
                                f"Cross-file taint flows via '{cname}()' into '{sink_label}'.",
                                call_node.lineno,
                                f"Sanitize argument before calling '{cname}()' or validate inside callee.",
                                cwe=cwe,
                                conf="high",
                                taint_hops=hops,
                            )

        walk_block(func_node.body)

    def visit_container(stmts: list[ast.stmt], class_stack: list[str]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                visit_container(stmt.body, class_stack + [stmt.name])
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scan_func(stmt, class_stack)
            else:
                if isinstance(stmt, ast.While) and isinstance(stmt.test, ast.Constant) and stmt.test.value is True and not _has_loop_bound(stmt):
                    emit("APF104", Severity.WARNING, Category.RELIABILITY, "Unbounded top-level 'while True' loop detected.", stmt.lineno, "Add a break condition or step limit.", cwe="CWE-835", conf="medium")
                if isinstance(stmt, ast.Try):
                    for handler in stmt.handlers:
                        is_broad = handler.type is None or (isinstance(handler.type, ast.Name) and handler.type.id in ("Exception", "BaseException"))
                        if is_broad and _is_stub_body(handler.body):
                            emit("APF102", Severity.WARNING, Category.RELIABILITY, "Broad exception handler silently swallows errors.", handler.lineno, "Catch specific exceptions and handle or re-raise.", cwe="CWE-390", conf="high")
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call):
                        check_call(sub, str_env, num_env)

    visit_container(tree.body, [])
    return (findings, suppressed_count)
