"""Span-accurate AST (Python) and token-span (TS/JS/Go) deterministic codemods."""

from __future__ import annotations

import ast
import difflib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from agent_preflight.clike_lexer import tokenize_clike
from agent_preflight.rules import (
    GPT62_PLUS_MODELS,
    GPT63_MODELS,
    SAFE_AUTO_MODEL_MIGRATIONS,
    normalize_model_key,
)


@dataclass(frozen=True)
class CodemodPatch:
    """Unified diff preview and rewritten output for a single file."""

    file_path: str
    changes: int
    diff: str
    updated_source: str


@dataclass(frozen=True)
class _SpanEdit:
    start: int
    end: int
    replacement: str
    note: str


class _LineByteIndex:
    """Convert Python AST (lineno, UTF-8 byte col_offset) to character offsets."""

    def __init__(self, raw_src: str) -> None:
        self._lines = raw_src.splitlines(keepends=True)
        self._starts: list[int] = []
        cursor = 0
        for line_txt in self._lines:
            self._starts.append(cursor)
            cursor += len(line_txt)
        self._src_len = len(raw_src)

    def offset(self, lineno: int, col_bytes: int) -> int:
        if lineno < 1 or lineno > len(self._lines):
            return self._src_len
        line_txt = self._lines[lineno - 1]
        prefix_bytes = line_txt.encode("utf-8")[:col_bytes]
        char_col = len(prefix_bytes.decode("utf-8", errors="replace"))
        return self._starts[lineno - 1] + char_col


def _apply_non_overlapping(raw_src: str, edits: list[_SpanEdit]) -> tuple[str, int]:
    if not edits:
        return (raw_src, 0)
    ordered = sorted(edits, key=lambda e: (e.start, e.end))
    kept: list[_SpanEdit] = []
    last_end = -1
    for item in ordered:
        if item.start < 0 or item.end < item.start or item.end > len(raw_src):
            continue
        if item.start < last_end:
            continue
        kept.append(item)
        last_end = item.end
    if not kept:
        return (raw_src, 0)
    updated = raw_src
    for item in reversed(kept):
        updated = updated[: item.start] + item.replacement + updated[item.end :]
    return (updated, len(kept))


def _kw_removal_span(raw_src: str, start: int, end: int) -> tuple[int, int]:
    """Expand a keyword-argument span to cleanly eat an adjacent comma and whitespace."""
    n = len(raw_src)
    r = end
    while r < n and raw_src[r] in (" ", "\t"):
        r += 1
    if r < n and raw_src[r] == ",":
        r += 1
        while r < n and raw_src[r] in (" ", "\t"):
            r += 1
        if r < n and raw_src[r] == "\r":
            r += 1
        if r < n and raw_src[r] == "\n":
            r += 1
            while r < n and raw_src[r] in (" ", "\t"):
                r += 1
        return (start, r)
    l = start
    while l > 0 and raw_src[l - 1] in (" ", "\t"):
        l -= 1
    if l > 0 and raw_src[l - 1] == ",":
        return (l - 1, end)
    return (start, end)


def _call_tail(func_node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = func_node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


def _extract_model_str(call_node: ast.Call) -> str | None:
    for kw in call_node.keywords:
        if kw.arg == "model" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _file_imports_module(tree: ast.Module, module_name: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == module_name or alias.name.startswith(module_name + "."):
                    return True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == module_name or node.module.startswith(module_name + "."):
                return True
    return False


def _transform_python_ast(raw_src: str, allow_model_migrations: bool = False) -> tuple[str, int]:
    try:
        tree = ast.parse(raw_src)
    except SyntaxError:
        return (raw_src, 0)

    idx = _LineByteIndex(raw_src)
    has_anthropic_import = _file_imports_module(tree, "anthropic")
    edits: list[_SpanEdit] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        tail = _call_tail(node.func)
        model_raw = _extract_model_str(node)
        model_norm = normalize_model_key(model_raw) if model_raw else ""
        is_responses = tail.endswith("responses.create") or tail.endswith("responses.stream")
        is_chat = tail.endswith("chat.completions.create")
        is_gpt62_plus = model_norm in GPT62_PLUS_MODELS
        is_gpt63 = model_norm in GPT63_MODELS
        is_gpt61_sol = model_norm == "gpt-6.1-sol"
        is_anthropic_call = (
            (model_raw is not None and model_raw.strip().lower().startswith("claude-"))
            or (has_anthropic_import and tail.endswith("messages.create"))
        )

        kw_map: dict[str, ast.keyword] = {}
        for kw in node.keywords:
            if kw.arg is not None:
                kw_map[kw.arg] = kw

        if allow_model_migrations and model_raw is not None and (is_responses or is_chat or is_anthropic_call):
            replacement_model = SAFE_AUTO_MODEL_MIGRATIONS.get(model_raw.strip().lower())
            if replacement_model is not None and "model" in kw_map:
                mv = kw_map["model"].value
                vs = idx.offset(mv.lineno, mv.col_offset)
                ve = idx.offset(mv.end_lineno or mv.lineno, mv.end_col_offset or mv.col_offset)
                quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                edits.append(_SpanEdit(vs, ve, f"{quote}{replacement_model}{quote}", "opt-in model migration"))

        if is_responses or is_gpt62_plus:
            if "response_format" in kw_map and "text" not in kw_map:
                kw = kw_map["response_format"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    val_s = idx.offset(kw.value.lineno, kw.value.col_offset)
                    val_e = idx.offset(kw.value.end_lineno or kw.value.lineno, kw.value.end_col_offset or kw.value.col_offset)
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    expr_src = raw_src[val_s:val_e]
                    edits.append(_SpanEdit(k_s, k_e, f'text={{"format": {expr_src}}}', "response_format->text.format"))

            if "max_tokens" in kw_map and "max_output_tokens" not in kw_map:
                kw = kw_map["max_tokens"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    val_s = idx.offset(kw.value.lineno, kw.value.col_offset)
                    val_e = idx.offset(kw.value.end_lineno or kw.value.lineno, kw.value.end_col_offset or kw.value.col_offset)
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    edits.append(_SpanEdit(k_s, k_e, f"max_output_tokens={raw_src[val_s:val_e]}", "max_tokens->max_output_tokens"))

            if "prompt_cache_retention" in kw_map and "prompt_cache_options" not in kw_map:
                kw = kw_map["prompt_cache_retention"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    edits.append(_SpanEdit(k_s, k_e, 'prompt_cache_options={"ttl": "30m"}', "prompt_cache_retention"))

            if is_gpt62_plus and "instructions" in kw_map and "input" in kw_map:
                inst_kw = kw_map["instructions"]
                inp_kw = kw_map["input"]
                if isinstance(inp_kw.value, ast.List) and inst_kw.lineno is not None and inst_kw.end_lineno is not None and inst_kw.end_col_offset is not None:
                    i_vs = idx.offset(inst_kw.value.lineno, inst_kw.value.col_offset)
                    i_ve = idx.offset(inst_kw.value.end_lineno or inst_kw.value.lineno, inst_kw.value.end_col_offset or inst_kw.value.col_offset)
                    inst_expr = raw_src[i_vs:i_ve]
                    inp_open = idx.offset(inp_kw.value.lineno, inp_kw.value.col_offset)
                    if inp_open < len(raw_src) and raw_src[inp_open] == "[":
                        k_s = idx.offset(inst_kw.lineno, inst_kw.col_offset)
                        k_e = idx.offset(inst_kw.end_lineno, inst_kw.end_col_offset)
                        rm_s, rm_e = _kw_removal_span(raw_src, k_s, k_e)
                        sep = ", " if inp_kw.value.elts else ""
                        insert_txt = f'{{"role": "developer", "content": {inst_expr}}}{sep}'
                        edits.append(_SpanEdit(inp_open + 1, inp_open + 1, insert_txt, "instructions->developer"))
                        edits.append(_SpanEdit(rm_s, rm_e, "", "remove uncached instructions"))

        if (is_gpt62_plus or is_gpt61_sol) and "reasoning" in kw_map:
            r_val = kw_map["reasoning"].value
            if isinstance(r_val, ast.Dict):
                for dict_k, dict_v in zip(r_val.keys, r_val.values):
                    if isinstance(dict_k, ast.Constant) and isinstance(dict_v, ast.Constant) and isinstance(dict_v.value, str):
                        if dict_k.value == "effort" and dict_v.value in ("none", "minimal"):
                            vs = idx.offset(dict_v.lineno, dict_v.col_offset)
                            ve = idx.offset(dict_v.end_lineno or dict_v.lineno, dict_v.end_col_offset or dict_v.col_offset)
                            quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                            edits.append(_SpanEdit(vs, ve, f"{quote}low{quote}", "reasoning.effort->low"))
                        elif is_gpt63 and dict_k.value == "mode" and dict_v.value == "pro":
                            vs = idx.offset(dict_v.lineno, dict_v.col_offset)
                            ve = idx.offset(dict_v.end_lineno or dict_v.lineno, dict_v.end_col_offset or dict_v.col_offset)
                            quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                            edits.append(_SpanEdit(vs, ve, f"{quote}standard{quote}", "reasoning.mode pro->standard"))

        if is_gpt63 and "service_tier" in kw_map:
            st_val = kw_map["service_tier"].value
            if isinstance(st_val, ast.Constant) and st_val.value == "ultrafast":
                vs = idx.offset(st_val.lineno, st_val.col_offset)
                ve = idx.offset(st_val.end_lineno or st_val.lineno, st_val.end_col_offset or st_val.col_offset)
                quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                edits.append(_SpanEdit(vs, ve, f"{quote}fast{quote}", "ultrafast->fast"))

        if is_anthropic_call:
            if "output_format" in kw_map and "output_config" not in kw_map:
                kw = kw_map["output_format"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    val_s = idx.offset(kw.value.lineno, kw.value.col_offset)
                    val_e = idx.offset(kw.value.end_lineno or kw.value.lineno, kw.value.end_col_offset or kw.value.col_offset)
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    edits.append(_SpanEdit(k_s, k_e, f'output_config={{"format": {raw_src[val_s:val_e]}}}', "output_format->output_config.format"))
            for removed_kw in ("temperature", "top_p", "top_k"):
                if removed_kw in kw_map:
                    kw = kw_map[removed_kw]
                    if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                        k_s = idx.offset(kw.lineno, kw.col_offset)
                        k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                        rm_s, rm_e = _kw_removal_span(raw_src, k_s, k_e)
                        edits.append(_SpanEdit(rm_s, rm_e, "", f"remove {removed_kw}"))

    return _apply_non_overlapping(raw_src, edits)


def _transform_clike_tokens(raw_src: str, lang: str, allow_model_migrations: bool = False) -> tuple[str, int]:
    tokens = tokenize_clike(raw_src, lang=lang)
    edits: list[_SpanEdit] = []
    if lang == "go":
        has_time_import = any(tok.kind == "STR" and tok.str_value == "time" for tok in tokens)
        if has_time_import:
            for i in range(len(tokens) - 4):
                t0, t1, t2, t3, t4 = tokens[i], tokens[i + 1], tokens[i + 2], tokens[i + 3], tokens[i + 4]
                if (
                    t0.kind == "IDENT" and t0.value == "http"
                    and t1.kind == "PUNCT" and t1.value == "."
                    and t2.kind == "IDENT" and t2.value == "Client"
                    and t3.kind == "PUNCT" and t3.value == "{"
                    and t4.kind == "PUNCT" and t4.value == "}"
                ):
                    edits.append(_SpanEdit(t3.start, t4.end, "{Timeout: 30 * time.Second}", "go http.Client timeout"))
        return _apply_non_overlapping(raw_src, edits)

    has_gpt63 = any(tok.kind == "STR" and "gpt-6.3" in tok.str_value.lower() for tok in tokens)
    has_responses = any(
        i + 2 < len(tokens)
        and tokens[i].value == "responses"
        and tokens[i + 1].value == "."
        and tokens[i + 2].value == "create"
        for i in range(len(tokens))
    )
    has_claude = any(tok.kind == "STR" and tok.str_value.lower().startswith("claude-") for tok in tokens)

    for i, tok in enumerate(tokens):
        if allow_model_migrations and tok.kind == "IDENT" and tok.value == "model":
            if i + 2 < len(tokens) and tokens[i + 1].value == ":" and tokens[i + 2].kind == "STR":
                repl_m = SAFE_AUTO_MODEL_MIGRATIONS.get(tokens[i + 2].str_value.strip().lower())
                if repl_m is not None:
                    lit = tokens[i + 2]
                    quote = raw_src[lit.start] if raw_src[lit.start] in ('"', "'", "`") else '"'
                    edits.append(_SpanEdit(lit.start, lit.end, f"{quote}{repl_m}{quote}", "opt-in model migration"))
        if has_gpt63 and tok.kind == "IDENT" and tok.value == "service_tier":
            if i + 2 < len(tokens) and tokens[i + 1].value == ":" and tokens[i + 2].kind == "STR" and tokens[i + 2].str_value == "ultrafast":
                lit = tokens[i + 2]
                quote = raw_src[lit.start] if raw_src[lit.start] in ('"', "'", "`") else '"'
                edits.append(_SpanEdit(lit.start, lit.end, f"{quote}fast{quote}", "ultrafast->fast"))
        if has_responses and tok.kind == "IDENT" and tok.value == "max_tokens":
            if i + 1 < len(tokens) and tokens[i + 1].value == ":":
                edits.append(_SpanEdit(tok.start, tok.end, "max_output_tokens", "max_tokens->max_output_tokens"))
        if has_claude and tok.kind == "IDENT" and tok.value == "output_format":
            if i + 2 < len(tokens) and tokens[i + 1].value == ":":
                depth = 0
                j = i + 2
                expr_start = tokens[j].start
                expr_end = tokens[j].end
                while j < len(tokens):
                    cur = tokens[j]
                    if cur.kind == "PUNCT" and cur.value in ("{", "[", "("):
                        depth += 1
                    elif cur.kind == "PUNCT" and cur.value in ("}", "]", ")"):
                        if depth == 0:
                            break
                        depth -= 1
                    elif cur.kind == "PUNCT" and cur.value in (",", ";") and depth == 0:
                        break
                    expr_end = cur.end
                    j += 1
                inner = raw_src[expr_start:expr_end]
                edits.append(_SpanEdit(tok.start, expr_end, f"output_config: {{ format: {inner} }}", "output_format->output_config"))

    return _apply_non_overlapping(raw_src, edits)


def transform_source(raw_src: str, file_label: str, *, allow_model_migrations: bool = False) -> tuple[str, int]:
    """Apply safe, span-accurate codemods without rewriting comments or unrelated strings."""
    suffix = Path(file_label).suffix.lower()
    if suffix == ".py":
        return _transform_python_ast(raw_src, allow_model_migrations=allow_model_migrations)
    if suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
        return _transform_clike_tokens(raw_src, "js", allow_model_migrations=allow_model_migrations)
    if suffix == ".go":
        return _transform_clike_tokens(raw_src, "go", allow_model_migrations=allow_model_migrations)
    return (raw_src, 0)


def run_codemods(
    target_files: Iterable[Path],
    apply_changes: bool = False,
    *,
    allow_model_migrations: bool = False,
) -> list[CodemodPatch]:
    """Generate diffs (and optionally write updated files in-place) for codemod matches."""
    patches: list[CodemodPatch] = []
    for raw_file in target_files:
        try:
            raw_bytes = raw_file.read_bytes()
            raw_src = raw_bytes.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        newline_style = "\r\n" if "\r\n" in raw_src else "\n"
        norm_src = raw_src.replace("\r\n", "\n")
        updated_norm, change_count = transform_source(
            norm_src,
            raw_file.as_posix(),
            allow_model_migrations=allow_model_migrations,
        )
        if change_count <= 0 or updated_norm == norm_src:
            continue
        final_src = updated_norm.replace("\n", newline_style) if newline_style == "\r\n" else updated_norm
        diff_lines = difflib.unified_diff(
            norm_src.splitlines(keepends=True),
            updated_norm.splitlines(keepends=True),
            fromfile=f"a/{raw_file.as_posix()}",
            tofile=f"b/{raw_file.as_posix()}",
        )
        diff_text = "".join(diff_lines)
        if apply_changes:
            raw_file.write_bytes(final_src.encode("utf-8"))
        patches.append(
            CodemodPatch(
                file_path=raw_file.as_posix(),
                changes=change_count,
                diff=diff_text,
                updated_source=final_src,
            )
        )
    return patches
