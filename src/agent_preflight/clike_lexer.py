"""Shared lexer for TypeScript, TSX, JavaScript, Go, and Rust source files."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CLikeToken:
    """Single token carrying raw spans and 1-based line/column positions."""

    kind: str
    value: str
    str_value: str
    start: int
    end: int
    line: int
    col: int


_TWO_CHAR_PUNCTS: frozenset[str] = frozenset({
    ":=", "::", "=>", "->", "==", "!=", "<=", ">=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "..", "??", "?.",
})

_REGEX_PREV_PUNCT: frozenset[str] = frozenset({
    "(", "[", "{", ",", ";", ":", "=", "!", "?", "&", "|", "~", "^", "+", "-", "*", "%", "<", ">", "=>", "==", "!=",
})

_REGEX_PREV_KEYWORDS: frozenset[str] = frozenset({
    "return", "throw", "case", "typeof", "void", "delete", "in", "of", "new", "yield", "await", "else",
})


def _is_ident_start(ch: str, lang: str) -> bool:
    return ch.isalpha() or ch == "_" or (lang == "js" and ch == "$")


def _is_ident_part(ch: str, lang: str) -> bool:
    return ch.isalnum() or ch == "_" or (lang == "js" and ch == "$")


def _decode_quoted(raw_inner: str) -> str:
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "`": "`"}
    out: list[str] = []
    idx = 0
    while idx < len(raw_inner):
        ch = raw_inner[idx]
        if ch == "\\" and idx + 1 < len(raw_inner):
            nxt = raw_inner[idx + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _match_rust_raw_string(raw_src: str, pos: int) -> tuple[int, str] | None:
    if raw_src[pos] != "r":
        return None
    j = pos + 1
    hashes = 0
    n = len(raw_src)
    while j < n and raw_src[j] == "#":
        hashes += 1
        j += 1
    if j >= n or raw_src[j] != '"':
        return None
    content_start = j + 1
    closing = '"' + ("#" * hashes)
    end_idx = raw_src.find(closing, content_start)
    if end_idx == -1:
        return (n, raw_src[content_start:])
    return (end_idx + len(closing), raw_src[content_start:end_idx])


def tokenize_clike(raw_src: str, lang: str = "js") -> list[CLikeToken]:
    """Tokenize TS/TSX/JS/Go/Rust code while skipping comments and preserving spans."""
    tokens: list[CLikeToken] = []
    n = len(raw_src)
    i = 0
    line = 1
    col = 1

    def advance_text(segment: str) -> None:
        nonlocal line, col
        nl_count = segment.count("\n")
        if nl_count > 0:
            line += nl_count
            col = len(segment) - segment.rfind("\n")
        else:
            col += len(segment)

    def can_start_regex() -> bool:
        if lang != "js":
            return False
        if not tokens:
            return True
        prev = tokens[-1]
        if prev.kind == "PUNCT" and prev.value in _REGEX_PREV_PUNCT:
            return True
        if prev.kind == "IDENT" and prev.value in _REGEX_PREV_KEYWORDS:
            return True
        return False

    while i < n:
        ch = raw_src[i]
        if ch in (" ", "\t", "\r", "\f"):
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and raw_src[i + 1] == "/":
            end_nl = raw_src.find("\n", i + 2)
            if end_nl == -1:
                break
            i = end_nl + 1
            line += 1
            col = 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and raw_src[i + 1] == "*":
            end_blk = raw_src.find("*/", i + 2)
            if end_blk == -1:
                break
            seg = raw_src[i : end_blk + 2]
            advance_text(seg)
            i = end_blk + 2
            continue

        # Rust raw string r#"..."#
        if lang == "rs" and ch == "r":
            raw_hit = _match_rust_raw_string(raw_src, i)
            if raw_hit is not None:
                end_pos, inner = raw_hit
                s_line, s_col = line, col
                seg = raw_src[i:end_pos]
                advance_text(seg)
                tokens.append(CLikeToken("STR", seg, inner, i, end_pos, s_line, s_col))
                i = end_pos
                continue

        # Rust lifetime vs char literal
        if lang == "rs" and ch == "'":
            if i + 1 < n and (raw_src[i + 1].isalpha() or raw_src[i + 1] == "_"):
                j = i + 2
                while j < n and (raw_src[j].isalnum() or raw_src[j] == "_"):
                    j += 1
                if j >= n or raw_src[j] != "'":
                    seg = raw_src[i:j]
                    tokens.append(CLikeToken("LIFETIME", seg, "", i, j, line, col))
                    advance_text(seg)
                    i = j
                    continue

        # JS regex literal /.../flags
        if lang == "js" and ch == "/" and can_start_regex():
            j = i + 1
            in_cls = False
            closed = False
            while j < n:
                rc = raw_src[j]
                if rc == "\n":
                    break
                if rc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if rc == "[":
                    in_cls = True
                elif rc == "]":
                    in_cls = False
                elif rc == "/" and not in_cls:
                    j += 1
                    while j < n and raw_src[j].isalpha():
                        j += 1
                    closed = True
                    break
                j += 1
            if closed:
                seg = raw_src[i:j]
                tokens.append(CLikeToken("REGEX", seg, "", i, j, line, col))
                advance_text(seg)
                i = j
                continue

        # Quoted strings & JS/Go backtick strings
        if ch in ('"', "'", "`"):
            quote = ch
            s_line, s_col = line, col
            j = i + 1
            raw_backtick = quote == "`" and lang == "go"
            while j < n:
                sc = raw_src[j]
                if not raw_backtick and sc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sc == quote:
                    j += 1
                    break
                j += 1
            seg = raw_src[i:j]
            inner_raw = seg[1:-1] if len(seg) >= 2 and seg[-1] == quote else seg[1:]
            decoded = inner_raw if raw_backtick else _decode_quoted(inner_raw)
            tokens.append(CLikeToken("STR", seg, decoded, i, j, s_line, s_col))
            advance_text(seg)
            i = j
            continue

        # Numbers
        if ch.isdigit():
            s_line, s_col = line, col
            j = i + 1
            while j < n and (raw_src[j].isalnum() or raw_src[j] in ("_", ".")):
                if raw_src[j] == "." and j + 1 < n and raw_src[j + 1] == ".":
                    break
                j += 1
            seg = raw_src[i:j]
            tokens.append(CLikeToken("NUM", seg, "", i, j, s_line, s_col))
            advance_text(seg)
            i = j
            continue

        # Identifiers
        if _is_ident_start(ch, lang):
            s_line, s_col = line, col
            j = i + 1
            while j < n and _is_ident_part(raw_src[j], lang):
                j += 1
            seg = raw_src[i:j]
            tokens.append(CLikeToken("IDENT", seg, "", i, j, s_line, s_col))
            advance_text(seg)
            i = j
            continue

        # Punctuation (3-char, 2-char, 1-char)
        s_line, s_col = line, col
        if i + 3 <= n and raw_src[i : i + 3] in ("===", "!==", "..."):
            seg = raw_src[i : i + 3]
            tokens.append(CLikeToken("PUNCT", seg, "", i, i + 3, s_line, s_col))
            advance_text(seg)
            i += 3
            continue
        if i + 2 <= n and raw_src[i : i + 2] in _TWO_CHAR_PUNCTS:
            seg = raw_src[i : i + 2]
            tokens.append(CLikeToken("PUNCT", seg, "", i, i + 2, s_line, s_col))
            advance_text(seg)
            i += 2
            continue
        tokens.append(CLikeToken("PUNCT", ch, "", i, i + 1, s_line, s_col))
        advance_text(ch)
        i += 1

    return tokens
