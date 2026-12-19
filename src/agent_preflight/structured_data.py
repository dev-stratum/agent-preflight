"""Zero-dependency Python 3.10+ TOML and line-aware YAML subset parsers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class TomlDocument:
    """Parsed TOML document preserving dotted-key 1-based line numbers."""

    data: dict[str, object] = field(default_factory=dict)
    lines: dict[str, int] = field(default_factory=dict)


@dataclass
class YamlDocument:
    """Parsed YAML document preserving dotted-path 1-based line numbers."""

    data: object = None
    lines: dict[str, int] = field(default_factory=dict)


_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_INT_RE = re.compile(r"^[+-]?\d(?:_?\d)*$")
_FLOAT_RE = re.compile(r"^[+-]?\d(?:_?\d)*(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d+)?$")


def _strip_hash_comment(raw_line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw_line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_single and not in_double:
            return raw_line[:idx]
    return raw_line


def _split_top_level(expr: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_br = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in expr:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq = max(0, depth_sq - 1)
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br = max(0, depth_br - 1)
            elif ch == sep and depth_sq == 0 and depth_br == 0:
                parts.append("".join(buf))
                buf = []
                continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


def _decode_basic_string(raw_str: str) -> str:
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}
    out: list[str] = []
    idx = 0
    while idx < len(raw_str):
        ch = raw_str[idx]
        if ch == "\\" and idx + 1 < len(raw_str):
            nxt = raw_str[idx + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _parse_dotted_key(raw_key: str) -> list[str]:
    segments: list[str] = []
    for seg in _split_top_level(raw_key.strip(), "."):
        token = seg.strip()
        if not token:
            continue
        if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
            segments.append(_decode_basic_string(token[1:-1]))
        elif len(token) >= 2 and token[0] == "'" and token[-1] == "'":
            segments.append(token[1:-1])
        else:
            segments.append(token)
    return segments


def _parse_toml_value(raw_val: str) -> object:
    val = raw_val.strip()
    if not val:
        return ""
    if val.startswith('"""') and val.endswith('"""') and len(val) >= 6:
        inner = val[3:-3]
        if inner.startswith("\n"):
            inner = inner[1:]
        return _decode_basic_string(inner)
    if val.startswith("'''") and val.endswith("'''") and len(val) >= 6:
        inner = val[3:-3]
        if inner.startswith("\n"):
            inner = inner[1:]
        return inner
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return _decode_basic_string(val[1:-1])
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[object] = []
        for elem in _split_top_level(inner, ","):
            cleaned = elem.strip()
            if cleaned:
                items.append(_parse_toml_value(cleaned))
        return items
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        table: dict[str, object] = {}
        if not inner:
            return table
        for entry in _split_top_level(inner, ","):
            cleaned = entry.strip()
            if not cleaned:
                continue
            eq_idx = cleaned.find("=")
            if eq_idx <= 0:
                continue
            keys = _parse_dotted_key(cleaned[:eq_idx])
            sub_val = _parse_toml_value(cleaned[eq_idx + 1 :])
            _assign_nested(table, keys, sub_val)
        return table
    if _INT_RE.match(val):
        return int(val.replace("_", ""))
    if _FLOAT_RE.match(val) and ("." in val or "e" in val.lower()):
        return float(val.replace("_", ""))
    return val


def _assign_nested(root: dict[str, object], keys: list[str], value: object) -> None:
    if not keys:
        return
    cursor: dict[str, object] = root
    for seg in keys[:-1]:
        existing = cursor.get(seg)
        if isinstance(existing, dict):
            cursor = existing
        elif isinstance(existing, list) and existing and isinstance(existing[-1], dict):
            cursor = existing[-1]
        else:
            nxt: dict[str, object] = {}
            cursor[seg] = nxt
            cursor = nxt
    cursor[keys[-1]] = value


def _bracket_balance(raw_text: str) -> tuple[int, int, bool]:
    sq = 0
    br = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in raw_text:
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_single and not in_double:
            if ch == "[":
                sq += 1
            elif ch == "]":
                sq -= 1
            elif ch == "{":
                br += 1
            elif ch == "}":
                br -= 1
    return (sq, br, in_single or in_double)


def parse_toml(raw_src: str) -> TomlDocument:
    """Parse TOML text using Python 3.10+ stdlib only, keeping 1-based line numbers."""
    doc = TomlDocument()
    current_prefix: list[str] = []
    raw_lines = raw_src.splitlines()
    idx = 0
    while idx < len(raw_lines):
        lineno = idx + 1
        stripped = _strip_hash_comment(raw_lines[idx]).strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("[[") and stripped.endswith("]]"):
            keys = _parse_dotted_key(stripped[2:-2])
            current_prefix = keys
            cursor: dict[str, object] = doc.data
            for seg in keys[:-1]:
                existing = cursor.get(seg)
                if not isinstance(existing, dict):
                    nxt: dict[str, object] = {}
                    cursor[seg] = nxt
                    cursor = nxt
                else:
                    cursor = existing
            leaf = keys[-1] if keys else ""
            if leaf:
                arr = cursor.get(leaf)
                if not isinstance(arr, list):
                    arr = []
                    cursor[leaf] = arr
                arr.append({})
                doc.lines[".".join(keys)] = lineno
            idx += 1
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_prefix = _parse_dotted_key(stripped[1:-1])
            _ensure_table(doc.data, current_prefix)
            doc.lines[".".join(current_prefix)] = lineno
            idx += 1
            continue
        eq_parts = _split_top_level(stripped, "=")
        if len(eq_parts) < 2:
            idx += 1
            continue
        lhs = eq_parts[0].strip()
        rhs = "=".join(eq_parts[1:]).strip()
        if not (lhs and (lhs[0] in "\"'" or all(_TOML_BARE_KEY_RE.match(s.strip()) for s in lhs.split(".")))):
            idx += 1
            continue
        sq, br, unclosed = _bracket_balance(rhs)
        while (sq > 0 or br > 0 or unclosed) and idx + 1 < len(raw_lines):
            idx += 1
            if rhs.startswith('"""') or rhs.startswith("'''"):
                next_piece = raw_lines[idx]
                rhs = rhs + "\n" + next_piece
                delim = rhs[:3]
                if rhs.count(delim) >= 2:
                    unclosed = False
                    sq, br = 0, 0
                continue
            next_piece = _strip_hash_comment(raw_lines[idx]).strip()
            if next_piece:
                rhs = rhs + " " + next_piece
            sq, br, unclosed = _bracket_balance(rhs)
        rel_keys = _parse_dotted_key(lhs)
        full_keys = current_prefix + rel_keys
        parsed_val = _parse_toml_value(rhs)
        _assign_nested(doc.data, full_keys, parsed_val)
        doc.lines[".".join(full_keys)] = lineno
        idx += 1
    return doc


def _ensure_table(root: dict[str, object], keys: list[str]) -> None:
    cursor: dict[str, object] = root
    for seg in keys:
        existing = cursor.get(seg)
        if isinstance(existing, dict):
            cursor = existing
        elif isinstance(existing, list) and existing and isinstance(existing[-1], dict):
            cursor = existing[-1]
        else:
            nxt: dict[str, object] = {}
            cursor[seg] = nxt
            cursor = nxt


def _parse_yaml_scalar(raw_val: str) -> object:
    val = raw_val.strip()
    if not val or val in ("null", "~", "Null", "NULL"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return _decode_basic_string(val[1:-1])
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_top_level(inner, ",") if item.strip()]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        mapping: dict[str, object] = {}
        if not inner:
            return mapping
        for entry in _split_top_level(inner, ","):
            if ":" not in entry:
                continue
            k, v = entry.split(":", 1)
            mapping[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
        return mapping
    if _INT_RE.match(val):
        return int(val.replace("_", ""))
    if _FLOAT_RE.match(val) and ("." in val or "e" in val.lower()):
        return float(val.replace("_", ""))
    return val


def _find_yaml_colon(line_text: str) -> int:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line_text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(line_text) or line_text[idx + 1] in (" ", "\t"):
                return idx
    return -1


def parse_yaml_lite(raw_src: str) -> YamlDocument:
    """Parse a practical indented YAML subset (blocks, lists, flow collections, block scalars)."""
    raw_lines = raw_src.splitlines()
    entries: list[tuple[int, int, str]] = []
    for idx, line_text in enumerate(raw_lines):
        if not line_text.strip() or line_text.strip() in ("---", "..."):
            continue
        cleaned = _strip_hash_comment(line_text)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        entries.append((idx + 1, indent, cleaned.lstrip(" ")))

    lines_map: dict[str, int] = {}
    if not entries:
        return YamlDocument(data={}, lines=lines_map)

    def parse_block(pos: int, base_indent: int, prefix: str) -> tuple[object, int]:
        first_text = entries[pos][2]
        if first_text.startswith("- ") or first_text == "-":
            items: list[object] = []
            while pos < len(entries) and entries[pos][1] == base_indent:
                lineno, _, text = entries[pos]
                if not (text.startswith("- ") or text == "-"):
                    break
                rest = text[1:].strip()
                item_prefix = f"{prefix}[{len(items)}]"
                lines_map[item_prefix] = lineno
                if not rest:
                    pos += 1
                    if pos < len(entries) and entries[pos][1] > base_indent:
                        child, pos = parse_block(pos, entries[pos][1], item_prefix)
                        items.append(child)
                    else:
                        items.append(None)
                    continue
                colon_idx = _find_yaml_colon(rest)
                if colon_idx > 0:
                    key_name = str(_parse_yaml_scalar(rest[:colon_idx]))
                    val_part = rest[colon_idx + 1 :].strip()
                    item_map: dict[str, object] = {}
                    sub_path = f"{item_prefix}.{key_name}"
                    lines_map[sub_path] = lineno
                    if val_part in ("|", "|-", "|+", ">", ">-", ">+"):
                        scalar_val, pos = _consume_block_scalar(pos, base_indent, val_part)
                        item_map[key_name] = scalar_val
                    elif not val_part:
                        pos += 1
                        if pos < len(entries) and entries[pos][1] > base_indent:
                            child, pos = parse_block(pos, entries[pos][1], sub_path)
                            item_map[key_name] = child
                        else:
                            item_map[key_name] = None
                    else:
                        item_map[key_name] = _parse_yaml_scalar(val_part)
                        pos += 1
                    if pos < len(entries) and entries[pos][1] > base_indent:
                        extra_indent = entries[pos][1]
                        extra, pos = parse_block(pos, extra_indent, item_prefix)
                        if isinstance(extra, dict):
                            item_map.update(extra)
                    items.append(item_map)
                else:
                    items.append(_parse_yaml_scalar(rest))
                    pos += 1
            return (items, pos)

        mapping: dict[str, object] = {}
        while pos < len(entries) and entries[pos][1] == base_indent:
            lineno, _, text = entries[pos]
            if text.startswith("- ") or text == "-":
                break
            colon_idx = _find_yaml_colon(text)
            if colon_idx <= 0:
                pos += 1
                continue
            key_name = str(_parse_yaml_scalar(text[:colon_idx]))
            val_part = text[colon_idx + 1 :].strip()
            sub_path = f"{prefix}.{key_name}" if prefix else key_name
            lines_map[sub_path] = lineno
            if val_part in ("|", "|-", "|+", ">", ">-", ">+"):
                scalar_val, pos = _consume_block_scalar(pos, base_indent, val_part)
                mapping[key_name] = scalar_val
            elif not val_part:
                pos += 1
                if pos < len(entries) and entries[pos][1] > base_indent:
                    child, pos = parse_block(pos, entries[pos][1], sub_path)
                    mapping[key_name] = child
                else:
                    mapping[key_name] = None
            else:
                mapping[key_name] = _parse_yaml_scalar(val_part)
                pos += 1
        return (mapping, pos)

    def _consume_block_scalar(start_pos: int, parent_indent: int, indicator: str) -> tuple[str, int]:
        start_lineno = entries[start_pos][0]
        raw_idx = start_lineno
        collected: list[str] = []
        block_indent: int | None = None
        while raw_idx < len(raw_lines):
            candidate = raw_lines[raw_idx]
            if not candidate.strip():
                collected.append("")
                raw_idx += 1
                continue
            cur_indent = len(candidate) - len(candidate.lstrip(" "))
            if cur_indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = cur_indent
            collected.append(candidate[min(block_indent, cur_indent) :])
            raw_idx += 1
        next_pos = start_pos + 1
        while next_pos < len(entries) and entries[next_pos][0] <= raw_idx:
            next_pos += 1
        sep = "\n" if indicator.startswith("|") else " "
        joined = sep.join(collected).strip("\n")
        return (joined, next_pos)

    parsed_root, _ = parse_block(0, entries[0][1], "")
    return YamlDocument(data=parsed_root, lines=lines_map)
