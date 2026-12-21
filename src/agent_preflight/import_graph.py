"""Cross-file constant resolution and polyglot inter-procedural taint summaries."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterable

from agent_preflight.clike_lexer import CLikeToken, tokenize_clike
from agent_preflight.models import FunctionSummary

_PY_FROM_IMPORT_RE = re.compile(
    r"^[ \t]*from[ \t]+(\.*[A-Za-z0-9_.]*)[ \t]+import[ \t]+\(?([A-Za-z0-9_, \t\n]+?)\)?[ \t]*(?:#.*)?$",
    re.MULTILINE,
)
_JS_CONST_RE = re.compile(
    r"""^\s*(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:"([^"\\]*)"|'([^'\\]*)'|`([^`\\${}]*)`|(\d+))\s*;?""",
    re.MULTILINE,
)
_JS_IMPORT_RE = re.compile(
    r"""^\s*import\s*\{([A-Za-z0-9_$, \t\n]+)\}\s*from\s*["'](\.{1,2}/[^"']+)["']""",
    re.MULTILINE,
)
_JS_REEXPORT_RE = re.compile(
    r"""^\s*export\s*\{([A-Za-z0-9_$, \t\n]+)\}\s*from\s*["'](\.{1,2}/[^"']+)["']""",
    re.MULTILINE,
)
_GO_CONST_SINGLE_RE = re.compile(
    r"""^\s*const\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_.\[\]*]+\s*)?=\s*(?:"([^"\\]*)"|`([^`]*)`|(\d+))""",
    re.MULTILINE,
)
_GO_CONST_BLOCK_RE = re.compile(r"\bconst\s*\(([^)]*)\)", re.DOTALL)
_GO_BLOCK_ITEM_RE = re.compile(
    r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_.\[\]*]+\s*)?=\s*(?:"([^"\\]*)"|`([^`]*)`|(\d+))""",
    re.MULTILINE,
)
_RUST_CONST_RE = re.compile(
    r"""^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*:[^=]+=\s*(?:"([^"\\]*)"|(\d+))\s*;""",
    re.MULTILINE,
)
_RUST_USE_RE = re.compile(
    r"^\s*use\s+crate::([A-Za-z0-9_:]+)(?:::\{([A-Za-z0-9_, \t]+)\})?\s*;",
    re.MULTILINE,
)

_PY_TAINT_SOURCE_CALLS: frozenset[str] = frozenset({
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

_PY_SINK_MAP: dict[str, tuple[str, str]] = {
    "os.system": ("APF201", "os.system"),
    "os.popen": ("APF201", "os.popen"),
    "subprocess.run": ("APF201", "subprocess.run"),
    "subprocess.Popen": ("APF201", "subprocess.Popen"),
    "subprocess.call": ("APF201", "subprocess.call"),
    "subprocess.check_output": ("APF201", "subprocess.check_output"),
    "eval": ("APF202", "eval"),
    "exec": ("APF202", "exec"),
    "cursor.execute": ("APF202", "cursor.execute"),
    "conn.execute": ("APF202", "conn.execute"),
    "open": ("APF203", "open"),
    "pathlib.Path": ("APF203", "Path"),
    "Path": ("APF203", "Path"),
    "requests.get": ("APF204", "requests.get"),
    "requests.post": ("APF204", "requests.post"),
    "httpx.get": ("APF204", "httpx.get"),
    "httpx.post": ("APF204", "httpx.post"),
    "urllib.request.urlopen": ("APF204", "urllib.request.urlopen"),
}

_JS_EXTS: tuple[str, ...] = (".ts", ".tsx", ".js", ".mjs", ".cjs")


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


def _expr_uses_names(node: ast.AST) -> set[str]:
    return {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}


def _is_py_source_call(call_node: ast.Call) -> bool:
    name = _dotted_name(call_node.func)
    return name in _PY_TAINT_SOURCE_CALLS if name is not None else False


def extract_python_summaries(abs_file: Path, raw_src: str) -> dict[str, FunctionSummary]:
    """Extract parameter-to-sink, parameter-to-return, and source-return summaries from Python AST."""
    summaries: dict[str, FunctionSummary] = {}
    try:
        tree = ast.parse(raw_src)
    except SyntaxError:
        return summaries

    file_label = abs_file.as_posix()
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [arg.arg for arg in node.args.posonlyargs] + [arg.arg for arg in node.args.args]
        taint_from: dict[str, set[int]] = {name: {idx} for idx, name in enumerate(params)}
        source_vars: set[str] = set()
        returns_source = False
        return_indices: set[int] = set()
        sink_hits: list[tuple[int, str, int, str]] = []

        for stmt in ast.walk(node):
            if isinstance(stmt, ast.Assign):
                deps: set[int] = set()
                has_src_val = isinstance(stmt.value, ast.Call) and _is_py_source_call(stmt.value)
                used_names = _expr_uses_names(stmt.value)
                for used in used_names:
                    deps.update(taint_from.get(used, set()))
                    if used in source_vars:
                        has_src_val = True
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if deps:
                            taint_from.setdefault(target.id, set()).update(deps)
                        if has_src_val:
                            source_vars.add(target.id)
            elif isinstance(stmt, ast.Return) and stmt.value is not None:
                if isinstance(stmt.value, ast.Call) and _is_py_source_call(stmt.value):
                    returns_source = True
                for used in _expr_uses_names(stmt.value):
                    return_indices.update(taint_from.get(used, set()))
                    if used in source_vars:
                        returns_source = True
            elif isinstance(stmt, ast.Call):
                call_name = _dotted_name(stmt.func)
                if call_name is not None and call_name in _PY_SINK_MAP:
                    rule_id, label = _PY_SINK_MAP[call_name]
                    if stmt.args:
                        first_arg = stmt.args[0]
                        deps_arg: set[int] = set()
                        for used in _expr_uses_names(first_arg):
                            deps_arg.update(taint_from.get(used, set()))
                        for idx in sorted(deps_arg):
                            sink_hits.append((idx, rule_id, getattr(stmt, "lineno", node.lineno), label))

        if sink_hits or return_indices or returns_source:
            summaries[node.name] = FunctionSummary(
                name=node.name,
                file_path=file_label,
                line=node.lineno,
                param_names=tuple(params),
                sink_rules_by_param=tuple(sink_hits),
                returns_param_indices=tuple(sorted(return_indices)),
                returns_tainted_source=returns_source and len(params) == 0,
            )
    return summaries


def _match_delim(tokens: list[CLikeToken], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j].kind == "PUNCT" and tokens[j].value == open_ch:
            depth += 1
        elif tokens[j].kind == "PUNCT" and tokens[j].value == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


def extract_clike_summaries(abs_file: Path, raw_src: str, lang: str) -> dict[str, FunctionSummary]:
    """Extract parameter-to-sink taint summaries for TS/JS, Go, and Rust functions."""
    summaries: dict[str, FunctionSummary] = {}
    tokens = tokenize_clike(raw_src, lang=lang)
    file_label = abs_file.as_posix()
    n = len(tokens)
    i = 0

    while i < n - 3:
        tok = tokens[i]
        if tok.kind != "IDENT" or tok.value not in ("function", "func", "fn"):
            i += 1
            continue

        cur = i + 1
        if lang == "go" and cur < n and tokens[cur].value == "(":
            # Skip Go method receiver `(r *T)` before function name.
            rec_end = _match_delim(tokens, cur, "(", ")")
            cur = rec_end + 1
        if cur >= n or tokens[cur].kind != "IDENT":
            i += 1
            continue
        fn_name = tokens[cur].value
        fn_line = tokens[cur].line
        cur += 1

        # Skip Rust/TS generic parameters `<...>`
        if cur < n and tokens[cur].value == "<":
            g_depth = 1
            cur += 1
            while cur < n and g_depth > 0:
                if tokens[cur].value == "<":
                    g_depth += 1
                elif tokens[cur].value == ">":
                    g_depth -= 1
                cur += 1
        if cur >= n or tokens[cur].value != "(":
            i += 1
            continue
        p_end = _match_delim(tokens, cur, "(", ")")

        params: list[str] = []
        chunk: list[CLikeToken] = []
        depth = 0
        for k in range(cur + 1, p_end):
            pt = tokens[k]
            if pt.value in ("(", "[", "{", "<"):
                depth += 1
            elif pt.value in (")", "]", "}", ">"):
                depth = max(0, depth - 1)
            elif pt.value == "," and depth == 0:
                if chunk and chunk[0].kind == "IDENT":
                    params.append(chunk[0].value)
                chunk = []
                continue
            chunk.append(pt)
        if chunk and chunk[0].kind == "IDENT":
            params.append(chunk[0].value)

        b_open = p_end + 1
        while b_open < n and tokens[b_open].value not in ("{", ";"):
            b_open += 1
        if b_open >= n or tokens[b_open].value != "{":
            i = p_end + 1
            continue
        b_end = _match_delim(tokens, b_open, "{", "}")
        body_text = raw_src[tokens[b_open].start : tokens[b_end].end].lower()
        has_ssrf_guard = (
            'protocol !== "https:"' in body_text
            or 'protocol != "https:"' in body_text
            or 'scheme != "https"' in body_text
            or 'scheme !== "https"' in body_text
        )

        taint_from: dict[str, set[int]] = {name: {idx} for idx, name in enumerate(params)}
        sink_hits: list[tuple[int, str, int, str]] = []
        for m in range(b_open + 1, b_end):
            mt = tokens[m]
            if mt.kind == "IDENT" and m + 2 < b_end and tokens[m + 1].value in ("=", ":="):
                rhs = tokens[m + 2]
                if rhs.kind == "IDENT" and rhs.value in taint_from:
                    taint_from.setdefault(mt.value, set()).update(taint_from[rhs.value])

            rule_id = ""
            sink_label = ""
            arg_open = -1
            if lang == "js" and mt.value in ("exec", "execSync", "spawnSync") and m + 1 < b_end and tokens[m + 1].value == "(":
                rule_id, sink_label, arg_open = "APF201", mt.value, m + 1
            elif lang == "js" and mt.value == "eval" and m + 1 < b_end and tokens[m + 1].value == "(":
                rule_id, sink_label, arg_open = "APF202", "eval", m + 1
            elif lang == "js" and mt.value in ("readFile", "readFileSync") and m + 1 < b_end and tokens[m + 1].value == "(":
                rule_id, sink_label, arg_open = "APF203", mt.value, m + 1
            elif lang == "js" and mt.value == "fetch" and m + 1 < b_end and tokens[m + 1].value == "(" and not has_ssrf_guard:
                rule_id, sink_label, arg_open = "APF204", "fetch", m + 1
            elif lang == "go" and mt.value == "Command" and m >= 2 and tokens[m - 2].value == "exec" and m + 1 < b_end and tokens[m + 1].value == "(":
                rule_id, sink_label, arg_open = "APF201", "exec.Command", m + 1
            elif lang == "go" and mt.value == "Get" and m >= 2 and tokens[m - 2].value == "http" and m + 1 < b_end and tokens[m + 1].value == "(" and not has_ssrf_guard:
                rule_id, sink_label, arg_open = "APF204", "http.Get", m + 1
            elif lang == "rs" and mt.value == "Command" and m + 3 < b_end and tokens[m + 1].value == "::" and tokens[m + 2].value == "new" and tokens[m + 3].value == "(":
                rule_id, sink_label, arg_open = "APF201", "Command::new", m + 3

            if rule_id and arg_open != -1:
                arg_end = _match_delim(tokens, arg_open, "(", ")")
                matched_indices: set[int] = set()
                for a in range(arg_open + 1, arg_end):
                    if tokens[a].kind == "IDENT" and tokens[a].value in taint_from:
                        matched_indices.update(taint_from[tokens[a].value])
                for p_idx in sorted(matched_indices):
                    sink_hits.append((p_idx, rule_id, mt.line, sink_label))

        if sink_hits:
            summaries[fn_name] = FunctionSummary(
                name=fn_name,
                file_path=file_label,
                line=fn_line,
                param_names=tuple(params),
                sink_rules_by_param=tuple(sink_hits),
            )
        i = b_end + 1

    return summaries


def _parse_import_items(raw_list: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for chunk in raw_list.split(","):
        cleaned = " ".join(chunk.split()).strip()
        if not cleaned or cleaned == "*":
            continue
        if " as " in cleaned:
            orig, alias = cleaned.split(" as ", 1)
            pairs.append((orig.strip(), alias.strip()))
        else:
            pairs.append((cleaned, cleaned))
    return pairs


class ProjectSymbolGraph:
    """Tracks exported constants and polyglot function taint summaries across files."""

    def __init__(self) -> None:
        self._str_exports: dict[Path, dict[str, str]] = {}
        self._num_exports: dict[Path, dict[str, int]] = {}
        self._py_imports: dict[Path, list[tuple[str, str, str]]] = {}
        self._js_imports: dict[Path, list[tuple[str, str, str]]] = {}
        self._js_reexports: dict[Path, list[tuple[str, str, str]]] = {}
        self._rust_uses: dict[Path, list[tuple[str, str]]] = {}
        self._fn_summaries: dict[Path, dict[str, FunctionSummary]] = {}
        self._known_files: set[Path] = set()
        self._dir_go_files: dict[Path, list[Path]] = {}
        self._root_dir: Path | None = None

    @classmethod
    def build(cls, file_paths: Iterable[Path], root_dir: Path | None = None) -> "ProjectSymbolGraph":
        """Build a symbol and taint-summary graph across all provided files."""
        graph = cls()
        graph._root_dir = root_dir.resolve() if root_dir is not None else None
        for raw_file in file_paths:
            abs_file = raw_file.resolve()
            graph._known_files.add(abs_file)
            try:
                raw_src = abs_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            graph.add_file(abs_file, raw_src)
        return graph

    def add_file(self, abs_file: Path, raw_src: str) -> None:
        """Register one file's constants, imports, and function taint summaries."""
        norm = abs_file.resolve()
        self._known_files.add(norm)
        suffix = norm.suffix.lower()
        str_map: dict[str, str] = {}
        num_map: dict[str, int] = {}

        if suffix == ".py":
            self._index_python(norm, raw_src, str_map, num_map)
        elif suffix in _JS_EXTS:
            self._index_js(norm, raw_src, str_map, num_map)
        elif suffix == ".go":
            self._index_go(norm, raw_src, str_map, num_map)
            self._dir_go_files.setdefault(norm.parent, []).append(norm)
        elif suffix == ".rs":
            self._index_rust(norm, raw_src, str_map, num_map)

        self._str_exports[norm] = str_map
        self._num_exports[norm] = num_map

    def _index_python(
        self,
        abs_file: Path,
        raw_src: str,
        str_map: dict[str, str],
        num_map: dict[str, int],
    ) -> None:
        try:
            tree = ast.parse(raw_src)
        except SyntaxError:
            tree = None
        if tree is not None:
            for node in tree.body:
                target_id: str | None = None
                val_node: ast.AST | None = None
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    target_id = node.targets[0].id
                    val_node = node.value
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    target_id = node.target.id
                    val_node = node.value
                if target_id is not None and isinstance(val_node, ast.Constant):
                    if isinstance(val_node.value, str):
                        str_map[target_id] = val_node.value
                    elif isinstance(val_node.value, int) and not isinstance(val_node.value, bool):
                        num_map[target_id] = val_node.value
            self._fn_summaries[abs_file] = extract_python_summaries(abs_file, raw_src)
        imports: list[tuple[str, str, str]] = []
        for match in _PY_FROM_IMPORT_RE.finditer(raw_src):
            mod_spec = match.group(1).strip()
            for orig, alias in _parse_import_items(match.group(2)):
                imports.append((mod_spec, orig, alias))
        self._py_imports[abs_file] = imports

    def _index_js(
        self,
        abs_file: Path,
        raw_src: str,
        str_map: dict[str, str],
        num_map: dict[str, int],
    ) -> None:
        for match in _JS_CONST_RE.finditer(raw_src):
            name = match.group(1)
            str_val = match.group(2) if match.group(2) is not None else (
                match.group(3) if match.group(3) is not None else match.group(4)
            )
            num_val = match.group(5)
            if str_val is not None:
                str_map[name] = str_val
            elif num_val is not None:
                num_map[name] = int(num_val)
        js_imps: list[tuple[str, str, str]] = []
        for match in _JS_IMPORT_RE.finditer(raw_src):
            rel = match.group(2).strip()
            for orig, alias in _parse_import_items(match.group(1)):
                js_imps.append((rel, orig, alias))
        self._js_imports[abs_file] = js_imps
        js_reex: list[tuple[str, str, str]] = []
        for match in _JS_REEXPORT_RE.finditer(raw_src):
            rel = match.group(2).strip()
            for orig, alias in _parse_import_items(match.group(1)):
                js_reex.append((rel, orig, alias))
        self._js_reexports[abs_file] = js_reex
        self._fn_summaries[abs_file] = extract_clike_summaries(abs_file, raw_src, "js")

    def _index_go(
        self,
        abs_file: Path,
        raw_src: str,
        str_map: dict[str, str],
        num_map: dict[str, int],
    ) -> None:
        for match in _GO_CONST_SINGLE_RE.finditer(raw_src):
            name = match.group(1)
            str_val = match.group(2) if match.group(2) is not None else match.group(3)
            if str_val is not None:
                str_map[name] = str_val
            elif match.group(4) is not None:
                num_map[name] = int(match.group(4))
        for block in _GO_CONST_BLOCK_RE.finditer(raw_src):
            for match in _GO_BLOCK_ITEM_RE.finditer(block.group(1)):
                name = match.group(1)
                str_val = match.group(2) if match.group(2) is not None else match.group(3)
                if str_val is not None:
                    str_map[name] = str_val
                elif match.group(4) is not None:
                    num_map[name] = int(match.group(4))
        self._fn_summaries[abs_file] = extract_clike_summaries(abs_file, raw_src, "go")

    def _index_rust(
        self,
        abs_file: Path,
        raw_src: str,
        str_map: dict[str, str],
        num_map: dict[str, int],
    ) -> None:
        for match in _RUST_CONST_RE.finditer(raw_src):
            name = match.group(1)
            if match.group(2) is not None:
                str_map[name] = match.group(2)
            elif match.group(3) is not None:
                num_map[name] = int(match.group(3))
        uses: list[tuple[str, str]] = []
        for match in _RUST_USE_RE.finditer(raw_src):
            mod_path = match.group(1)
            braced = match.group(2)
            if braced:
                for orig, _ in _parse_import_items(braced):
                    uses.append((mod_path, orig))
            elif "::" in mod_path:
                prefix, leaf = mod_path.rsplit("::", 1)
                uses.append((prefix, leaf))
        self._rust_uses[abs_file] = uses
        self._fn_summaries[abs_file] = extract_clike_summaries(abs_file, raw_src, "rs")

    def _resolve_py_module(self, importer: Path, mod_spec: str) -> Path | None:
        dots = len(mod_spec) - len(mod_spec.lstrip("."))
        tail = mod_spec[dots:]
        parts = [seg for seg in tail.split(".") if seg]
        bases: list[Path] = []
        if dots > 0:
            anchor = importer.parent
            for _ in range(dots - 1):
                anchor = anchor.parent
            bases.append(anchor)
        else:
            bases.append(importer.parent)
            if self._root_dir is not None:
                bases.append(self._root_dir)
                bases.append(self._root_dir / "src")
            bases.append(importer.parent.parent)
        for base in bases:
            candidate = base.joinpath(*parts) if parts else base
            py_file = candidate.with_suffix(".py").resolve()
            if py_file in self._known_files:
                return py_file
            init_file = (candidate / "__init__.py").resolve()
            if init_file in self._known_files:
                return init_file
        return None

    def _resolve_js_module(self, importer: Path, rel_spec: str) -> Path | None:
        base = (importer.parent / rel_spec).resolve()
        if base in self._known_files:
            return base
        for ext in _JS_EXTS:
            cand = base.with_suffix(ext).resolve()
            if cand in self._known_files:
                return cand
            cand_raw = Path(str(base) + ext).resolve()
            if cand_raw in self._known_files:
                return cand_raw
            idx = (base / f"index{ext}").resolve()
            if idx in self._known_files:
                return idx
        return None

    def _resolve_rust_module(self, importer: Path, mod_path: str) -> Path | None:
        parts = [seg for seg in mod_path.split("::") if seg]
        bases = [importer.parent]
        if self._root_dir is not None:
            bases.append(self._root_dir)
            bases.append(self._root_dir / "src")
        for base in bases:
            cand = base.joinpath(*parts).with_suffix(".rs").resolve()
            if cand in self._known_files:
                return cand
            mod_rs = base.joinpath(*parts, "mod.rs").resolve()
            if mod_rs in self._known_files:
                return mod_rs
        return None

    def _lookup_symbol_str(self, target: Path, name: str, seen: set[tuple[Path, str]], depth: int) -> str | None:
        if depth > 6 or (target, name) in seen:
            return None
        seen.add((target, name))
        direct = self._str_exports.get(target, {}).get(name)
        if direct is not None:
            return direct
        if target.suffix.lower() == ".py":
            for mod_spec, orig, alias in self._py_imports.get(target, []):
                if alias == name:
                    dep = self._resolve_py_module(target, mod_spec)
                    if dep is not None:
                        return self._lookup_symbol_str(dep, orig, seen, depth + 1)
        elif target.suffix.lower() in _JS_EXTS:
            for rel_spec, orig, alias in self._js_reexports.get(target, []):
                if alias == name:
                    dep = self._resolve_js_module(target, rel_spec)
                    if dep is not None:
                        return self._lookup_symbol_str(dep, orig, seen, depth + 1)
        return None

    def _lookup_symbol_num(self, target: Path, name: str, seen: set[tuple[Path, str]], depth: int) -> int | None:
        if depth > 6 or (target, name) in seen:
            return None
        seen.add((target, name))
        direct = self._num_exports.get(target, {}).get(name)
        if direct is not None:
            return direct
        if target.suffix.lower() == ".py":
            for mod_spec, orig, alias in self._py_imports.get(target, []):
                if alias == name:
                    dep = self._resolve_py_module(target, mod_spec)
                    if dep is not None:
                        return self._lookup_symbol_num(dep, orig, seen, depth + 1)
        elif target.suffix.lower() in _JS_EXTS:
            for rel_spec, orig, alias in self._js_reexports.get(target, []):
                if alias == name:
                    dep = self._resolve_js_module(target, rel_spec)
                    if dep is not None:
                        return self._lookup_symbol_num(dep, orig, seen, depth + 1)
        return None

    def resolve_for_file(self, abs_file: Path) -> tuple[dict[str, str], dict[str, int], dict[str, FunctionSummary]]:
        """Return (str_vars, num_vars, callee_summaries) imported into abs_file."""
        norm = abs_file.resolve()
        str_vars: dict[str, str] = {}
        num_vars: dict[str, int] = {}
        summaries: dict[str, FunctionSummary] = {}
        suffix = norm.suffix.lower()

        if suffix == ".py":
            for mod_spec, orig, alias in self._py_imports.get(norm, []):
                dep = self._resolve_py_module(norm, mod_spec)
                if dep is None:
                    continue
                s_val = self._lookup_symbol_str(dep, orig, set(), 0)
                if s_val is not None:
                    str_vars[alias] = s_val
                n_val = self._lookup_symbol_num(dep, orig, set(), 0)
                if n_val is not None:
                    num_vars[alias] = n_val
                fn_sum = self._fn_summaries.get(dep, {}).get(orig)
                if fn_sum is not None:
                    summaries[alias] = fn_sum
            for local_name, fn_sum in self._fn_summaries.get(norm, {}).items():
                summaries.setdefault(local_name, fn_sum)
        elif suffix in _JS_EXTS:
            for rel_spec, orig, alias in self._js_imports.get(norm, []):
                dep = self._resolve_js_module(norm, rel_spec)
                if dep is None:
                    continue
                s_val = self._lookup_symbol_str(dep, orig, set(), 0)
                if s_val is not None:
                    str_vars[alias] = s_val
                n_val = self._lookup_symbol_num(dep, orig, set(), 0)
                if n_val is not None:
                    num_vars[alias] = n_val
                fn_sum = self._fn_summaries.get(dep, {}).get(orig)
                if fn_sum is not None:
                    summaries[alias] = fn_sum
        elif suffix == ".go":
            for sibling in self._dir_go_files.get(norm.parent, []):
                if sibling == norm:
                    continue
                str_vars.update(self._str_exports.get(sibling, {}))
                num_vars.update(self._num_exports.get(sibling, {}))
                summaries.update(self._fn_summaries.get(sibling, {}))
        elif suffix == ".rs":
            for mod_path, sym in self._rust_uses.get(norm, []):
                dep = self._resolve_rust_module(norm, mod_path)
                if dep is None:
                    continue
                s_val = self._str_exports.get(dep, {}).get(sym)
                if s_val is not None:
                    str_vars[sym] = s_val
                n_val = self._num_exports.get(dep, {}).get(sym)
                if n_val is not None:
                    num_vars[sym] = n_val
                fn_sum = self._fn_summaries.get(dep, {}).get(sym)
                if fn_sum is not None:
                    summaries[sym] = fn_sum

        return (str_vars, num_vars, summaries)
