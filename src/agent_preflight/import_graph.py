from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

_PY_FROM_IMPORT_RE = re.compile(r"^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+([A-Za-z0-9_, \t]+)", re.MULTILINE)
_JS_IMPORT_RE = re.compile(r"""import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']""")


@dataclass
class ProjectSymbolGraph:
    """Lightweight cross-file constant/config symbol index for Python and JS/TS imports."""

    module_str: dict[str, dict[str, str]] = field(default_factory=dict)
    module_num: dict[str, dict[str, float]] = field(default_factory=dict)

    @classmethod
    def build(cls, files: Iterable[tuple[Path, str]]) -> ProjectSymbolGraph:
        graph = cls()
        for abs_path, display_path in files:
            ext = abs_path.suffix.lower()
            if ext not in (".py", ".ts", ".tsx", ".js"):
                continue
            try:
                source = abs_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            stem_key = Path(display_path).stem
            dotted_key = display_path.replace("/", ".").rsplit(".", 1)[0]
            if dotted_key.startswith("src."):
                dotted_key = dotted_key[4:]
            str_map: dict[str, str] = {}
            num_map: dict[str, float] = {}
            if ext == ".py":
                _extract_py_exports(source, str_map, num_map)
            else:
                _extract_js_exports(source, str_map, num_map)
            if str_map:
                graph.module_str[stem_key] = str_map
                graph.module_str[dotted_key] = str_map
            if num_map:
                graph.module_num[stem_key] = num_map
                graph.module_num[dotted_key] = num_map
        return graph

    def resolve_for_file(self, source: str, suffix: str) -> tuple[dict[str, str], dict[str, float]]:
        """Return (imported_str_vars, imported_num_vars) explicitly imported by source."""
        str_out: dict[str, str] = {}
        num_out: dict[str, float] = {}
        if suffix == ".py":
            for m in _PY_FROM_IMPORT_RE.finditer(source):
                mod = m.group(1).lstrip(".")
                mod_tail = mod.split(".")[-1]
                names = [n.strip().split(" as ")[0].strip() for n in m.group(2).split(",")]
                s_src = self.module_str.get(mod) or self.module_str.get(mod_tail) or {}
                n_src = self.module_num.get(mod) or self.module_num.get(mod_tail) or {}
                for sym in names:
                    if sym in s_src:
                        str_out[sym] = s_src[sym]
                    if sym in n_src:
                        num_out[sym] = n_src[sym]
        elif suffix in (".ts", ".tsx", ".js"):
            for m in _JS_IMPORT_RE.finditer(source):
                mod_tail = m.group(2).split("/")[-1].rsplit(".", 1)[0]
                names = [n.strip().split(" as ")[0].strip() for n in m.group(1).split(",")]
                s_src = self.module_str.get(mod_tail) or {}
                n_src = self.module_num.get(mod_tail) or {}
                for sym in names:
                    if sym in s_src:
                        str_out[sym] = s_src[sym]
                    if sym in n_src:
                        num_out[sym] = n_src[sym]
        return str_out, num_out


def _extract_py_exports(source: str, str_out: dict[str, str], num_out: dict[str, float]) -> None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return
    for stmt in tree.body:
        target_name: str | None = None
        val_node: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            val_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            val_node = stmt.value
        if target_name and isinstance(val_node, ast.Constant):
            if isinstance(val_node.value, str):
                str_out[target_name] = val_node.value
            elif isinstance(val_node.value, (int, float)) and not isinstance(val_node.value, bool):
                num_out[target_name] = float(val_node.value)


def _extract_js_exports(source: str, str_out: dict[str, str], num_out: dict[str, float]) -> None:
    for m in re.finditer(r"""(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*["']([^"'\n]+)["']""", source):
        str_out[m.group(1)] = m.group(2)
    for m in re.finditer(r"""(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\d[\d_]*(?:\.\d+)?)""", source):
        try:
            num_out[m.group(1)] = float(m.group(2).replace("_", ""))
        except ValueError:
            continue
