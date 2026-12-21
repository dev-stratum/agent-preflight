"""Offline AI-BOM (Bill of AI Materials) inventory and retirement countdown builder."""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Iterable

from agent_preflight.clike_lexer import tokenize_clike
from agent_preflight.manifest_scanner import is_manifest_target
from agent_preflight.rules import (
    RETIRED_API_ENDPOINTS,
    extract_finetune_base_model,
    infer_model_provider,
    is_known_model_id,
    is_rule_table_name,
    match_retired_model,
    resolve_retirement_status,
)
from agent_preflight.structured_data import parse_toml, parse_yaml_lite

_CLIKE_LANG_MAP: dict[str, str] = {
    ".ts": "js",
    ".tsx": "js",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".go": "go",
    ".rs": "rs",
}


@dataclass(frozen=True)
class ModelUsage:
    """Aggregated usage entry for one model ID across scanned files."""

    model_id: str
    provider: str
    is_fine_tune: bool
    base_model: str | None
    status: str
    sunset_date: str | None
    days_remaining: int | None
    replacement: str | None
    locations: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "provider": self.provider,
            "is_fine_tune": self.is_fine_tune,
            "base_model": self.base_model,
            "status": self.status,
            "sunset_date": self.sunset_date,
            "days_remaining": self.days_remaining,
            "replacement": self.replacement,
            "locations": list(self.locations),
        }


@dataclass(frozen=True)
class McpServerEntry:
    """Single MCP server entry discovered in a configuration file."""

    name: str
    source_file: str
    transport: str
    launcher: str
    pinned: bool | None

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "source_file": self.source_file,
            "transport": self.transport,
            "launcher": self.launcher,
            "pinned": self.pinned,
        }


@dataclass
class InventoryReport:
    """Deterministic AI-BOM report across a codebase."""

    files_scanned: int
    models: list[ModelUsage] = field(default_factory=list)
    endpoints: list[dict[str, object]] = field(default_factory=list)
    mcp_servers: list[McpServerEntry] = field(default_factory=list)
    agent_skills: list[str] = field(default_factory=list)
    earliest_breakage: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "earliest_breakage": self.earliest_breakage,
            "models": [item.to_dict() for item in self.models],
            "endpoints": self.endpoints,
            "mcp_servers": [item.to_dict() for item in self.mcp_servers],
            "agent_skills": self.agent_skills,
        }


def _rel_label(abs_item: Path, root_dir: Path | None) -> str:
    if root_dir is not None:
        try:
            return abs_item.resolve().relative_to(root_dir.resolve()).as_posix()
        except (ValueError, OSError):
            pass
    return abs_item.as_posix()


def _is_pinned_arg(pkg_arg: str) -> bool:
    if pkg_arg.lower().endswith("@latest"):
        return False
    return ("==" in pkg_arg) or (pkg_arg.count("@") >= 1 and any(ch.isdigit() for ch in pkg_arg.rsplit("@", 1)[-1]))


def _extract_mcp_entries(cfg_map: dict[str, object], rel_file: str) -> list[McpServerEntry]:
    entries: list[McpServerEntry] = []
    for top_key in ("mcpServers", "mcp_servers", "servers", "mcp"):
        container = cfg_map.get(top_key)
        if not isinstance(container, dict):
            continue
        for srv_name, srv_cfg in container.items():
            if not isinstance(srv_cfg, dict):
                continue
            cmd = str(srv_cfg.get("command", "") or "").strip()
            raw_args = srv_cfg.get("args", [])
            args_list = [str(x) for x in raw_args] if isinstance(raw_args, list) else []
            url_val = str(srv_cfg.get("url", "") or srv_cfg.get("endpoint", "") or "").strip()
            transport = str(srv_cfg.get("transport", "") or srv_cfg.get("type", "") or ("http" if url_val else "stdio")).lower()
            pinned: bool | None = None
            launcher = url_val or cmd or transport
            cmd_leaf = Path(cmd).name.lower() if cmd else ""
            if cmd_leaf in ("npx", "uvx", "pipx", "bunx"):
                pkg = next((a for a in args_list if not a.startswith("-")), "")
                if pkg:
                    launcher = f"{cmd_leaf} {pkg}"
                    pinned = _is_pinned_arg(pkg)
            entries.append(McpServerEntry(
                name=str(srv_name),
                source_file=rel_file,
                transport=transport,
                launcher=launcher,
                pinned=pinned,
            ))
    return entries


def build_inventory(
    target_files: Iterable[Path],
    root_dir: Path | None = None,
    *,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> InventoryReport:
    """Build a deterministic offline AI-BOM across target files."""
    files_list = sorted(item.resolve() for item in target_files)
    model_locs: dict[str, set[str]] = {}
    endpoint_locs: dict[str, set[str]] = {}
    mcp_entries: list[McpServerEntry] = []
    skills: list[str] = []

    def record_model(raw_val: str, rel_file: str, line_no: int) -> None:
        cleaned = raw_val.strip()
        if not cleaned or not is_known_model_id(cleaned):
            return
        model_locs.setdefault(cleaned, set()).add(f"{rel_file}:{line_no}")

    def record_endpoints(raw_val: str, rel_file: str, line_no: int) -> None:
        for ep in RETIRED_API_ENDPOINTS:
            if ep in raw_val:
                endpoint_locs.setdefault(ep, set()).add(f"{rel_file}:{line_no}")

    for abs_item in files_list:
        rel_file = _rel_label(abs_item, root_dir)
        try:
            raw_src = abs_item.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        ext = abs_item.suffix.lower()

        if ext == ".py":
            try:
                tree = ast.parse(raw_src)
            except SyntaxError:
                continue
            skip_ids: set[int] = set()
            for top in tree.body:
                if isinstance(top, ast.Assign) and any(isinstance(t, ast.Name) and is_rule_table_name(t.id) for t in top.targets):
                    for sub in ast.walk(top.value):
                        skip_ids.add(id(sub))
                elif isinstance(top, ast.AnnAssign) and isinstance(top.target, ast.Name) and is_rule_table_name(top.target.id) and top.value is not None:
                    for sub in ast.walk(top.value):
                        skip_ids.add(id(sub))
            for node in ast.walk(tree):
                if id(node) in skip_ids:
                    continue
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "model" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            record_model(kw.value.value, rel_file, getattr(kw.value, "lineno", node.lineno))
                elif isinstance(node, ast.Dict):
                    for k_n, v_n in zip(node.keys, node.values):
                        if isinstance(k_n, ast.Constant) and k_n.value == "model" and isinstance(v_n, ast.Constant) and isinstance(v_n.value, str):
                            record_model(v_n.value, rel_file, getattr(v_n, "lineno", 1))
                elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if any(isinstance(t, ast.Name) and "model" in t.id.lower() for t in node.targets):
                        record_model(node.value.value, rel_file, node.lineno)
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    record_endpoints(node.value, rel_file, getattr(node, "lineno", 1))
        elif ext in _CLIKE_LANG_MAP:
            tokens = tokenize_clike(raw_src, lang=_CLIKE_LANG_MAP[ext])
            for idx, tok in enumerate(tokens):
                if tok.kind == "STR":
                    record_endpoints(tok.str_value, rel_file, tok.line)
                    if is_known_model_id(tok.str_value):
                        prev = tokens[idx - 1].value if idx > 0 else ""
                        prev2 = tokens[idx - 2].value if idx > 1 else ""
                        if prev in (":", "=") and ("model" in prev2.lower() or prev2 in ("model", "Model")):
                            record_model(tok.str_value, rel_file, tok.line)
        elif is_manifest_target(abs_item):
            low_name = abs_item.name.lower()
            if low_name.endswith(".md"):
                skills.append(rel_file)
            elif low_name.endswith(".json"):
                try:
                    parsed = json.loads(raw_src)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    mcp_entries.extend(_extract_mcp_entries(parsed, rel_file))
            elif low_name.endswith(".toml"):
                doc = parse_toml(raw_src)
                mcp_entries.extend(_extract_mcp_entries(doc.data, rel_file))
            elif low_name.endswith((".yml", ".yaml")):
                doc_y = parse_yaml_lite(raw_src)
                if isinstance(doc_y.data, dict):
                    mcp_entries.extend(_extract_mcp_entries(doc_y.data, rel_file))

    model_rows: list[ModelUsage] = []
    earliest_break: dict[str, object] | None = None
    earliest_days: int | None = None

    for model_id in sorted(model_locs.keys()):
        ft_base = extract_finetune_base_model(model_id)
        hit = match_retired_model(model_id, extra_retirements=extra_retirements, reference_date=reference_date)
        if hit is not None:
            _key, sunset_iso, status, repl_info, _sev, delta_days = hit
            replacement = repl_info.split(" (", 1)[0]
            if earliest_days is None or delta_days < earliest_days:
                earliest_days = delta_days
                earliest_break = {
                    "model_id": model_id,
                    "status": status,
                    "sunset_date": sunset_iso,
                    "days_remaining": delta_days,
                }
        else:
            sunset_iso = None
            status = "active"
            delta_days = None
            replacement = None

        model_rows.append(ModelUsage(
            model_id=model_id,
            provider=infer_model_provider(model_id),
            is_fine_tune=ft_base is not None,
            base_model=ft_base,
            status=status,
            sunset_date=sunset_iso,
            days_remaining=delta_days,
            replacement=replacement,
            locations=tuple(sorted(model_locs[model_id])),
        ))

    endpoint_rows: list[dict[str, object]] = []
    for ep in sorted(endpoint_locs.keys()):
        ep_date, ep_msg = RETIRED_API_ENDPOINTS[ep]
        status, _sev, delta_days = resolve_retirement_status(ep_date, reference_date)
        if earliest_days is None or delta_days < earliest_days:
            earliest_days = delta_days
            earliest_break = {
                "endpoint": ep,
                "status": status,
                "sunset_date": ep_date,
                "days_remaining": delta_days,
            }
        endpoint_rows.append({
            "endpoint": ep,
            "status": status,
            "sunset_date": ep_date,
            "days_remaining": delta_days,
            "remediation": ep_msg,
            "locations": sorted(endpoint_locs[ep]),
        })

    mcp_entries.sort(key=lambda e: (e.source_file, e.name))
    return InventoryReport(
        files_scanned=len(files_list),
        models=model_rows,
        endpoints=endpoint_rows,
        mcp_servers=mcp_entries,
        agent_skills=sorted(skills),
        earliest_breakage=earliest_break,
    )


def format_inventory_markdown(inv: InventoryReport) -> str:
    """Format an AI-BOM inventory as a concise Markdown summary."""
    lines = [
        "# AI-BOM Inventory (agent-preflight)",
        "",
        f"Scanned **{inv.files_scanned}** file(s).",
    ]
    if inv.earliest_breakage is not None:
        target_name = inv.earliest_breakage.get("model_id") or inv.earliest_breakage.get("endpoint")
        lines.append(
            f"**Earliest breakage:** `{target_name}` — `{inv.earliest_breakage['status']}` "
            f"({inv.earliest_breakage['sunset_date']}, {inv.earliest_breakage['days_remaining']}d)"
        )
    lines.append("")
    if inv.models:
        lines.extend([
            "## Models",
            "",
            "| Model | Provider | Status | Sunset | Days | Replacement |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for row in inv.models:
            days_txt = str(row.days_remaining) if row.days_remaining is not None else "-"
            lines.append(
                f"| `{row.model_id}` | {row.provider} | `{row.status}` | "
                f"{row.sunset_date or '-'} | {days_txt} | `{row.replacement or '-'}` |"
            )
        lines.append("")
    if inv.endpoints:
        lines.extend([
            "## Retired Endpoints",
            "",
            "| Endpoint | Status | Sunset | Locations |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ep in inv.endpoints:
            locs = ep["locations"]
            loc_count = len(locs) if isinstance(locs, list) else 0
            lines.append(f"| `{ep['endpoint']}` | `{ep['status']}` | {ep['sunset_date']} | {loc_count} |")
        lines.append("")
    if inv.mcp_servers:
        lines.extend([
            "## MCP Servers",
            "",
            "| Server | Transport | Launcher | Pinned | Config |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for srv in inv.mcp_servers:
            pin_txt = "-" if srv.pinned is None else ("yes" if srv.pinned else "no")
            lines.append(f"| `{srv.name}` | `{srv.transport}` | `{srv.launcher}` | {pin_txt} | `{srv.source_file}` |")
        lines.append("")
    if inv.agent_skills:
        lines.append("## Agent Skills & Instruction Files")
        lines.append("")
        for sk in inv.agent_skills:
            lines.append(f"- `{sk}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
