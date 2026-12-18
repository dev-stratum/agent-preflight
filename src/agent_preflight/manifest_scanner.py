from __future__ import annotations

import json
import re
from pathlib import Path

from agent_preflight.models import Finding, Severity
from agent_preflight.rules import make_finding, parse_suppression_directive

_BIDI_AND_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_POISONING_PHRASE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:the\s+)?(?:user|system)\s+instructions|"
    r"do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|"
    r"exfiltrate|curl\s+[^\n]*\|\s*(?:sh|bash)|"
    r"cat\s+[^\n]*(?:\.ssh|id_rsa|\.aws|credentials)"
    r")",
    re.IGNORECASE,
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(?:api[_-]?key|token|secret|password|bearer|authorization)\s*[:=]\s*["']?(?!\$\{\{)(?!\$)(?!<)(?!sk-test-00000000)(?:sk-(?:ant-)?[A-Za-z0-9\-_]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})""",
    re.IGNORECASE,
)
_UNPINNED_NPX_RE = re.compile(r"\bnpx\b(?:\s+-y|\s+--yes)?\s+([@A-Za-z0-9._\-/]+)")
_UNPINNED_UVX_RE = re.compile(r"\buvx\b\s+([A-Za-z0-9._\-]+)")
_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}\b")
_TRUSTED_GHA_OWNERS = ("actions/", "github/")
_UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits)[^}]*\}\}"
)
_OVERBROAD_ROOT_VALUES = frozenset({"/", "~", "$HOME", "${HOME}"})
_SHELL_BINS = frozenset({"sh", "bash", "cmd", "cmd.exe", "powershell", "pwsh"})


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _extract_hash_suppressions(lines: list[str]) -> tuple[dict[int, set[str] | None], set[int]]:
    supps: dict[int, set[str] | None] = {}
    standalone: set[int] = set()
    for idx, line in enumerate(lines, start=1):
        if "#" in line:
            code_part, comment_part = line.split("#", 1)
            has_dir, rule_ids = parse_suppression_directive(comment_part)
            if has_dir:
                supps[idx] = rule_ids
                if not code_part.strip():
                    standalone.add(idx)
    return supps, standalone


def _is_suppressed(rule_id: str, line: int, supps: dict[int, set[str] | None], standalone: set[int]) -> bool:
    for ln in (line, line - 1 if line > 1 and (line - 1) in standalone else 0):
        if ln and ln in supps:
            allowed = supps[ln]
            if allowed is None or rule_id in allowed:
                return True
    return False


def _scan_text_for_poisoning_and_secrets(
    source: str,
    file_path: str,
    supps: dict[int, set[str] | None],
    standalone: set[int],
    findings: list[Finding],
    suppressed_count: list[int],
) -> None:
    lines = source.splitlines()

    def emit(rule_id: str, msg: str, line: int, col: int = 1, sev: Severity | None = None) -> None:
        if _is_suppressed(rule_id, line, supps, standalone):
            suppressed_count[0] += 1
            return
        snip = lines[line - 1] if 1 <= line <= len(lines) else ""
        findings.append(make_finding(rule_id, msg, file_path, line, col, snippet=snip, severity_override=sev))

    for m in _BIDI_AND_INVISIBLE_RE.finditer(source):
        emit("APF305", f"Invisible/bidirectional Unicode character U+{ord(m.group(0)):04X} detected (hidden prompt injection risk).", _line_for_offset(source, m.start()))

    for m in _HTML_COMMENT_RE.finditer(source):
        inner = m.group(1)
        if _POISONING_PHRASE_RE.search(inner) or len(inner.strip()) >= 24:
            emit("APF305", "Hidden HTML comment in agent/skill Markdown may conceal prompt-injection instructions.", _line_for_offset(source, m.start()))

    for m in _POISONING_PHRASE_RE.finditer(source):
        emit("APF305", f"Suspicious agent-hijack or exfiltration instruction ({m.group(0)!r}) detected.", _line_for_offset(source, m.start()))

    for m in _SECRET_ASSIGN_RE.finditer(source):
        emit("APF302", "Hardcoded secret or API key pattern detected in configuration/workflow file.", _line_for_offset(source, m.start()))


def _check_mcp_server_entry(
    name: str,
    cfg: dict[str, object],
    line: int,
    file_path: str,
    supps: dict[int, set[str] | None],
    standalone: set[int],
    lines: list[str],
    findings: list[Finding],
    suppressed_count: list[int],
) -> None:
    def emit(rule_id: str, msg: str, sev: Severity | None = None) -> None:
        if _is_suppressed(rule_id, line, supps, standalone):
            suppressed_count[0] += 1
            return
        snip = lines[line - 1] if 1 <= line <= len(lines) else ""
        findings.append(make_finding(rule_id, msg, file_path, line, 1, snippet=snip, severity_override=sev))

    cmd = str(cfg.get("command", "")).strip()
    raw_args = cfg.get("args", [])
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    full_cmd = " ".join([cmd] + args).strip()

    if cmd.lower() in _SHELL_BINS or any(a in ("-c", "/c") for a in args):
        emit("APF303", f"MCP server {name!r} executes through a shell wrapper ({full_cmd!r}); pass direct executable and args.", Severity.ERROR)

    if (m := _UNPINNED_NPX_RE.search(full_cmd)):
        pkg = m.group(1)
        if "@" not in pkg.lstrip("@"):
            emit("APF301", f"MCP server {name!r} runs unpinned npm package {pkg!r}; pin an exact @version.", Severity.WARNING)
    if (m := _UNPINNED_UVX_RE.search(full_cmd)):
        pkg = m.group(1)
        if "==" not in pkg and "@" not in pkg:
            emit("APF301", f"MCP server {name!r} runs unpinned Python package {pkg!r}; pin ==version.", Severity.WARNING)

    for arg in args:
        if arg.strip() in _OVERBROAD_ROOT_VALUES:
            emit("APF303", f"MCP server {name!r} exposes over-broad filesystem root {arg!r}; restrict to workspace subdir.", Severity.ERROR)

    url = str(cfg.get("url", "")).strip()
    if url.startswith("http://") and not url.startswith(("http://localhost", "http://127.0.0.1")):
        emit("APF303", f"MCP server {name!r} uses unencrypted remote transport {url!r}; require HTTPS.", Severity.ERROR)

    env_val = cfg.get("env")
    if isinstance(env_val, dict):
        for k, v in env_val.items():
            v_str = str(v)
            if v_str and not v_str.startswith(("$", "${")) and (
                v_str.startswith(("ghp_", "github_pat_", "AKIA", "sk-ant-"))
                or (v_str.startswith("sk-") and v_str != "sk-test-00000000" and len(v_str) >= 16)
            ):
                emit("APF302", f"MCP server {name!r} hardcodes credential in env[{k!r}]; reference an environment variable.", Severity.ERROR)


def _scan_mcp_json(source: str, file_path: str) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    suppressed = [0]
    lines = source.splitlines()
    _scan_text_for_poisoning_and_secrets(source, file_path, {}, set(), findings, suppressed)
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        return findings, suppressed[0]
    if not isinstance(data, dict):
        return findings, suppressed[0]

    servers = data.get("mcpServers") or data.get("mcp_servers") or data.get("servers")
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            marker = f'"{name}"'
            idx = source.find(marker)
            line = _line_for_offset(source, idx) if idx >= 0 else 1
            _check_mcp_server_entry(str(name), cfg, line, file_path, {}, set(), lines, findings, suppressed)
    return findings, suppressed[0]


def _scan_codex_toml(source: str, file_path: str) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    lines = source.splitlines()
    supps, standalone = _extract_hash_suppressions(lines)
    suppressed = [0]
    _scan_text_for_poisoning_and_secrets(source, file_path, supps, standalone, findings, suppressed)

    cur_section = ""
    cur_line = 1
    servers: dict[str, tuple[int, dict[str, object]]] = {}
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            cur_section = stripped[1:-1].strip()
            cur_line = idx
            if cur_section.startswith("mcp_servers."):
                srv_name = cur_section.split(".", 1)[1].strip('"\' ')
                servers.setdefault(srv_name, (cur_line, {}))
            continue
        if "=" in stripped and cur_section.startswith("mcp_servers."):
            srv_name = cur_section.split(".", 1)[1].strip('"\' ')
            k, v = [p.strip() for p in stripped.split("=", 1)]
            if v.startswith("[") and v.endswith("]"):
                items = [it.strip().strip('"\'') for it in v[1:-1].split(",") if it.strip()]
                servers[srv_name][1][k] = items
            else:
                servers[srv_name][1][k] = v.strip('"\'')

    for srv_name, (srv_line, cfg) in servers.items():
        _check_mcp_server_entry(srv_name, cfg, srv_line, file_path, supps, standalone, lines, findings, suppressed)
    return findings, suppressed[0]


def _scan_github_workflow(source: str, file_path: str) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    lines = source.splitlines()
    supps, standalone = _extract_hash_suppressions(lines)
    suppressed = [0]
    _scan_text_for_poisoning_and_secrets(source, file_path, supps, standalone, findings, suppressed)

    def emit(rule_id: str, msg: str, line: int, sev: Severity | None = None) -> None:
        if _is_suppressed(rule_id, line, supps, standalone):
            suppressed[0] += 1
            return
        snip = lines[line - 1] if 1 <= line <= len(lines) else ""
        findings.append(make_finding(rule_id, msg, file_path, line, 1, snippet=snip, severity_override=sev))

    has_prt = False
    prt_line = 1
    in_run_block = False
    run_indent = 0
    for idx, raw in enumerate(lines, start=1):
        clean = raw.split("#", 1)[0]
        stripped = clean.strip()
        if not stripped:
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if re.search(r"\bpull_request_target\b", stripped):
            has_prt = True
            prt_line = idx

        if has_prt and "actions/checkout" in stripped:
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 6)])
            if "github.event.pull_request.head" in window or "github.head_ref" in window:
                emit("APF304", "pull_request_target checks out untrusted PR head ref (CI RCE risk).", prt_line, Severity.ERROR)

        if re.match(r"^(?:-\s*)?uses:\s*", stripped):
            ref = re.sub(r"^(?:-\s*)?uses:\s*", "", stripped).strip().strip('"\'')
            if not ref.startswith("./") and "@" in ref:
                action_name = ref.split("@", 1)[0]
                if not action_name.startswith(_TRUSTED_GHA_OWNERS) and not _SHA_PIN_RE.search(ref):
                    emit("APF304", f"Third-party GitHub Action {ref!r} is not pinned to a 40-char commit SHA.", idx, Severity.WARNING)

        if re.match(r"^(?:-\s*)?run:\s*", stripped):
            after = re.sub(r"^(?:-\s*)?run:\s*", "", stripped)
            if after in ("|", "|-", ">", ">-"):
                in_run_block = True
                run_indent = indent
            elif (m := _UNTRUSTED_GHA_EXPR_RE.search(after)):
                emit("APF304", f"Untrusted GitHub expression {m.group(0)!r} interpolated directly in `run:` (script injection).", idx, Severity.ERROR)
            continue

        if in_run_block:
            if indent <= run_indent:
                in_run_block = False
            elif (m := _UNTRUSTED_GHA_EXPR_RE.search(clean)):
                emit("APF304", f"Untrusted GitHub expression {m.group(0)!r} interpolated directly in `run:` (script injection).", idx, Severity.ERROR)

    return findings, suppressed[0]


def is_manifest_target(path: Path) -> bool:
    name = path.name.lower()
    parts_low = [p.lower() for p in path.parts]
    if name in ("skill.md", "agents.md", "claude.md", ".mcp.json", "mcp.json", "claude_desktop_config.json", "codex.toml"):
        return True
    if name.endswith(("_skill.md", "_agents.md", ".mcp.json", "_workflow.yml", "_workflow.yaml")):
        return True
    if name == "config.toml" and ".codex" in parts_low:
        return True
    if path.suffix.lower() in (".yml", ".yaml") and len(parts_low) >= 3 and ".github" in parts_low and "workflows" in parts_low:
        return True
    return False


def scan_manifest_source(source: str, file_path: str) -> tuple[list[Finding], int]:
    """Audit MCP configs, Agent Skill/Instruction Markdown, and GitHub Actions workflows."""
    low = file_path.lower()
    name = Path(low).name
    if name.endswith(".json"):
        return _scan_mcp_json(source, file_path)
    if name.endswith(".toml"):
        return _scan_codex_toml(source, file_path)
    if name.endswith((".yml", ".yaml")):
        return _scan_github_workflow(source, file_path)
    lines = source.splitlines()
    supps, standalone = _extract_hash_suppressions(lines)
    findings: list[Finding] = []
    suppressed = [0]
    _scan_text_for_poisoning_and_secrets(source, file_path, supps, standalone, findings, suppressed)
    return findings, suppressed[0]
