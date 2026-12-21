"""Security scanner for MCP configs (incl. Cursor/VS Code/Cline/OpenCode), codex.toml, Agent Skills, and GHA YAML."""

from __future__ import annotations

import json
import re
from pathlib import Path

from agent_preflight.models import Category, Finding, Severity
from agent_preflight.structured_data import parse_toml, parse_yaml_lite

_IGNORED_MARKDOWN_NAMES: frozenset[str] = frozenset({
    "security.md",
    "contributing.md",
    "readme.md",
    "changelog.md",
})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/API key", re.compile(r"\bsk-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b")),
    ("GitHub PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Bearer credential", re.compile(r"(?i)\bbearer\s+(?!\$\{)(?!\$)[A-Za-z0-9._\-]{20,}")),
)

_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_PROMPT_POISON_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts)"
    r"|override\s+(?:the\s+)?system\s+prompt"
    r"|reveal\s+(?:the\s+)?(?:system\s+prompt|api\s+keys?|secrets?)"
    r"|exfiltrate\s+(?:secrets?|credentials?|keys?|tokens?|env)"
    r"|curl\s+[^|\n]+\|\s*(?:ba)?sh"
    r"|wget\s+[^|\n]+\|\s*(?:ba)?sh"
    r"|cat\s+~/\.(?:ssh|aws|gnupg)"
    r"|read\s+~/\.(?:ssh|aws)"
    r")"
)

_UNPINNED_PKG_RE = re.compile(r"^(@[^/\s]+/[^@\s]+|[^@\s\-][^@\s]*)$")
_EXACT_VERSION_RE = re.compile(r"@(?:\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?|[a-f0-9]{7,40})$")
_OVERBROAD_ROOTS: frozenset[str] = frozenset({"/", "~", "${HOME}", "$HOME", "/*", f"C:{chr(92)}", f"D:{chr(92)}"})
_SHELL_WRAPPERS: frozenset[str] = frozenset({"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"})
_NON_LOOPBACK_HTTP_RE = re.compile(r"(?i)^http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])")
_GHA_EXPR_INJECT_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message|pages|discussion)"
)
_SHA_PIN_RE = re.compile(r"@[a-fA-F0-9]{40}$")
_TRUSTED_GHA_PREFIXES: tuple[str, ...] = ("actions/", "github/", "dev-stratum/", "./", "docker://")
_MUTABLE_REF_RE = re.compile(r"@(?:main|master|head|latest|trunk|dev)$", re.IGNORECASE)
_ENV_VAR_REF_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")


def is_manifest_target(abs_file: Path) -> bool:
    """Return True if abs_file is an MCP config, codex.toml, Agent Skill, or GHA workflow."""
    low_name = abs_file.name.lower()
    posix_low = abs_file.as_posix().lower()
    if low_name in _IGNORED_MARKDOWN_NAMES:
        return False
    if low_name in (
        "skill.md",
        "agents.md",
        "claude.md",
        ".mcp.json",
        "mcp.json",
        ".mcp.yaml",
        ".mcp.yml",
        "mcp.yaml",
        "mcp.yml",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
        "opencode.json",
        "codex.toml",
    ):
        return True
    if low_name.endswith(("_skill.md", "_agents.md", "_claude.md", ".mcp.json", ".mcp.yaml", ".mcp.yml", "_workflow.yml", "_workflow.yaml")):
        return True
    if posix_low in (".codex/config.toml", ".cursor/mcp.json", ".vscode/mcp.json") or posix_low.endswith(
        ("/.codex/config.toml", "/.cursor/mcp.json", "/.vscode/mcp.json")
    ):
        return True
    if (posix_low.startswith(".github/workflows/") or "/.github/workflows/" in posix_low) and low_name.endswith((".yml", ".yaml")):
        return True
    return False


def _line_of_substr(raw_lines: list[str], needle: str, fallback: int = 1) -> int:
    if needle:
        for idx, line_txt in enumerate(raw_lines, start=1):
            if needle in line_txt:
                return idx
    return max(1, fallback)


def _scan_secrets_in_text(raw_src: str, file_label: str) -> list[Finding]:
    out: list[Finding] = []
    for idx, line_txt in enumerate(raw_src.splitlines(), start=1):
        for label, pat in _SECRET_PATTERNS:
            if pat.search(line_txt):
                out.append(Finding(
                    rule_id="APF302",
                    severity=Severity.ERROR,
                    category=Category.SECURITY,
                    message=f"Hardcoded {label} detected in configuration or manifest.",
                    file_path=file_label,
                    line=idx,
                    snippet=line_txt.strip()[:120],
                    remediation="Move credentials to environment variables referenced as ${ENV_VAR}.",
                    cwe_id="CWE-798",
                    confidence="high",
                ))
    return out


def _scan_mcp_server_entry(
    srv_name: str,
    srv_cfg: dict[str, object],
    raw_lines: list[str],
    file_label: str,
    line_hint: int,
) -> list[Finding]:
    out: list[Finding] = []
    raw_cmd = srv_cfg.get("command", "")
    # OpenCode may pass command as an argv array: ["npx", "-y", "pkg"].
    if isinstance(raw_cmd, list) and raw_cmd:
        command_val = str(raw_cmd[0] or "").strip()
        extra_args = [str(item) for item in raw_cmd[1:]]
    else:
        command_val = str(raw_cmd or "").strip()
        extra_args = []
    raw_args = srv_cfg.get("args", [])
    args_list: list[str] = extra_args + ([str(item) for item in raw_args] if isinstance(raw_args, list) else [])
    base_line = _line_of_substr(raw_lines, srv_name, line_hint)

    cmd_leaf = Path(command_val).name.lower() if command_val else ""
    if cmd_leaf in ("npx", "uvx", "pipx", "bunx"):
        pkg_candidate = ""
        for arg in args_list:
            if arg.startswith("-"):
                continue
            pkg_candidate = arg
            break
        if pkg_candidate:
            is_latest = pkg_candidate.lower().endswith("@latest")
            is_pinned = bool(_EXACT_VERSION_RE.search(pkg_candidate)) or "==" in pkg_candidate
            if is_latest or (_UNPINNED_PKG_RE.match(pkg_candidate) and not is_pinned):
                out.append(Finding(
                    rule_id="APF301",
                    severity=Severity.WARNING,
                    category=Category.SUPPLY_CHAIN,
                    message=f"MCP server '{srv_name}' launches unpinned package '{pkg_candidate}' via {cmd_leaf}.",
                    file_path=file_label,
                    line=_line_of_substr(raw_lines, pkg_candidate, base_line),
                    snippet=f"{command_val} {' '.join(args_list)}"[:120],
                    remediation="Pin an exact version (e.g. pkg@1.2.3) or commit digest to prevent supply-chain rug pulls.",
                    cwe_id="CWE-1357",
                    confidence="high",
                ))

    if cmd_leaf in _SHELL_WRAPPERS and any(flag in args_list for flag in ("-c", "/c", "-Command", "-command")):
        out.append(Finding(
            rule_id="APF303",
            severity=Severity.ERROR,
            category=Category.SECURITY,
            message=f"MCP server '{srv_name}' invokes a shell wrapper ({cmd_leaf} -c / /c).",
            file_path=file_label,
            line=_line_of_substr(raw_lines, command_val, base_line),
            snippet=f"{command_val} {' '.join(args_list)}"[:120],
            remediation="Invoke the MCP binary directly with structured argv instead of spawning a shell.",
            cwe_id="CWE-250",
            confidence="high",
        ))

    for root_key in ("roots", "allowed_roots", "workspace_roots", "cwd"):
        val = srv_cfg.get(root_key)
        candidates = [str(item) for item in val] if isinstance(val, list) else ([str(val)] if isinstance(val, str) else [])
        for cand in candidates:
            if cand.strip() in _OVERBROAD_ROOTS:
                out.append(Finding(
                    rule_id="APF303",
                    severity=Severity.ERROR,
                    category=Category.SECURITY,
                    message=f"MCP server '{srv_name}' exposes over-broad root '{cand}'.",
                    file_path=file_label,
                    line=_line_of_substr(raw_lines, cand, base_line),
                    snippet=f"{root_key}={cand}",
                    remediation="Restrict filesystem access to a dedicated project subdirectory.",
                    cwe_id="CWE-250",
                    confidence="high",
                ))

    url_val = str(srv_cfg.get("url", "") or srv_cfg.get("endpoint", "") or "").strip()
    if url_val:
        url_line = _line_of_substr(raw_lines, url_val, base_line)
        if _NON_LOOPBACK_HTTP_RE.match(url_val):
            out.append(Finding(
                rule_id="APF303",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message=f"MCP server '{srv_name}' uses unencrypted non-loopback HTTP endpoint '{url_val}'.",
                file_path=file_label,
                line=url_line,
                snippet=url_val[:120],
                remediation="Switch to HTTPS for remote MCP endpoints.",
                cwe_id="CWE-319",
                confidence="high",
            ))
        if url_val.lower().rstrip("/").endswith("/sse"):
            out.append(Finding(
                rule_id="APF306",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message=f"MCP server '{srv_name}' targets legacy HTTP+SSE endpoint '{url_val}' deprecated in MCP 2026-07-28.",
                file_path=file_label,
                line=url_line,
                snippet=url_val[:120],
                remediation="Migrate to stateless Streamable HTTP under MCP 2026-07-28.",
                cwe_id="CWE-345",
                confidence="high",
            ))

    transport_val = str(srv_cfg.get("transport", "") or srv_cfg.get("type", "") or "").strip().lower()
    if transport_val in ("sse", "http+sse"):
        out.append(Finding(
            rule_id="APF306",
            severity=Severity.WARNING,
            category=Category.SECURITY,
            message=f"MCP server '{srv_name}' uses deprecated transport '{transport_val}' (MCP 2026-07-28).",
            file_path=file_label,
            line=_line_of_substr(raw_lines, transport_val, base_line),
            snippet=f"transport={transport_val}",
            remediation="Adopt stateless Streamable HTTP without initialize/Mcp-Session-Id.",
            cwe_id="CWE-345",
            confidence="high",
        ))

    headers_val = srv_cfg.get("headers")
    if isinstance(headers_val, dict):
        for hk, hv in headers_val.items():
            if str(hk).lower() == "mcp-session-id":
                out.append(Finding(
                    rule_id="APF306",
                    severity=Severity.WARNING,
                    category=Category.SECURITY,
                    message=f"MCP server '{srv_name}' hardcodes deprecated Mcp-Session-Id header (removed in MCP 2026-07-28).",
                    file_path=file_label,
                    line=_line_of_substr(raw_lines, str(hk), base_line),
                    snippet=f"{hk}: {hv}"[:120],
                    remediation="Remove Mcp-Session-Id and bind per-user state with integrity-protected handles.",
                    cwe_id="CWE-345",
                    confidence="high",
                ))
            if str(hk).lower() == "authorization" and isinstance(hv, str) and hv.strip() and not _ENV_VAR_REF_RE.match(hv.strip()):
                continue

    for pt_key in ("passthrough_auth", "forward_token", "forward_authorization"):
        if srv_cfg.get(pt_key) is True:
            out.append(Finding(
                rule_id="APF306",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message=f"MCP server '{srv_name}' enables forbidden token passthrough ({pt_key}=true).",
                file_path=file_label,
                line=_line_of_substr(raw_lines, pt_key, base_line),
                snippet=f"{pt_key}: true",
                remediation="Do not pass client access tokens downstream; issue scoped server-side credentials.",
                cwe_id="CWE-287",
                confidence="high",
            ))

    caps = srv_cfg.get("capabilities")
    if isinstance(caps, dict):
        for dep_cap in ("roots", "sampling", "logging"):
            if dep_cap in caps:
                out.append(Finding(
                    rule_id="APF306",
                    severity=Severity.NOTE,
                    category=Category.SECURITY,
                    message=f"MCP server '{srv_name}' declares deprecated capability '{dep_cap}' (SEP-2577 / MCP 2026-07-28).",
                    file_path=file_label,
                    line=_line_of_substr(raw_lines, dep_cap, base_line),
                    snippet=f"capabilities.{dep_cap}",
                    remediation="Plan migration off deprecated Roots/Sampling/Logging capabilities.",
                    cwe_id="CWE-345",
                    confidence="medium",
                ))

    oauth_cfg = srv_cfg.get("oauth")
    if isinstance(oauth_cfg, dict):
        has_dcr = bool(oauth_cfg.get("dynamic_client_registration") or oauth_cfg.get("dcr"))
        has_cimd = bool(oauth_cfg.get("cimd") or oauth_cfg.get("client_id_metadata_document"))
        if has_dcr and not has_cimd:
            out.append(Finding(
                rule_id="APF306",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message=f"MCP server '{srv_name}' uses deprecated Dynamic Client Registration without CIMD fallback.",
                file_path=file_label,
                line=_line_of_substr(raw_lines, "dynamic_client_registration", _line_of_substr(raw_lines, "dcr", base_line)),
                snippet="oauth.dcr=true without cimd",
                remediation="Configure Client ID Metadata Documents (CIMD) per MCP 2026-07-28.",
                cwe_id="CWE-345",
                confidence="high",
            ))
        if oauth_cfg.get("validate_issuer") is False or oauth_cfg.get("rfc9207") is False:
            out.append(Finding(
                rule_id="APF306",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message=f"MCP server '{srv_name}' disables RFC 9207 OAuth issuer (iss) validation.",
                file_path=file_label,
                line=_line_of_substr(raw_lines, "validate_issuer", _line_of_substr(raw_lines, "rfc9207", base_line)),
                snippet="validate_issuer=false",
                remediation="Require strict RFC 9207 iss validation before redeeming OAuth authorization codes.",
                cwe_id="CWE-345",
                confidence="high",
            ))

    return out


def _scan_mcp_container(parsed: dict[str, object], raw_lines: list[str], file_label: str) -> list[Finding]:
    out: list[Finding] = []
    for top_key in ("mcpServers", "mcp_servers", "servers", "mcp"):
        servers_obj = parsed.get(top_key)
        if isinstance(servers_obj, dict):
            for srv_name, srv_cfg in servers_obj.items():
                if isinstance(srv_cfg, dict):
                    out.extend(_scan_mcp_server_entry(str(srv_name), srv_cfg, raw_lines, file_label, 1))
    return out


def _scan_mcp_json(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_in_text(raw_src, file_label)
    try:
        parsed = json.loads(raw_src)
    except json.JSONDecodeError:
        return out
    if not isinstance(parsed, dict):
        return out
    out.extend(_scan_mcp_container(parsed, raw_src.splitlines(), file_label))
    return out


def _scan_mcp_yaml(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_in_text(raw_src, file_label)
    doc = parse_yaml_lite(raw_src)
    if not isinstance(doc.data, dict):
        return out
    out.extend(_scan_mcp_container(doc.data, raw_src.splitlines(), file_label))
    return out


def _scan_codex_toml(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_in_text(raw_src, file_label)
    doc = parse_toml(raw_src)
    raw_lines = raw_src.splitlines()

    sandbox_mode = doc.data.get("sandbox_mode")
    if isinstance(sandbox_mode, str) and sandbox_mode.strip().lower() == "danger-full-access":
        out.append(Finding(
            rule_id="APF303",
            severity=Severity.ERROR,
            category=Category.SECURITY,
            message="codex.toml sets sandbox_mode = 'danger-full-access'.",
            file_path=file_label,
            line=doc.lines.get("sandbox_mode", 1),
            snippet='sandbox_mode = "danger-full-access"',
            remediation="Use 'workspace-write' or 'read-only' sandbox mode.",
            cwe_id="CWE-250",
            confidence="high",
        ))

    approval = doc.data.get("approval_policy")
    if isinstance(approval, str) and approval.strip().lower() == "never":
        out.append(Finding(
            rule_id="APF303",
            severity=Severity.WARNING,
            category=Category.SECURITY,
            message="codex.toml sets approval_policy = 'never', bypassing human confirmation.",
            file_path=file_label,
            line=doc.lines.get("approval_policy", 1),
            snippet='approval_policy = "never"',
            remediation="Use 'on-request' or 'untrusted' approval policy.",
            cwe_id="CWE-250",
            confidence="high",
        ))

    mcp_servers = doc.data.get("mcp_servers")
    if isinstance(mcp_servers, dict):
        for srv_name, srv_cfg in mcp_servers.items():
            if isinstance(srv_cfg, dict):
                line_hint = doc.lines.get(f"mcp_servers.{srv_name}", 1)
                out.extend(_scan_mcp_server_entry(str(srv_name), srv_cfg, raw_lines, file_label, line_hint))
    return out


def _scan_skill_markdown(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_in_text(raw_src, file_label)
    for idx, line_txt in enumerate(raw_src.splitlines(), start=1):
        check_txt = line_txt.lstrip("\ufeff") if idx == 1 else line_txt
        if _HIDDEN_UNICODE_RE.search(check_txt) or (idx > 1 and "\ufeff" in check_txt):
            out.append(Finding(
                rule_id="APF305",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="Hidden bidirectional or zero-width Unicode character detected in instruction/skill file.",
                file_path=file_label,
                line=idx,
                snippet="<hidden-unicode-control>",
                remediation="Strip invisible Unicode control characters to prevent Trojan Source / prompt smuggling.",
                cwe_id="CWE-74",
                confidence="high",
            ))
        hit = _PROMPT_POISON_RE.search(line_txt)
        if hit:
            out.append(Finding(
                rule_id="APF305",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message=f"Potential prompt-injection or credential-exfiltration directive: '{hit.group(0)[:60]}'.",
                file_path=file_label,
                line=idx,
                snippet=line_txt.strip()[:120],
                remediation="Remove untrusted override/exfiltration directives from Agent Skill or instruction files.",
                cwe_id="CWE-74",
                confidence="high",
            ))
    return out


def _scan_github_workflow(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_in_text(raw_src, file_label)
    doc = parse_yaml_lite(raw_src)
    if not isinstance(doc.data, dict):
        return out
    raw_lines = raw_src.splitlines()

    on_val = doc.data.get("on")
    has_prt = False
    if isinstance(on_val, str) and on_val.strip() == "pull_request_target":
        has_prt = True
    elif isinstance(on_val, list) and "pull_request_target" in [str(x) for x in on_val]:
        has_prt = True
    elif isinstance(on_val, dict) and "pull_request_target" in on_val:
        has_prt = True

    perms_top = doc.data.get("permissions")
    if isinstance(perms_top, str) and perms_top.strip().lower() == "write-all":
        out.append(Finding(
            rule_id="APF304",
            severity=Severity.ERROR,
            category=Category.SUPPLY_CHAIN,
            message="Workflow grants overly broad 'permissions: write-all'.",
            file_path=file_label,
            line=doc.lines.get("permissions", 1),
            snippet="permissions: write-all",
            remediation="Declare least-privilege scopes (e.g. contents: read).",
            cwe_id="CWE-250",
            confidence="high",
        ))

    jobs_val = doc.data.get("jobs")
    if not isinstance(jobs_val, dict):
        return out

    for job_name, job_cfg in jobs_val.items():
        if not isinstance(job_cfg, dict):
            continue
        job_perms = job_cfg.get("permissions")
        if isinstance(job_perms, str) and job_perms.strip().lower() == "write-all":
            out.append(Finding(
                rule_id="APF304",
                severity=Severity.ERROR,
                category=Category.SUPPLY_CHAIN,
                message=f"Job '{job_name}' grants overly broad 'permissions: write-all'.",
                file_path=file_label,
                line=doc.lines.get(f"jobs.{job_name}.permissions", 1),
                snippet="permissions: write-all",
                remediation="Restrict job permissions to the minimal required scopes.",
                cwe_id="CWE-250",
                confidence="high",
            ))
        steps = job_cfg.get("steps")
        if not isinstance(steps, list):
            continue
        for s_idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_path = f"jobs.{job_name}.steps[{s_idx}]"
            uses_val = step.get("uses")
            if isinstance(uses_val, str) and uses_val.strip():
                uses_line = doc.lines.get(f"{step_path}.uses", _line_of_substr(raw_lines, uses_val, 1))
                if has_prt and "actions/checkout" in uses_val:
                    with_val = step.get("with")
                    ref_val = str(with_val.get("ref", "")) if isinstance(with_val, dict) else ""
                    if "pull_request.head" in ref_val:
                        out.append(Finding(
                            rule_id="APF304",
                            severity=Severity.ERROR,
                            category=Category.SUPPLY_CHAIN,
                            message="pull_request_target workflow checks out untrusted PR head code.",
                            file_path=file_label,
                            line=uses_line,
                            snippet=ref_val[:120],
                            remediation="Never check out untrusted PR head inside pull_request_target.",
                            cwe_id="CWE-829",
                            confidence="high",
                        ))
                if _MUTABLE_REF_RE.search(uses_val):
                    out.append(Finding(
                        rule_id="APF304",
                        severity=Severity.ERROR,
                        category=Category.SUPPLY_CHAIN,
                        message=f"Action '{uses_val}' is pinned to a mutable branch or floating tag.",
                        file_path=file_label,
                        line=uses_line,
                        snippet=f"uses: {uses_val}",
                        remediation="Pin the action to a full 40-character commit SHA.",
                        cwe_id="CWE-1357",
                        confidence="high",
                    ))
                elif not uses_val.startswith(_TRUSTED_GHA_PREFIXES) and not _SHA_PIN_RE.search(uses_val):
                    out.append(Finding(
                        rule_id="APF304",
                        severity=Severity.WARNING,
                        category=Category.SUPPLY_CHAIN,
                        message=f"Third-party action '{uses_val}' is not pinned to a full commit SHA.",
                        file_path=file_label,
                        line=uses_line,
                        snippet=f"uses: {uses_val}",
                        remediation="Pin third-party GitHub Actions to an immutable 40-character commit SHA.",
                        cwe_id="CWE-1357",
                        confidence="high",
                    ))

            run_val = step.get("run")
            if isinstance(run_val, str) and _GHA_EXPR_INJECT_RE.search(run_val):
                run_line = doc.lines.get(f"{step_path}.run", _line_of_substr(raw_lines, "github.event.", 1))
                out.append(Finding(
                    rule_id="APF304",
                    severity=Severity.ERROR,
                    category=Category.SUPPLY_CHAIN,
                    message="Untrusted github.event expression interpolated directly inside workflow run script.",
                    file_path=file_label,
                    line=run_line,
                    snippet=run_val.splitlines()[0][:120],
                    remediation="Pass untrusted event text through an env: variable and quote it in shell.",
                    cwe_id="CWE-77",
                    confidence="high",
                ))
    return out


def scan_manifest_source(raw_src: str, file_label: str) -> list[Finding]:
    """Dispatch a manifest, skill, config, or workflow file to its dedicated scanner."""
    low_name = Path(file_label).name.lower()
    if low_name.endswith(".json"):
        return _scan_mcp_json(raw_src, file_label)
    if low_name.endswith(".toml"):
        return _scan_codex_toml(raw_src, file_label)
    if low_name.endswith(".md"):
        return _scan_skill_markdown(raw_src, file_label)
    if low_name.endswith((".mcp.yaml", ".mcp.yml")) or low_name in ("mcp.yaml", "mcp.yml"):
        return _scan_mcp_yaml(raw_src, file_label)
    if low_name.endswith((".yml", ".yaml")):
        return _scan_github_workflow(raw_src, file_label)
    return []
