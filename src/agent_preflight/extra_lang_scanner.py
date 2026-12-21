"""Security and migration scanner for Shell/Bash, Dockerfile, Java, and C#."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from agent_preflight.models import Category, Finding, Severity
from agent_preflight.rules import has_unicode_tag_smuggling, match_retired_model

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/API key", re.compile(r"\bsk-(?!test-00000000\b)(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b")),
    ("GitHub PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)
_PIPE_TO_SHELL_RE = re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]+\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")
_SHELL_EVAL_VAR_RE = re.compile(r'(?i)\beval\s+["\']?\$(?:\{?[A-Za-z_][A-Za-z0-9_]*\}?|\()')
_SHELL_UNPINNED_RE = re.compile(r"\b(npx|uvx|pipx|bunx)\s+(?:-y\s+)?([@A-Za-z0-9_./-]+)")
_SHELL_EXFIL_SSH_RE = re.compile(r"(?i)(?:~/\.ssh|~/\.aws|id_rsa|/etc/shadow)")
_FAIL_OPEN_OPT_OUT_RE = re.compile(r"(?i)CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR\s*=\s*['\"]?(?:1|true)")
_DOCKER_FROM_LATEST_RE = re.compile(r"(?i)^\s*FROM\s+(?!scratch\b)([^\s:@]+)(?::latest)?(?:\s+AS\s+\S+)?\s*$")
_DOCKER_ENV_SECRET_RE = re.compile(r"(?i)^\s*ENV\s+(?:[A-Z0-9_]*(?:API_KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)\s*[=\s]\s*(?!\$)[^\s]{8,}")
_DOCKER_USER_ROOT_RE = re.compile(r"(?i)^\s*USER\s+(?:root|0)(?:\s|$)")
_MODEL_LITERAL_RE = re.compile(r"""(?:model|Model)\s*[:=]\s*["']([^"']+)["']|\.WithModel\(\s*["']([^"']+)["']""")
_JAVA_EXEC_RE = re.compile(r"\b(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(")
_CS_EXEC_RE = re.compile(r"\bProcess\.Start\s*\(")
_CS_HTTP_CLIENT_RE = re.compile(r"\bnew\s+HttpClient\s*\(\s*\)")
_JAVA_HTTP_RE = re.compile(r"\bHttpClient\.newHttpClient\s*\(\s*\)")


def is_extra_lang_target(abs_item: Path) -> bool:
    """Return True if abs_item is Shell/Bash, Dockerfile, Java, or C#."""
    low_name = abs_item.name.lower()
    ext = abs_item.suffix.lower()
    if ext in (".sh", ".bash", ".java", ".cs"):
        return True
    if low_name == "dockerfile" or low_name.endswith(".dockerfile") or low_name.startswith("dockerfile."):
        return True
    return False


def _scan_secrets_and_tags(raw_src: str, file_label: str) -> list[Finding]:
    out: list[Finding] = []
    for idx, line_txt in enumerate(raw_src.splitlines(), start=1):
        if has_unicode_tag_smuggling(line_txt):
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="Invisible Unicode Tag characters (U+E0000..U+E007F) detected.",
                file_path=file_label,
                line=idx,
                snippet="<unicode-tag-sequence>",
                remediation="Strip invisible Unicode Tag characters from source/scripts.",
                cwe_id="CWE-74",
                confidence="high",
                evidence="U+E0000..U+E007F code point",
            ))
        for label, pat in _SECRET_PATTERNS:
            if pat.search(line_txt):
                out.append(Finding(
                    rule_id="APF302",
                    severity=Severity.ERROR,
                    category=Category.SECURITY,
                    message=f"Hardcoded {label} detected.",
                    file_path=file_label,
                    line=idx,
                    snippet=line_txt.strip()[:120],
                    remediation="Inject credentials at runtime via environment variables or secret store.",
                    cwe_id="CWE-798",
                    confidence="high",
                ))
    return out


def _scan_shell(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_and_tags(raw_src, file_label)
    for idx, line_txt in enumerate(raw_src.splitlines(), start=1):
        stripped = line_txt.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _PIPE_TO_SHELL_RE.search(stripped):
            out.append(Finding(
                rule_id="APF308",
                severity=Severity.ERROR,
                category=Category.SUPPLY_CHAIN,
                message="Shell script pipes remote download directly into an interpreter.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Download, verify SHA-256 checksum, then execute explicitly.",
                cwe_id="CWE-829",
                confidence="high",
            ))
        if _FAIL_OPEN_OPT_OUT_RE.search(stripped):
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message="CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1 disables fail-closed safeguards.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Remove this opt-out so headless agent runs fail closed.",
                cwe_id="CWE-276",
                confidence="high",
            ))
        if _SHELL_EVAL_VAR_RE.search(stripped):
            out.append(Finding(
                rule_id="APF308",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="Dynamic shell eval on variable expansion risks command injection.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Replace eval with direct array execution.",
                cwe_id="CWE-78",
                confidence="high",
            ))
        if _SHELL_EXFIL_SSH_RE.search(stripped) and ("curl" in stripped.lower() or "wget" in stripped.lower() or "cat " in stripped.lower()):
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="Script accesses sensitive SSH/AWS/system credential paths.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Remove direct reads/transfers of host credential stores.",
                cwe_id="CWE-200",
                confidence="high",
            ))
        runner_hit = _SHELL_UNPINNED_RE.search(stripped)
        if runner_hit:
            pkg = runner_hit.group(2)
            if not re.search(r"@\d+\.\d+\.\d+", pkg) and "==" not in pkg and not pkg.startswith("-"):
                out.append(Finding(
                    rule_id="APF301",
                    severity=Severity.WARNING,
                    category=Category.SUPPLY_CHAIN,
                    message=f"Script invokes unpinned package '{pkg}' via {runner_hit.group(1)}.",
                    file_path=file_label,
                    line=idx,
                    snippet=stripped[:120],
                    remediation="Pin an exact version (e.g. pkg@1.2.3) before running in CI or Skills.",
                    cwe_id="CWE-1357",
                    confidence="high",
                ))
    return out


def _scan_dockerfile(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_secrets_and_tags(raw_src, file_label)
    for idx, line_txt in enumerate(raw_src.splitlines(), start=1):
        stripped = line_txt.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _DOCKER_FROM_LATEST_RE.match(stripped):
            out.append(Finding(
                rule_id="APF308",
                severity=Severity.WARNING,
                category=Category.SUPPLY_CHAIN,
                message="Dockerfile FROM uses unpinned base image or ':latest' tag.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Pin base image to an explicit version tag or @sha256 digest.",
                cwe_id="CWE-1357",
                confidence="high",
            ))
        if _DOCKER_ENV_SECRET_RE.match(stripped):
            out.append(Finding(
                rule_id="APF302",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="Dockerfile bakes credential literal into ENV layer.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Pass secrets at container runtime via --env or secret mounts.",
                cwe_id="CWE-798",
                confidence="high",
            ))
        if _FAIL_OPEN_OPT_OUT_RE.search(stripped):
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message="Dockerfile sets CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1, disabling fail-closed safeguards.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Remove this opt-out ENV setting.",
                cwe_id="CWE-276",
                confidence="high",
            ))
        if _DOCKER_USER_ROOT_RE.match(stripped):
            out.append(Finding(
                rule_id="APF308",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message="Dockerfile runs container explicitly as root user.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Switch to a dedicated non-root USER inside MCP/agent containers.",
                cwe_id="CWE-250",
                confidence="high",
            ))
        if _PIPE_TO_SHELL_RE.search(stripped):
            out.append(Finding(
                rule_id="APF308",
                severity=Severity.ERROR,
                category=Category.SUPPLY_CHAIN,
                message="Dockerfile RUN pipes remote script directly into a shell.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Verify download checksums before executing in RUN layers.",
                cwe_id="CWE-829",
                confidence="high",
            ))
    return out


def _scan_java_or_cs(
    raw_src: str,
    file_label: str,
    lang: str,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> list[Finding]:
    out = _scan_secrets_and_tags(raw_src, file_label)
    has_timeout_hint = "timeout" in raw_src.lower() or "connecttimeout" in raw_src.lower()
    for idx, line_txt in enumerate(raw_src.splitlines(), start=1):
        stripped = line_txt.strip()
        if stripped.startswith("//"):
            continue
        for m_hit in _MODEL_LITERAL_RE.finditer(line_txt):
            model_val = m_hit.group(1) or m_hit.group(2)
            if not model_val:
                continue
            ret = match_retired_model(model_val, extra_retirements=extra_retirements, reference_date=reference_date)
            if ret is not None:
                _k, sunset_iso, status, repl_info, sev, delta_days = ret
                timing = f"shut down on {sunset_iso}" if status == "shutdown" else f"retires in {delta_days}d ({sunset_iso})"
                out.append(Finding(
                    rule_id="APF001",
                    severity=sev,
                    category=Category.MIGRATION,
                    message=f"Model '{model_val}' {timing}; migrate to {repl_info}.",
                    file_path=file_label,
                    line=idx,
                    snippet=stripped[:120],
                    remediation=f"Replace '{model_val}' with {repl_info.split(' (', 1)[0]}.",
                    confidence="high",
                ))
        if lang == "java" and _JAVA_EXEC_RE.search(line_txt):
            out.append(Finding(
                rule_id="APF201",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message="Java OS process execution detected; verify arguments are strictly allowlisted.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Use ProcessBuilder with fixed argv and strict allowlist validation.",
                cwe_id="CWE-78",
                confidence="medium",
                uncertainty="Static line check; verify whether arguments come from untrusted input.",
            ))
        if lang == "cs" and _CS_EXEC_RE.search(line_txt):
            out.append(Finding(
                rule_id="APF201",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message="C# Process.Start detected; verify arguments and UseShellExecute = false.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Pass fixed ArgumentList entries with UseShellExecute = false.",
                cwe_id="CWE-78",
                confidence="medium",
                uncertainty="Static line check; verify whether arguments come from untrusted input.",
            ))
        if lang == "java" and _JAVA_HTTP_RE.search(line_txt) and not has_timeout_hint:
            out.append(Finding(
                rule_id="APF101",
                severity=Severity.WARNING,
                category=Category.RELIABILITY,
                message="Java HttpClient constructed without visible connectTimeout.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Use HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build().",
                cwe_id="CWE-400",
                confidence="medium",
            ))
        if lang == "cs" and _CS_HTTP_CLIENT_RE.search(line_txt) and not has_timeout_hint:
            out.append(Finding(
                rule_id="APF101",
                severity=Severity.WARNING,
                category=Category.RELIABILITY,
                message="C# HttpClient created without explicit Timeout configuration.",
                file_path=file_label,
                line=idx,
                snippet=stripped[:120],
                remediation="Set Timeout = TimeSpan.FromSeconds(15) on HttpClient.",
                cwe_id="CWE-400",
                confidence="medium",
            ))
    return out


def scan_extra_language_source(
    raw_src: str,
    file_label: str,
    *,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> list[Finding]:
    """Dispatch Shell/Bash, Dockerfile, Java, or C# source to its dedicated scanner."""
    target = Path(file_label)
    low_name = target.name.lower()
    ext = target.suffix.lower()
    if ext in (".sh", ".bash"):
        return _scan_shell(raw_src, file_label)
    if low_name == "dockerfile" or low_name.endswith(".dockerfile") or low_name.startswith("dockerfile."):
        return _scan_dockerfile(raw_src, file_label)
    if ext == ".java":
        return _scan_java_or_cs(raw_src, file_label, "java", extra_retirements, reference_date)
    if ext == ".cs":
        return _scan_java_or_cs(raw_src, file_label, "cs", extra_retirements, reference_date)
    return []
