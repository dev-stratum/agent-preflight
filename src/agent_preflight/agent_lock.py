"""SHA-256 lockfile pinning Agent Skills, scripts, agent settings, and MCP configs."""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from agent_preflight.manifest_scanner import is_manifest_target

DEFAULT_LOCKFILE_NAME = ".agent-preflight.lock.json"


@dataclass
class LockVerificationResult:
    """Outcome of verifying repository files against a saved lockfile."""

    ok: bool
    modified: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "modified": self.modified,
            "added": self.added,
            "removed": self.removed,
        }


def _sha256_file(abs_item: Path) -> str:
    # Normalize CRLF to LF so lockfiles remain stable across Windows and Linux checkouts.
    raw_bytes = abs_item.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw_bytes).hexdigest()


def is_lockable_agent_file(abs_item: Path) -> bool:
    """Return True if abs_item belongs in the agent/skill/MCP integrity lockfile."""
    if is_manifest_target(abs_item):
        return True
    posix_low = abs_item.as_posix().lower()
    if any(seg in posix_low for seg in ("/skills/", "/.agents/skills/", "/.claude/skills/")):
        if abs_item.suffix.lower() in (".md", ".sh", ".bash", ".py", ".js", ".ts", ".json", ".yaml", ".yml"):
            return True
    return False


def build_lockfile(target_files: Iterable[Path], root_dir: Path) -> dict[str, object]:
    """Build a deterministic SHA-256 integrity lockfile payload."""
    base = root_dir.resolve()
    entries: dict[str, str] = {}
    for raw_item in sorted(item.resolve() for item in target_files):
        if not raw_item.is_file() or not is_lockable_agent_file(raw_item):
            continue
        try:
            rel_key = raw_item.relative_to(base).as_posix()
        except ValueError:
            rel_key = raw_item.as_posix()
        entries[rel_key] = f"sha256:{_sha256_file(raw_item)}"
    return {
        "schemaVersion": "1.0",
        "algorithm": "sha256-lf",
        "entries": dict(sorted(entries.items())),
    }


def verify_lockfile(lock_payload: dict[str, object], target_files: Iterable[Path], root_dir: Path) -> LockVerificationResult:
    """Verify current files on disk against a saved lockfile dictionary."""
    raw_expected = lock_payload.get("entries")
    expected: dict[str, str] = {}
    if isinstance(raw_expected, dict):
        for k, v in raw_expected.items():
            expected[str(k)] = str(v)

    current_doc = build_lockfile(target_files, root_dir)
    current_raw = current_doc.get("entries")
    current: dict[str, str] = {}
    if isinstance(current_raw, dict):
        for k, v in current_raw.items():
            current[str(k)] = str(v)

    modified = sorted(k for k in expected.keys() & current.keys() if expected[k] != current[k])
    added = sorted(set(current.keys()) - set(expected.keys()))
    removed = sorted(set(expected.keys()) - set(current.keys()))
    return LockVerificationResult(
        ok=not (modified or added or removed),
        modified=modified,
        added=added,
        removed=removed,
    )


def _extract_deny_rules(raw_json: str) -> set[str]:
    try:
        loaded = json.loads(raw_json)
    except json.JSONDecodeError:
        return set()
    if not isinstance(loaded, dict):
        return set()
    perms = loaded.get("permissions")
    if not isinstance(perms, dict):
        return set()
    deny_list = perms.get("deny")
    if not isinstance(deny_list, list):
        return set()
    return {str(item).strip() for item in deny_list if str(item).strip()}


def check_deleted_deny_rules(root_dir: Path, git_ref: str) -> tuple[list[dict[str, object]], str | None]:
    """Compare .claude/settings*.json deny rules against git_ref to catch silent rule removal."""
    findings: list[dict[str, object]] = []
    base = root_dir.resolve()
    candidates = [
        base / ".claude" / "settings.json",
        base / ".claude" / "settings.local.json",
    ]
    for cfg_file in candidates:
        if not cfg_file.is_file():
            continue
        rel_p = cfg_file.relative_to(base).as_posix()
        try:
            proc = subprocess.run(
                ["git", "show", f"{git_ref}:{rel_p}"],
                cwd=str(base),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return ([], f"Failed to run git show for {rel_p}: {exc}")
        if proc.returncode != 0:
            continue
        old_deny = _extract_deny_rules(proc.stdout)
        cur_deny = _extract_deny_rules(cfg_file.read_text(encoding="utf-8", errors="ignore"))
        removed = sorted(old_deny - cur_deny)
        if removed:
            findings.append({
                "file": rel_p,
                "removed_deny_rules": removed,
            })
    return (findings, None)
