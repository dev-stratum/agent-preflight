from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True, slots=True)
class CodemodPatch:
    """Deterministic migration patch generated for a single file."""

    file_path: str
    diff: str
    replacements_count: int
    applied: bool


_PYTHON_REWRITES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bmax_tokens(\s*=\s*)"), r"max_output_tokens\1"),
    (re.compile(r"\bresponse_format(\s*=\s*)(\{[^}\n]+\})"), r'text\1{"format": \2}'),
    (re.compile(r'\bprompt_cache_retention(\s*=\s*)["\'][^"\']+["\']'), r'prompt_cache_options\1{"ttl": "30m"}'),
    (re.compile(r'(reasoning\s*=\s*\{\s*["\']effort["\']\s*:\s*)["\'](?:none|minimal)["\']'), r'\1"low"'),
    (re.compile(r'\breasoning_effort(\s*=\s*)["\'](?:none|minimal)["\']'), r'reasoning_effort\1"low"'),
)

_JS_REWRITES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bmax_tokens(\s*:\s*)"), r"max_output_tokens\1"),
    (re.compile(r"\bresponse_format(\s*:\s*)(\{[^}\n]+\})"), r"text\1{ format: \2 }"),
    (re.compile(r'\bprompt_cache_retention(\s*:\s*)["\'][^"\']+["\']'), r'prompt_cache_options\1{ ttl: "30m" }'),
    (re.compile(r'(reasoning\s*:\s*\{\s*effort\s*:\s*)["\'](?:none|minimal)["\']'), r'\1"low"'),
    (re.compile(r'\breasoning_effort(\s*:\s*)["\'](?:none|minimal)["\']'), r'reasoning_effort\1"low"'),
)

_GPT62_MARKER_RE = re.compile(r"\bgpt-6(?:\.1|\.2)?-(?:astra|sol)\b", re.IGNORECASE)
_RESPONSES_MARKER_RE = re.compile(r"(?:\.responses\.|/v1/responses)", re.IGNORECASE)


def transform_source(source: str, suffix: str) -> tuple[str, int]:
    """Return (updated_source, replacement_count) for GPT-6.2/Responses API migrations."""
    if not (_GPT62_MARKER_RE.search(source) or _RESPONSES_MARKER_RE.search(source)):
        return source, 0

    rewrites = _PYTHON_REWRITES if suffix == ".py" else _JS_REWRITES
    updated = source
    total = 0
    for pattern, repl in rewrites:
        updated, count = pattern.subn(repl, updated)
        total += count
    return updated, total


def run_codemods(
    file_paths: Iterable[tuple[Path, str]],
    apply_changes: bool = False,
) -> list[CodemodPatch]:
    """Generate unified diffs and optionally apply GPT-6.2 migration patches on disk."""
    patches: list[CodemodPatch] = []
    for abs_path, display_path in file_paths:
        suffix = abs_path.suffix.lower()
        if suffix not in (".py", ".ts", ".tsx", ".js"):
            continue
        try:
            original = abs_path.read_text(encoding="utf-8")
        except OSError:
            continue

        updated, count = transform_source(original, suffix)
        if count == 0 or updated == original:
            continue

        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{display_path}",
                tofile=f"b/{display_path}",
            )
        )
        written = False
        if apply_changes:
            with abs_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(updated)
            written = True
        patches.append(CodemodPatch(display_path, diff, count, written))
    return patches
