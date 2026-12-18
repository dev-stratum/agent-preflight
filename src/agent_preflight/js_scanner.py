from __future__ import annotations

from agent_preflight.models import Finding
from agent_preflight.polyglot_scanner import scan_clike_source


def scan_js_source(source: str, file_path: str) -> tuple[list[Finding], int]:
    """Audit TypeScript/TSX/JavaScript source text via the unified polyglot scanner."""
    return scan_clike_source(source, file_path, lang="js")
