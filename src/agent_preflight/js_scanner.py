"""Deprecated thin compatibility shim delegating to polyglot_scanner.scan_clike_source."""

from __future__ import annotations

from datetime import date

from agent_preflight.models import Finding
from agent_preflight.polyglot_scanner import scan_clike_source


def scan_js_source(
    raw_src: str,
    file_label: str,
    *,
    initial_str_vars: dict[str, str] | None = None,
    initial_num_vars: dict[str, int] | None = None,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> tuple[list[Finding], int]:
    """Scan JavaScript/TypeScript source via the unified polyglot scanner."""
    return scan_clike_source(
        raw_src,
        file_label,
        lang="js",
        initial_str_vars=initial_str_vars,
        initial_num_vars=initial_num_vars,
        extra_retirements=extra_retirements,
        reference_date=reference_date,
    )
