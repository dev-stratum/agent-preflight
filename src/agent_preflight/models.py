"""Core data models shared across scanners, taint graph, exporters, and CLI."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

TOOL_VERSION = "0.5.0"


class Severity(str, Enum):
    """Normalized finding severity."""

    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.NOTE: 1,
    Severity.WARNING: 2,
    Severity.ERROR: 3,
}


class Category(str, Enum):
    """High-level finding category."""

    MIGRATION = "migration"
    RELIABILITY = "reliability"
    SECURITY = "security"
    SUPPLY_CHAIN = "supply_chain"


@dataclass(frozen=True)
class TaintHop:
    """Single step in an intra- or cross-file taint flow."""

    file_path: str
    line: int
    symbol: str
    role: str

    def to_dict(self) -> dict[str, object]:
        """Serialize taint hop for JSON output."""
        return {
            "file_path": self.file_path,
            "line": self.line,
            "symbol": self.symbol,
            "role": self.role,
        }


@dataclass(frozen=True)
class RuleMetadata:
    """Static rule description and taxonomy metadata."""

    rule_id: str
    name: str
    short_description: str
    category: Category
    default_severity: Severity
    cwe_id: str | None = None
    confidence: str = "medium"
    help_uri: str = "https://github.com/dev-stratum/agent-preflight#what-it-checks-25-rules"


@dataclass(frozen=True)
class FunctionSummary:
    """Inter-procedural taint summary for a single function definition."""

    name: str
    file_path: str
    line: int
    param_names: tuple[str, ...]
    sink_rules_by_param: tuple[tuple[int, str, int, str], ...] = ()
    returns_param_indices: tuple[int, ...] = ()
    returns_tainted_source: bool = False


@dataclass(frozen=True)
class Finding:
    """Single diagnostic finding carrying evidence, reachability, and verification guidance."""

    rule_id: str
    severity: Severity
    category: Category
    message: str
    file_path: str
    line: int
    column: int = 1
    end_line: int | None = None
    snippet: str = ""
    remediation: str = ""
    cwe_id: str | None = None
    confidence: str = "medium"
    taint_hops: tuple[TaintHop, ...] = ()
    fingerprint: str = ""
    reachability: str = "direct"
    uncertainty: str = ""
    verify_command: str = ""
    evidence: str = ""

    @property
    def resolved_end_line(self) -> int:
        """Return end line guaranteed to be >= start line."""
        if self.end_line is None or self.end_line < self.line:
            return self.line
        return self.end_line

    @property
    def resolved_reachability(self) -> str:
        """Infer reachability mode if caller left default."""
        if self.taint_hops and any(h.file_path != self.file_path for h in self.taint_hops):
            return "cross-file"
        return self.reachability

    def to_dict(self) -> dict[str, object]:
        """Serialize finding into a plain JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category.value,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "end_line": self.resolved_end_line,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "cwe_id": self.cwe_id,
            "confidence": self.confidence,
            "reachability": self.resolved_reachability,
            "uncertainty": self.uncertainty,
            "verify_command": self.verify_command,
            "evidence": self.evidence or self.snippet,
            "taint_hops": [hop.to_dict() for hop in self.taint_hops],
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanReport:
    """Aggregated scan output across one or more target files."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    suppressed_count: int = 0
    errors: list[str] = field(default_factory=list)
    truncated_count: int = 0
    expired_suppressions: int = 0

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.WARNING)

    @property
    def note_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.NOTE)

    @property
    def total_count(self) -> int:
        return len(self.findings)

    def has_failures(self, fail_on: str) -> bool:
        """Return True if any finding meets or exceeds the fail threshold."""
        normalized = fail_on.strip().lower()
        if normalized == "none":
            return False
        threshold = {
            "error": SEVERITY_RANK[Severity.ERROR],
            "warning": SEVERITY_RANK[Severity.WARNING],
            "note": SEVERITY_RANK[Severity.NOTE],
        }.get(normalized, SEVERITY_RANK[Severity.ERROR])
        return any(SEVERITY_RANK[item.severity] >= threshold for item in self.findings)
