"""OWASP Top 10 for Agentic Applications (2026) ASI01-ASI10 mapping and posture scoring."""

from __future__ import annotations

from dataclasses import dataclass, field

from agent_preflight.models import ScanReport, Severity

ASI_CATALOG: tuple[tuple[str, str], ...] = (
    ("ASI01", "Agent Goal Hijack"),
    ("ASI02", "Tool Misuse and Exploitation"),
    ("ASI03", "Identity and Privilege Abuse"),
    ("ASI04", "Agentic Supply Chain Vulnerabilities"),
    ("ASI05", "Unexpected Code Execution (RCE)"),
    ("ASI06", "Memory and Context Poisoning"),
    ("ASI07", "Insecure Inter-Agent Communication"),
    ("ASI08", "Cascading Failures"),
    ("ASI09", "Human-Agent Trust Exploitation"),
    ("ASI10", "Rogue Agents"),
)

RULE_TO_ASI_MAP: dict[str, tuple[str, ...]] = {
    "APF001": ("ASI04", "ASI08"),
    "APF002": ("ASI02", "ASI08"),
    "APF003": ("ASI02", "ASI08"),
    "APF004": ("ASI08",),
    "APF005": ("ASI06", "ASI08"),
    "APF006": ("ASI06",),
    "APF007": ("ASI08",),
    "APF008": ("ASI03", "ASI10"),
    "APF009": ("ASI02", "ASI08"),
    "APF101": ("ASI08",),
    "APF102": ("ASI08", "ASI09"),
    "APF103": ("ASI08",),
    "APF104": ("ASI08", "ASI10"),
    "APF201": ("ASI02", "ASI05"),
    "APF202": ("ASI05",),
    "APF203": ("ASI02",),
    "APF204": ("ASI02", "ASI07"),
    "APF301": ("ASI04",),
    "APF302": ("ASI03",),
    "APF303": ("ASI02", "ASI03"),
    "APF304": ("ASI04", "ASI05"),
    "APF305": ("ASI01", "ASI06"),
    "APF306": ("ASI03", "ASI07"),
    "APF307": ("ASI01", "ASI03", "ASI09"),
    "APF308": ("ASI04", "ASI05"),
}


def map_rule_to_asi(rule_id: str) -> tuple[str, ...]:
    """Return OWASP Agentic Top 10 (2026) category IDs for a rule."""
    return RULE_TO_ASI_MAP.get(rule_id.strip().upper(), ())


@dataclass(frozen=True)
class AsiCategoryStatus:
    """Posture summary for one OWASP Agentic Top 10 category."""

    asi_id: str
    title: str
    status: str
    error_count: int
    warning_count: int
    note_count: int
    rules_hit: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "asi_id": self.asi_id,
            "title": self.title,
            "status": self.status,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "note_count": self.note_count,
            "rules_hit": list(self.rules_hit),
        }


@dataclass
class AsiPosture:
    """Repository-wide OWASP Agentic Top 10 (2026) posture scorecard."""

    score: int
    grade: str
    categories: list[AsiCategoryStatus] = field(default_factory=list)
    chain_count: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "framework": "OWASP Top 10 for Agentic Applications (2026)",
            "score": self.score,
            "grade": self.grade,
            "chain_count": self.chain_count,
            "categories": [item.to_dict() for item in self.categories],
        }


def compute_asi_posture(report: ScanReport, chain_count: int = 0) -> AsiPosture:
    """Compute a deterministic 0-100 posture score, letter grade, and per-ASI breakdown."""
    buckets: dict[str, list[tuple[Severity, str]]] = {asi_id: [] for asi_id, _ in ASI_CATALOG}
    for item in report.findings:
        for asi_id in map_rule_to_asi(item.rule_id):
            buckets.setdefault(asi_id, []).append((item.severity, item.rule_id))

    statuses: list[AsiCategoryStatus] = []
    penalty = 0
    for asi_id, title in ASI_CATALOG:
        entries = buckets.get(asi_id, [])
        errs = sum(1 for sev, _ in entries if sev == Severity.ERROR)
        warns = sum(1 for sev, _ in entries if sev == Severity.WARNING)
        notes = sum(1 for sev, _ in entries if sev == Severity.NOTE)
        rules_hit = tuple(sorted({rid for _, rid in entries}))
        if errs > 0:
            state = "fail"
            penalty += min(12, 8 + (errs - 1) * 2)
        elif warns > 0:
            state = "warn"
            penalty += min(6, 3 + (warns - 1))
        else:
            state = "pass"
        statuses.append(AsiCategoryStatus(
            asi_id=asi_id,
            title=title,
            status=state,
            error_count=errs,
            warning_count=warns,
            note_count=notes,
            rules_hit=rules_hit,
        ))

    penalty += min(20, chain_count * 7)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return AsiPosture(score=score, grade=grade, categories=statuses, chain_count=chain_count)


def format_asi_markdown(posture: AsiPosture) -> str:
    """Format the OWASP ASI01-ASI10 posture scorecard as Markdown."""
    lines = [
        "# OWASP Agentic Top 10 (2026) Posture Scorecard",
        "",
        f"- **Score:** `{posture.score}/100` (Grade **`{posture.grade}`**)",
        f"- **Synthesized Attack Chains:** **{posture.chain_count}**",
        "",
        "| ID | Risk Category | Status | Errors | Warnings | Notes | Rules Hit |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | :--- |",
    ]
    for row in posture.categories:
        r_txt = ", ".join(row.rules_hit) if row.rules_hit else "-"
        lines.append(
            f"| `{row.asi_id}` | {row.title} | `{row.status.upper()}` | "
            f"{row.error_count} | {row.warning_count} | {row.note_count} | {r_txt} |"
        )
    lines.append("")
    return "\n".join(lines)
