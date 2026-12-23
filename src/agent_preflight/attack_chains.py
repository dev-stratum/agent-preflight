"""Deterministic cross-file attack-chain and lethal-trifecta correlation engine."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from agent_preflight.models import Finding, ScanReport


@dataclass(frozen=True)
class ChainStep:
    """Single evidence step participating in a synthesized attack chain."""

    stage: str
    rule_id: str
    location: str
    summary: str

    def to_dict(self) -> dict[str, object]:
        return {
            "stage": self.stage,
            "rule_id": self.rule_id,
            "location": self.location,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class AttackChain:
    """Multi-finding compound exploit path across code, skills, MCP, and CI."""

    chain_id: str
    title: str
    severity: str
    owasp_asi: tuple[str, ...]
    rationale: str
    remediation: str
    steps: tuple[ChainStep, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "chain_id": self.chain_id,
            "title": self.title,
            "severity": self.severity,
            "owasp_asi": list(self.owasp_asi),
            "rationale": self.rationale,
            "remediation": self.remediation,
            "steps": [step.to_dict() for step in self.steps],
        }


def _short_loc(item: Finding, repo_root: Path | None) -> str:
    if repo_root is not None:
        try:
            rel = Path(item.file_path).resolve().relative_to(repo_root.resolve()).as_posix()
            return f"{rel}:{item.line}"
        except (ValueError, OSError):
            pass
    return f"{Path(item.file_path).name}:{item.line}"


def _pick_first(items: Iterable[Finding], rule_set: frozenset[str]) -> Finding | None:
    for item in items:
        if item.rule_id in rule_set:
            return item
    return None


def _build_step(stage: str, item: Finding, repo_root: Path | None) -> ChainStep:
    return ChainStep(
        stage=stage,
        rule_id=item.rule_id,
        location=_short_loc(item, repo_root),
        summary=item.message[:140],
    )


def correlate_attack_chains(report: ScanReport, repo_root: Path | None = None) -> list[AttackChain]:
    """Synthesize high-signal multi-step attack chains from correlated scan findings."""
    ordered = sorted(report.findings, key=lambda f: (f.file_path, f.line, f.rule_id))
    if not ordered:
        return []

    chains: list[AttackChain] = []

    # CHAIN-001: Goal Hijack / Poisoned Skill -> Shell Execution -> Secret Exposure
    hijack = _pick_first(ordered, frozenset({"APF305", "APF307"}))
    shell_exec = _pick_first(ordered, frozenset({"APF201", "APF303", "APF308"}))
    secret_hit = _pick_first(ordered, frozenset({"APF302"}))
    if hijack is not None and shell_exec is not None and secret_hit is not None:
        chains.append(AttackChain(
            chain_id="CHAIN-001",
            title="Indirect Prompt/Skill Hijack to Shell Execution and Secret Exfiltration",
            severity="critical",
            owasp_asi=("ASI01", "ASI02", "ASI03", "ASI05"),
            rationale="Untrusted instructions in agent metadata combine with command-execution reach and exposed credentials.",
            remediation="Sanitize Skill/instruction files, pin them via `agent-preflight lock`, remove shell wildcards, and move secrets out of source/configs.",
            steps=(
                _build_step("1. Entry / Goal Hijack", hijack, repo_root),
                _build_step("2. Execution Capability", shell_exec, repo_root),
                _build_step("3. Credential Exposure", secret_hit, repo_root),
            ),
        ))

    # CHAIN-002: Unpinned MCP Runner -> MCP Auth/Transport Flaw -> Injection Sink
    mcp_supply = _pick_first(ordered, frozenset({"APF301"}))
    mcp_auth = _pick_first(ordered, frozenset({"APF306"}))
    inj_sink = _pick_first(ordered, frozenset({"APF201", "APF202"}))
    if mcp_supply is not None and mcp_auth is not None and inj_sink is not None:
        chains.append(AttackChain(
            chain_id="CHAIN-002",
            title="MCP Supply-Chain Rug Pull Amplified by Auth/Stateless Flaw into Code/Command Injection",
            severity="critical",
            owasp_asi=("ASI03", "ASI04", "ASI05", "ASI07"),
            rationale="Unpinned MCP runners allow silent package drift while legacy/passthrough auth widens blast radius into execution sinks.",
            remediation="Pin exact MCP package versions, migrate to stateless MCP 2026-07-28 with RFC 9207 iss validation, and sanitize sink arguments.",
            steps=(
                _build_step("1. Supply-Chain Entry", mcp_supply, repo_root),
                _build_step("2. Auth / Session Gap", mcp_auth, repo_root),
                _build_step("3. Execution Sink", inj_sink, repo_root),
            ),
        ))

    # CHAIN-003: Unbounded Autonomous Agent / Persistent Mode -> Weak Sandbox / deny_read
    unbounded = _pick_first(ordered, frozenset({"APF008", "APF104"}))
    weak_sandbox = _pick_first(ordered, frozenset({"APF303", "APF307"}))
    if unbounded is not None and weak_sandbox is not None:
        chains.append(AttackChain(
            chain_id="CHAIN-003",
            title="Unbounded Autonomous Agent Operating Without Hard Sandbox / deny_read Isolation",
            severity="high",
            owasp_asi=("ASI03", "ASI08", "ASI10"),
            rationale="Long-running or unbounded agent loops without explicit deny_read or sandbox rules can repeatedly touch sensitive host files.",
            remediation="Set max_turns/timeout/approval bounds and enforce deny_read patterns (**/.env*, **/id_*, **/.aws/**, **/.kube/**) in requirements.toml.",
            steps=(
                _build_step("1. Unbounded Autonomy", unbounded, repo_root),
                _build_step("2. Sandbox / Policy Gap", weak_sandbox, repo_root),
            ),
        ))

    # CHAIN-004: CI Workflow Compromise -> Supply-Chain / Secret Exposure
    ci_hit = _pick_first(ordered, frozenset({"APF304"}))
    ci_amp = _pick_first(ordered, frozenset({"APF301", "APF302", "APF308"}))
    if ci_hit is not None and ci_amp is not None:
        chains.append(AttackChain(
            chain_id="CHAIN-004",
            title="CI/CD Workflow Privilege Escalation Paired with Unpinned Runner or Exposed Secret",
            severity="critical",
            owasp_asi=("ASI04", "ASI05"),
            rationale="Unsafe GitHub Actions triggers or script interpolation escalate directly into secret exposure or arbitrary unpinned code execution.",
            remediation="Remove pull_request_target PR-head checkouts, pass event fields via env:, pin actions to 40-char SHAs, and eliminate baked secrets.",
            steps=(
                _build_step("1. Workflow Entry", ci_hit, repo_root),
                _build_step("2. Blast-Radius Amplifier", ci_amp, repo_root),
            ),
        ))

    # CHAIN-005: Lethal Trifecta (Local/Command Access + Outbound Network + Credential)
    data_or_exec = _pick_first(ordered, frozenset({"APF201", "APF203"}))
    net_out = _pick_first(ordered, frozenset({"APF204", "APF101"}))
    if data_or_exec is not None and net_out is not None and secret_hit is not None:
        chains.append(AttackChain(
            chain_id="CHAIN-005",
            title="Lethal Trifecta: Local Data/Exec Access + Outbound Network + Credential Exposure",
            severity="critical",
            owasp_asi=("ASI02", "ASI03", "ASI06"),
            rationale="The repository simultaneously exposes local execution/files, unguarded outbound HTTP, and hardcoded credential material.",
            remediation="Enforce path containment, HTTPS/host allowlists with finite timeouts, and move secrets to runtime secret storage.",
            steps=(
                _build_step("1. Local Exec / File Access", data_or_exec, repo_root),
                _build_step("2. Outbound Egress", net_out, repo_root),
                _build_step("3. Secret Target", secret_hit, repo_root),
            ),
        ))

    return chains


def format_attack_chains_markdown(chains: list[AttackChain]) -> str:
    """Format synthesized attack chains as concise Markdown."""
    if not chains:
        return "## Attack Chains\n\nNo compound attack chains detected.\n"
    lines = ["## Attack Chains", ""]
    for chain in chains:
        asi_txt = ", ".join(chain.owasp_asi)
        lines.append(f"### {chain.chain_id}: {chain.title} (`{chain.severity.upper()}` — {asi_txt})")
        lines.append("")
        lines.append(chain.rationale)
        lines.append("")
        for step in chain.steps:
            lines.append(f"- **{step.stage}** — `{step.rule_id}` at `{step.location}`: {step.summary}")
        lines.append(f"- **Fix:** {chain.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
