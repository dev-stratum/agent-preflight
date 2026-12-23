"""Zero-dependency CycloneDX 1.6 AI-BOM JSON exporter and validator (never reads secret values)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from agent_preflight.inventory import InventoryReport
from agent_preflight.models import TOOL_VERSION

_UUID_URN_RE = re.compile(r"^urn:uuid:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_ALLOWED_COMPONENT_TYPES: frozenset[str] = frozenset({
    "application", "framework", "library", "container", "platform",
    "operating-system", "device", "device-driver", "firmware", "file",
    "machine-learning-model", "data", "cryptographic-asset", "service",
})


def _deterministic_urn_uuid(material: str) -> str:
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"urn:uuid:{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-a{digest[17:20]}-{digest[20:32]}"


def _prop(name: str, value: str) -> dict[str, str]:
    return {"name": name, "value": value}


def build_cyclonedx_aibom(inv: InventoryReport, repo_root: Path | None = None) -> dict[str, object]:
    """Convert an offline InventoryReport into a deterministic CycloneDX 1.6 AI-BOM document."""
    components: list[dict[str, object]] = []
    bom_refs: list[str] = []

    for row in inv.models:
        ref = f"model:{row.provider}:{row.model_id}"
        bom_refs.append(ref)
        props: list[dict[str, str]] = [
            _prop("agent-preflight:provider", row.provider),
            _prop("agent-preflight:is_fine_tune", "true" if row.is_fine_tune else "false"),
            _prop("agent-preflight:status", row.status),
        ]
        if row.base_model:
            props.append(_prop("agent-preflight:base_model", row.base_model))
        if row.sunset_date:
            props.append(_prop("agent-preflight:sunset_date", row.sunset_date))
        if row.days_remaining is not None:
            props.append(_prop("agent-preflight:days_remaining", str(row.days_remaining)))
        if row.replacement:
            props.append(_prop("agent-preflight:replacement", row.replacement))
        for loc in row.locations:
            props.append(_prop("agent-preflight:location", loc))
        components.append({
            "type": "machine-learning-model",
            "bom-ref": ref,
            "name": row.model_id,
            "group": row.provider,
            "properties": props,
        })

    for srv in inv.mcp_servers:
        ref = f"mcp:{srv.source_file}:{srv.name}"
        bom_refs.append(ref)
        pin_val = "unknown" if srv.pinned is None else ("true" if srv.pinned else "false")
        components.append({
            "type": "service",
            "bom-ref": ref,
            "name": srv.name,
            "properties": [
                _prop("agent-preflight:kind", "mcp-server"),
                _prop("agent-preflight:transport", srv.transport),
                _prop("agent-preflight:launcher", srv.launcher),
                _prop("agent-preflight:pinned", pin_val),
                _prop("agent-preflight:source_file", srv.source_file),
            ],
        })

    for sk in inv.agent_skills:
        ref = f"skill:{sk}"
        bom_refs.append(ref)
        components.append({
            "type": "file",
            "bom-ref": ref,
            "name": sk,
            "properties": [
                _prop("agent-preflight:kind", "agent-skill-or-instruction"),
            ],
        })

    app_name = repo_root.resolve().name if repo_root is not None else "repository"
    serial_seed = "|".join(sorted(bom_refs)) or f"empty:{app_name}:{inv.files_scanned}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": _deterministic_urn_uuid(serial_seed),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": app_name,
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": "dev-stratum",
                        "name": "agent-preflight",
                        "version": TOOL_VERSION,
                    }
                ]
            },
        },
        "components": components,
    }


def validate_cyclonedx_aibom(doc: dict[str, object]) -> list[str]:
    """Validate core CycloneDX 1.6 AI-BOM structural invariants."""
    errs: list[str] = []
    if doc.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat must equal 'CycloneDX'")
    if doc.get("specVersion") != "1.6":
        errs.append("specVersion must equal '1.6'")
    serial = doc.get("serialNumber")
    if not isinstance(serial, str) or not _UUID_URN_RE.match(serial):
        errs.append(f"serialNumber invalid: {serial!r}")
    if doc.get("version") != 1:
        errs.append("version must be integer 1")
    comps = doc.get("components")
    if not isinstance(comps, list):
        errs.append("components must be a list")
        return errs
    for idx, comp in enumerate(comps):
        if not isinstance(comp, dict):
            errs.append(f"components[{idx}] must be an object")
            continue
        if comp.get("type") not in _ALLOWED_COMPONENT_TYPES:
            errs.append(f"components[{idx}].type invalid: {comp.get('type')!r}")
        if not isinstance(comp.get("name"), str) or not comp["name"].strip():
            errs.append(f"components[{idx}].name must be a non-empty string")
        if not isinstance(comp.get("bom-ref"), str) or not comp["bom-ref"].strip():
            errs.append(f"components[{idx}].bom-ref must be a non-empty string")
    return errs
