"""Validated local ATT&CK subset and deterministic evidence-based mapping."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = REPO_ROOT / "config" / "mitre_attack_catalog.json"
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def load_catalog(path: str | Path = CATALOG_PATH) -> dict[str, Any]:
    catalog = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(catalog, dict) or not isinstance(catalog.get("techniques"), dict):
        raise TypeError("ATT&CK catalog must be an object with a techniques map")
    if (
        not isinstance(catalog.get("catalog_version"), str)
        or not catalog["catalog_version"].strip()
    ):
        raise ValueError("ATT&CK catalog_version is required")
    techniques = catalog["techniques"]
    for technique_id, entry in techniques.items():
        if not TECHNIQUE_ID.fullmatch(technique_id) or not isinstance(entry, dict):
            raise ValueError(f"Invalid ATT&CK technique entry: {technique_id}")
        if not isinstance(entry.get("name"), str) or not entry["name"].strip():
            raise ValueError(f"Technique {technique_id} is missing its name")
        if technique_id.split(".")[0] != technique_id:
            parent_id = technique_id.split(".")[0]
            if entry.get("parent_id") != parent_id or parent_id not in techniques:
                raise ValueError(
                    f"Technique {technique_id} has an invalid parent reference"
                )
        if not isinstance(entry.get("supported_by"), list):
            raise TypeError(
                f"Technique {technique_id} must declare supporting rule IDs"
            )
    return catalog


def map_evidence(
    evidence: dict[str, Any], catalog: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """Map only indicator combinations explicitly represented in the local catalog."""
    catalog = catalog or load_catalog()
    rule_id = evidence.get("rule_id")
    facts = evidence.get("facts", {})
    candidate: str | None = None
    justification = ""
    if rule_id == "excessive_401" and facts.get("login_endpoint_observed"):
        candidate = "T1110.001"
        justification = "Repeated HTTP 401 responses were observed on a login endpoint; telemetry supports password-guessing behavior, but cannot establish successful compromise."
    elif (
        rule_id == "sensitive_404_scan"
        and facts.get("distinct_sensitive_paths", 0) >= 3
    ):
        candidate = "T1595.003"
        justification = "The source requested multiple distinct sensitive paths and received 404 responses, consistent with wordlist scanning."
    elif rule_id == "sql_injection_payload" and facts.get("sql_payload_markers", 0) > 0:
        candidate = "T1190"
        justification = "Observed request paths contain SQL injection payload markers against the public-facing application; exploitation success is not established."
    if candidate is None or candidate not in catalog["techniques"]:
        return None
    entry = catalog["techniques"][candidate]
    return {
        "technique_id": candidate,
        "name": entry["name"],
        "url": entry.get("url"),
        "catalog_version": catalog["catalog_version"],
        "justification": justification,
    }
