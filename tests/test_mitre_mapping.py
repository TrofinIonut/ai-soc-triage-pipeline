import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
from mitre_mapping import load_catalog, map_evidence


def test_catalog_is_versioned_and_maps_only_supported_evidence():
    catalog = load_catalog()
    assert catalog["catalog_version"] == "local-subset-1.0"
    evidence = {
        "rule_id": "excessive_401",
        "facts": {"login_endpoint_observed": True},
    }
    assert map_evidence(evidence, catalog)["technique_id"] == "T1110.001"
    assert (
        map_evidence({"rule_id": "high_transfer_volume", "facts": {}}, catalog) is None
    )


def test_mapping_requires_technique_specific_facts():
    catalog = load_catalog()
    assert (
        map_evidence(
            {"rule_id": "excessive_401", "facts": {"login_endpoint_observed": False}},
            catalog,
        )
        is None
    )
    assert (
        map_evidence(
            {"rule_id": "sensitive_404_scan", "facts": {"distinct_sensitive_paths": 2}},
            catalog,
        )
        is None
    )
    assert (
        map_evidence(
            {"rule_id": "sql_injection_payload", "facts": {"sql_payload_markers": 1}},
            catalog,
        )["technique_id"]
        == "T1190"
    )


def test_invalid_catalog_reference_fails(tmp_path: Path):
    catalog = json.loads(
        (REPO_ROOT / "config" / "mitre_attack_catalog.json").read_text()
    )
    catalog["techniques"]["bad"] = {"name": "Bad", "supported_by": ["x"]}
    path = tmp_path / "bad_catalog.json"
    path.write_text(json.dumps(catalog))
    with pytest.raises(ValueError, match="Invalid ATT&CK technique"):
        load_catalog(path)
