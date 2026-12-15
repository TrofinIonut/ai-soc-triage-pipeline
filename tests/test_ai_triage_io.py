"""Offline tests for Stage 3 input/output path handling."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AI_TRIAGE_SCRIPT = REPO_ROOT / "src" / "ai_triage_agent.py"


def _environment_without_api_key() -> dict[str, str]:
    environment = os.environ.copy()
    environment.pop("GEMINI_API_KEY", None)
    return environment


def test_empty_triage_input_writes_requested_output_without_api_key(
    tmp_path: Path,
) -> None:
    profiles = tmp_path / "profiles.json"
    profiles.write_text("[]", encoding="utf-8")
    report = tmp_path / "nested" / "triage.json"

    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            "--output",
            str(report),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(report.read_text(encoding="utf-8")) == []


def test_triage_refuses_output_under_protected_data(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles.json"
    profiles.write_text("[]", encoding="utf-8")
    protected_sample = REPO_ROOT / "data" / "triage_report.json"
    original_bytes = protected_sample.read_bytes()

    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            "--output",
            str(protected_sample),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode != 0
    assert "protected data directory" in result.stderr
    assert protected_sample.read_bytes() == original_bytes


def test_triage_requires_a_json_list(tmp_path: Path) -> None:
    profiles = tmp_path / "invalid_profiles.json"
    profiles.write_text("{}", encoding="utf-8")
    report = tmp_path / "triage.json"

    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            "--output",
            str(report),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode != 0
    assert "Expected a JSON list" in result.stderr
    assert not report.exists()


def test_missing_api_key_preserves_deterministic_alert_in_report(
    tmp_path: Path,
) -> None:
    profiles = tmp_path / "profiles.json"
    finding = {
        "src_ip": "192.0.2.44",
        "total_requests": 10,
        "requests_per_minute": 2.0,
        "total_mb_transferred": 0.1,
        "user_agents": ["test"],
        "rules_fired": ["excessive_401"],
        "detections": [
            {
                "rule_id": "excessive_401",
                "severity": "high",
                "confidence": 0.8,
                "mitre_mapping": None,
                "observed_value": 10,
            }
        ],
    }
    profiles.write_text(json.dumps([finding]), encoding="utf-8")
    report_path = tmp_path / "report.json"
    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            "--output",
            str(report_path),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report[0]["deterministic_findings"] == finding["detections"]
    assert report[0]["ai_interpretation"] is None
    assert report[0]["triage_error"] == "authentication"
    assert report[0]["analyst_recommendations"]
    metrics = json.loads((tmp_path / "triage_metrics.json").read_text(encoding="utf-8"))
    assert metrics["errors_authentication"] == 1


def test_duplicate_ip_profiles_preserve_distinct_same_rule_evidence() -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    from ai_triage_agent import _merge_duplicate_profiles

    first = {
        "src_ip": "192.0.2.50",
        "detections": [
            {"rule_id": "request_burst", "window_start": "2026-01-01T00:00:00Z"}
        ],
        "rules_fired": ["request_burst"],
    }
    second = {
        "src_ip": "192.0.2.50",
        "detections": [
            {"rule_id": "request_burst", "window_start": "2026-01-01T00:10:00Z"}
        ],
        "rules_fired": ["request_burst"],
    }
    merged = _merge_duplicate_profiles([first, second])
    assert len(merged) == 1
    assert len(merged[0]["detections"]) == 2
