"""Offline tests for Stage 3 input/output path handling."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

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


def test_triage_rejects_same_input_and_report_path(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles.json"
    profiles.write_text("[]", encoding="utf-8")
    before = profiles.read_bytes()
    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            "--output",
            str(profiles),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode != 0
    assert "refer to the same file" in result.stderr
    assert profiles.read_bytes() == before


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


@pytest.mark.parametrize(
    ("option", "value", "message"),
    [
        ("--request-timeout", "0", "request-timeout must be finite and positive"),
        ("--max-attempts", "0", "max-attempts must be at least one"),
        ("--retry-delay", "-0.1", "retry-delay must be finite and non-negative"),
        ("--profile-delay", "-0.1", "profile-delay must be finite and non-negative"),
        ("--retry-delay", "nan", "retry-delay must be finite and non-negative"),
        ("--retry-delay", "inf", "retry-delay must be finite and non-negative"),
        ("--retry-delay", "-inf", "retry-delay must be finite and non-negative"),
        ("--profile-delay", "nan", "profile-delay must be finite and non-negative"),
        ("--profile-delay", "inf", "profile-delay must be finite and non-negative"),
        ("--profile-delay", "-inf", "profile-delay must be finite and non-negative"),
    ],
)
def test_stage_three_cli_rejects_invalid_operational_settings(
    tmp_path: Path, option: str, value: str, message: str
) -> None:
    profiles = tmp_path / "profiles.json"
    profiles.write_text("[]", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            f"{option}={value}",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode != 0
    assert message in result.stderr


def test_stage_three_cli_accepts_zero_delays(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles.json"
    profiles.write_text("[]", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            str(AI_TRIAGE_SCRIPT),
            "--input",
            str(profiles),
            "--output",
            str(tmp_path / "report.json"),
            "--request-timeout",
            "1",
            "--max-attempts",
            "1",
            "--retry-delay",
            "0",
            "--profile-delay",
            "0",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
        env=_environment_without_api_key(),
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("option", "value", "message"),
    [
        ("--retry-delay", "nan", "retry-delay must be finite and non-negative"),
        ("--retry-delay", "inf", "retry-delay must be finite and non-negative"),
        ("--retry-delay", "-inf", "retry-delay must be finite and non-negative"),
        ("--profile-delay", "nan", "profile-delay must be finite and non-negative"),
        ("--profile-delay", "inf", "profile-delay must be finite and non-negative"),
        ("--profile-delay", "-inf", "profile-delay must be finite and non-negative"),
    ],
)
def test_top_level_cli_rejects_nonfinite_delays(
    option: str, value: str, message: str
) -> None:
    result = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "main.py"),
            "--skip-ai",
            f"{option}={value}",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert message in result.stderr


def test_top_level_cli_accepts_valid_positive_settings(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "main.py"),
            "--skip-ai",
            "--output-dir",
            str(tmp_path / "output"),
            "--events",
            "5",
            "--seed",
            "42",
            "--request-timeout",
            "1",
            "--max-attempts",
            "1",
            "--retry-delay",
            "0.1",
            "--profile-delay",
            "0.2",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        ("request_timeout", float("nan"), "request-timeout must be finite"),
        ("request_timeout", float("inf"), "request-timeout must be finite"),
        ("request_timeout", float("-inf"), "request-timeout must be finite"),
        ("retry_delay", float("nan"), "retry-delay must be finite"),
        ("retry_delay", float("inf"), "retry-delay must be finite"),
        ("retry_delay", float("-inf"), "retry-delay must be finite"),
        ("retry_delay", -1.0, "retry-delay must be finite and non-negative"),
        ("profile_delay", float("nan"), "profile-delay must be finite"),
        ("profile_delay", float("inf"), "profile-delay must be finite"),
        ("profile_delay", float("-inf"), "profile-delay must be finite"),
        ("profile_delay", -1.0, "profile-delay must be finite and non-negative"),
    ],
)
def test_python_function_validation_rejects_invalid_values(
    setting: str, value: float, message: str, tmp_path: Path
) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import ai_triage_agent

    with pytest.raises(ValueError, match=message):
        ai_triage_agent.run_ai_triage(
            tmp_path / "profiles.json",
            tmp_path / "report.json",
            **{setting: value},
        )

    import main as pipeline

    with pytest.raises(ValueError, match=message):
        pipeline.run_pipeline(skip_ai=True, **{setting: value})


def test_zero_delays_are_valid_for_python_function(tmp_path: Path) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import ai_triage_agent

    profiles = tmp_path / "profiles.json"
    profiles.write_text("[]", encoding="utf-8")
    ai_triage_agent.run_ai_triage(
        profiles,
        tmp_path / "report.json",
        request_timeout=1,
        max_attempts=1,
        retry_delay=0,
        profile_delay=0,
    )


def test_profile_delay_is_configurable(monkeypatch, tmp_path: Path) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import ai_triage_agent

    profiles = tmp_path / "profiles.json"
    profiles.write_text(
        json.dumps(
            [
                {
                    "src_ip": "192.0.2.1",
                    "detections": [],
                    "rules_fired": [],
                    "total_requests": 1,
                    "requests_per_minute": 1.0,
                    "total_mb_transferred": 0.0,
                    "user_agents": [],
                },
                {
                    "src_ip": "192.0.2.2",
                    "detections": [],
                    "rules_fired": [],
                    "total_requests": 1,
                    "requests_per_minute": 1.0,
                    "total_mb_transferred": 0.0,
                    "user_agents": [],
                },
            ]
        ),
        encoding="utf-8",
    )
    client_options = []

    def fake_client(**kwargs):
        client_options.append(kwargs)
        return object()

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_triage_agent.genai, "Client", fake_client)
    discovery_calls = []

    def fake_discovery(*_args):
        discovery_calls.append(True)
        return ["model"]

    monkeypatch.setattr(ai_triage_agent, "get_prioritized_models", fake_discovery)
    monkeypatch.setattr(
        ai_triage_agent,
        "analyze_with_resilience",
        lambda *_args, **_kwargs: {
            "attack_classification": "Unknown",
            "severity": "LOW",
            "confidence_score": 0,
            "technical_summary": "No strong malicious behavior is established.",
            "evidence_refs": [],
            "mitre_attack_technique": None,
            "recommended_remediation": ["Review the deterministic evidence."],
            "uncertainty": "The telemetry is limited.",
            "missing_information": [],
        },
    )
    delays = []
    monkeypatch.setattr(ai_triage_agent.time, "sleep", delays.append)
    ai_triage_agent.run_ai_triage(
        profiles, tmp_path / "report.json", profile_delay=0.25
    )
    assert delays == [0.25]
    assert client_options[0]["http_options"].timeout == 25000
    assert client_options[0]["http_options"].retry_options.attempts == 1
    nonempty_metrics = json.loads(
        (tmp_path / "triage_metrics.json").read_text(encoding="utf-8")
    )

    profiles.write_text("[]", encoding="utf-8")
    ai_triage_agent.run_ai_triage(profiles, tmp_path / "empty-report.json")
    empty_metrics = json.loads(
        (tmp_path / "triage_metrics.json").read_text(encoding="utf-8")
    )
    assert empty_metrics.keys() == nonempty_metrics.keys()
    assert empty_metrics["alerts_triaged"] == 0
    assert empty_metrics["request_durations_seconds"] == []
    assert empty_metrics["retry_attempts"] == 0
    assert discovery_calls == [True]


def test_authentication_failure_during_discovery_falls_back_without_retry(
    monkeypatch, tmp_path: Path
) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import ai_triage_agent

    class AuthError(Exception):
        status_code = 401

    class Models:
        calls = 0

        def list(self, *, config):
            self.calls += 1
            raise AuthError("unauthorized")

    client = type("FakeClient", (), {"models": Models()})()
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
    profiles = tmp_path / "profiles.json"
    profiles.write_text(json.dumps([finding]), encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_triage_agent.genai, "Client", lambda **_: client)
    used_models = []

    def successful_fallback(_client, _prompt, models, **_kwargs):
        used_models.append(models)
        return {
            "attack_classification": "Credential guessing",
            "severity": "HIGH",
            "confidence_score": 80,
            "technical_summary": "Repeated failed logins were observed.",
            "evidence_refs": ["excessive_401"],
            "mitre_attack_technique": None,
            "recommended_remediation": ["Review authentication logs."],
            "uncertainty": "Successful authentication is not established.",
            "missing_information": [],
        }

    monkeypatch.setattr(ai_triage_agent, "analyze_with_resilience", successful_fallback)
    report_path = tmp_path / "report.json"
    ai_triage_agent.run_ai_triage(profiles, report_path, profile_delay=0)
    report = json.loads(report_path.read_text(encoding="utf-8"))[0]
    metrics = json.loads((tmp_path / "triage_metrics.json").read_text(encoding="utf-8"))
    assert used_models == [
        ["gemini-3.1-flash-lite", "gemini-3.5-flash", "gemini-3.8-flash"]
    ]
    assert client.models.calls == 1
    assert metrics["api_failures"] == 1
    assert metrics["errors_authentication"] == 1
    assert metrics["retry_attempts"] == 0
    assert report["triage_error"] is None
    assert report["deterministic_findings"] == finding["detections"]


@pytest.mark.parametrize(
    ("evidence_refs", "mitre"),
    [
        (["unobserved_rule"], None),
        ([], "T1110"),
    ],
)
def test_post_response_validation_failures_are_counted_and_preserved(
    monkeypatch, tmp_path: Path, evidence_refs, mitre
) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import ai_triage_agent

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
    profiles = tmp_path / "profiles.json"
    profiles.write_text(json.dumps([finding]), encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_triage_agent.genai, "Client", lambda **_: object())
    monkeypatch.setattr(ai_triage_agent, "get_prioritized_models", lambda *_: ["model"])
    monkeypatch.setattr(
        ai_triage_agent,
        "analyze_with_resilience",
        lambda *_args, **_kwargs: {
            "attack_classification": "Credential guessing",
            "severity": "HIGH",
            "confidence_score": 80,
            "technical_summary": "Repeated failed logins were observed.",
            "evidence_refs": evidence_refs,
            "mitre_attack_technique": mitre,
            "recommended_remediation": ["Review authentication logs."],
            "uncertainty": "Successful authentication is not established.",
            "missing_information": [],
        },
    )

    report_path = tmp_path / "report.json"
    ai_triage_agent.run_ai_triage(profiles, report_path, profile_delay=0)
    report = json.loads(report_path.read_text(encoding="utf-8"))[0]
    metrics = json.loads((tmp_path / "triage_metrics.json").read_text(encoding="utf-8"))
    assert report["triage_error"] == "malformed_response"
    assert report["ai_interpretation"] is None
    assert report["deterministic_findings"] == finding["detections"]
    assert metrics["api_failures"] == 1
    assert metrics["errors_malformed_response"] == 1


def test_already_counted_request_failure_is_not_counted_twice(
    monkeypatch, tmp_path: Path
) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import ai_triage_agent

    profiles = tmp_path / "profiles.json"
    profiles.write_text(
        json.dumps(
            [
                {
                    "src_ip": "192.0.2.44",
                    "total_requests": 1,
                    "requests_per_minute": 1.0,
                    "total_mb_transferred": 0.0,
                    "user_agents": [],
                    "detections": [],
                    "rules_fired": [],
                }
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_triage_agent.genai, "Client", lambda **_: object())
    monkeypatch.setattr(ai_triage_agent, "get_prioritized_models", lambda *_: ["model"])

    def failed_request(*_args, metrics, **_kwargs):
        metrics["api_failures"] += 1
        metrics["errors_timeout"] += 1
        raise ai_triage_agent.GeminiTriageError(
            ai_triage_agent.GeminiErrorCategory.TIMEOUT, "request timed out"
        )

    monkeypatch.setattr(ai_triage_agent, "analyze_with_resilience", failed_request)
    ai_triage_agent.run_ai_triage(profiles, tmp_path / "report.json", profile_delay=0)
    metrics = json.loads((tmp_path / "triage_metrics.json").read_text(encoding="utf-8"))
    assert metrics["api_failures"] == 1
    assert metrics["errors_timeout"] == 1
