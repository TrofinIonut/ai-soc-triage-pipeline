"""Tests for the DuckDB aggregator (src/bigdata_aggregator.py)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

EXPECTED_ATTACKER_IPS = {
    "185.220.101.42",  # brute force
    "45.133.1.99",  # SQLi
    "91.240.118.17",  # recon (Gobuster)
    "103.85.24.11",  # exfil
}


def _record(
    timestamp: str,
    src_ip: str = "192.0.2.20",
    status_code: int = 200,
    endpoint: str = "/api/products",
) -> dict:
    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "method": "GET",
        "endpoint": endpoint,
        "status_code": status_code,
        "bytes_sent": 200,
        "user_agent": "test-client",
    }


def _write_records(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


def test_aggregator_isolates_exactly_attacker_ips(
    aggregated_profiles: list[dict],
) -> None:
    """Aggregate thresholds isolate exactly the four known attacker IPs."""
    found_ips = {rec["src_ip"] for rec in aggregated_profiles}
    assert found_ips == EXPECTED_ATTACKER_IPS, f"unexpected IPs: {found_ips}"


def test_aggregator_reports_rules_fired(aggregated_profiles: list[dict]) -> None:
    """Every profile lists at least one rule that fired."""
    for rec in aggregated_profiles:
        assert rec["rules_fired"], f"{rec['src_ip']} has no rules_fired"


def test_alerts_include_structured_deterministic_evidence(
    aggregated_profiles: list[dict],
) -> None:
    required = {
        "src_ip",
        "rule_id",
        "detected_at",
        "window_start",
        "window_end",
        "window_minutes",
        "observed_value",
        "threshold",
        "severity",
        "confidence",
    }
    for profile in aggregated_profiles:
        assert profile["detections"]
        for detection in profile["detections"]:
            assert required <= detection.keys()
            assert detection["src_ip"] == profile["src_ip"]
            assert detection["confidence_type"] == "deterministic_signal_strength"


def test_empty_input_produces_empty_list(tmp_output_dir: Path) -> None:
    """An empty JSONL input yields an empty profile list (no crash)."""
    import sys

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"
    empty_jsonl = tmp_output_dir / "empty.jsonl"
    empty_jsonl.write_text("", encoding="utf-8")
    out = tmp_output_dir / "empty_profiles.json"

    result = subprocess.run(
        [
            sys.executable,
            str(src_dir / "bigdata_aggregator.py"),
            "--input",
            str(empty_jsonl),
            "--output",
            str(out),
        ],
        check=False,
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(out.read_text(encoding="utf-8")) == []


def test_malformed_jsonl_raises_clear_error(tmp_output_dir: Path) -> None:
    """Malformed JSONL produces a clear, catchable error (not a raw crash)."""
    import sys

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"
    bad_jsonl = tmp_output_dir / "bad.jsonl"
    bad_jsonl.write_text('{"src_ip": "1.2.3.4"}\nnot valid json\n', encoding="utf-8")
    out = tmp_output_dir / "bad_profiles.json"

    result = subprocess.run(
        [
            sys.executable,
            str(src_dir / "bigdata_aggregator.py"),
            "--input",
            str(bad_jsonl),
            "--output",
            str(out),
        ],
        check=False,
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0, "malformed input should fail"
    assert "Unable to read valid JSONL telemetry" in result.stderr


def test_output_schema_conforms(aggregated_profiles: list[dict]) -> None:
    """Every aggregated record conforms to the AggregatedProfile schema."""
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo_root / "src"))
    from bigdata_aggregator import AggregatedProfile

    for rec in aggregated_profiles:
        AggregatedProfile(**rec)


def test_aggregator_honors_requested_output_path(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """Aggregation writes to the explicitly requested path, including new parents."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    input_file = tmp_output_dir / "one_event.jsonl"
    input_file.write_text(
        json.dumps(
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "src_ip": "192.0.2.10",
                "method": "GET",
                "endpoint": "/",
                "status_code": 200,
                "bytes_sent": 100,
                "user_agent": "test-client",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    requested_output = tmp_output_dir / "nested" / "requested.json"

    assert run_bigdata_aggregation(input_file, requested_output, config_file) == 0
    assert requested_output.is_file()
    assert json.loads(requested_output.read_text(encoding="utf-8")) == []


def test_aggregator_rejects_same_input_and_output_path(tmp_path: Path) -> None:
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    same_path = tmp_path / "events.jsonl"
    _write_records(same_path, [_record("2026-01-01T00:00:00")])
    before = same_path.read_bytes()

    with pytest.raises(ValueError, match="refer to the same file"):
        run_bigdata_aggregation(same_path, same_path)
    assert same_path.read_bytes() == before


def test_aggregator_refuses_output_under_protected_data(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """The aggregator refuses paths that could overwrite committed samples."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    input_file = tmp_output_dir / "one_event.jsonl"
    input_file.write_text(
        json.dumps(
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "src_ip": "192.0.2.10",
                "method": "GET",
                "endpoint": "/",
                "status_code": 200,
                "bytes_sent": 100,
                "user_agent": "test-client",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    protected_sample = REPO_ROOT / "data" / "suspicious_profiles.json"
    original_bytes = protected_sample.read_bytes()

    with pytest.raises(ValueError, match="protected data directory"):
        run_bigdata_aggregation(input_file, protected_sample, config_file)
    assert protected_sample.read_bytes() == original_bytes


def test_config_loading_valid(config_file: Path) -> None:
    """A valid thresholds config loads without error."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import _load_config

    config = _load_config(config_file)
    assert "aggregate" in config
    assert "short_window" in config
    assert config["short_window"]["window_minutes"] == 5


def test_config_rejects_non_positive_window(tmp_path: Path) -> None:
    """Invalid rolling-window durations fail before querying the event data."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import _load_config

    config = json.loads((REPO_ROOT / "config" / "thresholds.json").read_text())
    config["short_window"]["window_minutes"] = 0
    path = tmp_path / "invalid_window.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError, match="positive integer"):
        _load_config(path)


def test_config_loading_missing_file(tmp_path: Path) -> None:
    """A missing config file raises FileNotFoundError."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import _load_config

    missing = tmp_path / "nonexistent.json"
    with pytest.raises(FileNotFoundError, match="Threshold config not found"):
        _load_config(missing)


def test_config_loading_invalid_json(tmp_path: Path) -> None:
    """An invalid JSON config raises an error."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import _load_config

    bad = tmp_path / "bad.json"
    bad.write_text("not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        _load_config(bad)


def test_config_loading_missing_aggregate(tmp_path: Path) -> None:
    """A config missing the aggregate section raises ValueError."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import _load_config

    bad = tmp_path / "no_aggregate.json"
    bad.write_text(
        json.dumps({"short_window": {"window_minutes": 5, "requests_per_window": {}}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="missing 'aggregate' object"):
        _load_config(bad)


def test_false_positive_benign_traffic(tmp_output_dir: Path, config_file: Path) -> None:
    """Benign traffic with ordinary 404s does not trigger any detection rule."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    records = []
    for i in range(100):
        records.append(
            {
                "timestamp": (start + timedelta(seconds=i * 10)).isoformat(),
                "src_ip": "192.168.1.50",
                "method": "GET",
                "endpoint": "/api/products",
                "status_code": 200,
                "bytes_sent": 2000,
                "user_agent": "Mozilla/5.0 Chrome/128.0.0.0",
            }
        )
    for i in range(5):
        records.append(
            {
                "timestamp": (start + timedelta(seconds=i * 60)).isoformat(),
                "src_ip": "192.168.1.50",
                "method": "GET",
                "endpoint": f"/nonexistent/{i}",
                "status_code": 404,
                "bytes_sent": 320,
                "user_agent": "Mozilla/5.0 Chrome/128.0.0.0",
            }
        )

    input_file = tmp_output_dir / "benign.jsonl"
    with open(input_file, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(rec) + "\n" for rec in records)

    out = tmp_output_dir / "benign_profiles.json"
    return_code = run_bigdata_aggregation(
        input_file=str(input_file),
        output_file=str(out),
        config_file=config_file,
    )
    assert return_code == 0
    profiles = json.loads(out.read_text(encoding="utf-8"))
    assert profiles == [], f"Benign traffic should not be flagged: {profiles}"


def test_threshold_boundary_auth_failures(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """Exactly 20 auth failures (at threshold, operator is >) does not trigger."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    records = []
    for i in range(20):
        records.append(
            {
                "timestamp": (start + timedelta(seconds=i * 60)).isoformat(),
                "src_ip": "10.0.0.99",
                "method": "POST",
                "endpoint": "/api/login",
                "status_code": 401,
                "bytes_sent": 280,
                "user_agent": "python-requests/2.31.0",
            }
        )

    input_file = tmp_output_dir / "boundary.jsonl"
    with open(input_file, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(rec) + "\n" for rec in records)

    out = tmp_output_dir / "boundary_profiles.json"
    return_code = run_bigdata_aggregation(
        input_file=str(input_file),
        output_file=str(out),
        config_file=config_file,
    )
    assert return_code == 0
    profiles = json.loads(out.read_text(encoding="utf-8"))
    assert profiles == [], f"Exactly 20 failures should not trigger (> 20): {profiles}"


def test_threshold_boundary_one_over_auth_failures(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """21 auth failures (one over threshold) triggers the rule."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    records = []
    for i in range(21):
        records.append(
            {
                "timestamp": (start + timedelta(seconds=i * 60)).isoformat(),
                "src_ip": "10.0.0.98",
                "method": "POST",
                "endpoint": "/api/login",
                "status_code": 401,
                "bytes_sent": 280,
                "user_agent": "python-requests/2.31.0",
            }
        )

    input_file = tmp_output_dir / "boundary_over.jsonl"
    with open(input_file, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(rec) + "\n" for rec in records)

    out = tmp_output_dir / "boundary_over_profiles.json"
    return_code = run_bigdata_aggregation(
        input_file=str(input_file),
        output_file=str(out),
        config_file=config_file,
    )
    assert return_code == 1
    profiles = json.loads(out.read_text(encoding="utf-8"))
    assert len(profiles) == 1
    assert profiles[0]["src_ip"] == "10.0.0.98"
    assert "auth_failures_401 > 20" in profiles[0]["rules_fired"]


def test_window_detection_burst(tmp_output_dir: Path, config_file: Path) -> None:
    """A burst of >100 requests within 5 minutes triggers the window rule."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    records = []
    for i in range(150):
        records.append(
            {
                "timestamp": (start + timedelta(seconds=i * 2)).isoformat(),
                "src_ip": "172.16.0.99",
                "method": "GET",
                "endpoint": "/api/products",
                "status_code": 200,
                "bytes_sent": 2000,
                "user_agent": "Mozilla/5.0 Chrome/128.0.0.0",
            }
        )

    input_file = tmp_output_dir / "burst.jsonl"
    with open(input_file, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(rec) + "\n" for rec in records)

    out = tmp_output_dir / "burst_profiles.json"
    return_code = run_bigdata_aggregation(
        input_file=str(input_file),
        output_file=str(out),
        config_file=config_file,
    )
    assert return_code == 1
    profiles = json.loads(out.read_text(encoding="utf-8"))
    assert len(profiles) == 1
    assert profiles[0]["src_ip"] == "172.16.0.99"
    assert "requests_per_5min_window > 100" in profiles[0]["rules_fired"]


def test_window_detection_low_volume(tmp_output_dir: Path, config_file: Path) -> None:
    """Low volume spread over 5 minutes does not trigger the window rule."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    records = []
    for i in range(10):
        records.append(
            {
                "timestamp": (start + timedelta(minutes=i)).isoformat(),
                "src_ip": "172.16.0.98",
                "method": "GET",
                "endpoint": "/api/products",
                "status_code": 200,
                "bytes_sent": 2000,
                "user_agent": "Mozilla/5.0 Chrome/128.0.0.0",
            }
        )

    input_file = tmp_output_dir / "low_vol.jsonl"
    with open(input_file, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(rec) + "\n" for rec in records)

    out = tmp_output_dir / "low_vol_profiles.json"
    return_code = run_bigdata_aggregation(
        input_file=str(input_file),
        output_file=str(out),
        config_file=config_file,
    )
    assert return_code == 0
    profiles = json.loads(out.read_text(encoding="utf-8"))
    assert profiles == [], f"Low volume should not trigger window rule: {profiles}"


def test_aggregator_includes_window_rule(aggregated_profiles: list[dict]) -> None:
    """The 5-minute window detection rule name appears in rules_fired when triggered."""
    for rec in aggregated_profiles:
        if any("window" in r for r in rec["rules_fired"]):
            assert any("requests_per_5min_window" in r for r in rec["rules_fired"]), (
                f"{rec['src_ip']} window rule misnamed"
            )


def test_many_repeated_benign_404s_are_suppressed(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """Many 404s on one ordinary path lack the diversity signal for a scan."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    records = [
        _record(
            (start + timedelta(minutes=index)).isoformat(),
            src_ip="192.168.1.10",
            status_code=404,
        )
        for index in range(31)
    ]
    input_file = tmp_output_dir / "benign_404s.jsonl"
    _write_records(input_file, records)
    output_file = tmp_output_dir / "benign_404_profiles.json"

    assert run_bigdata_aggregation(input_file, output_file, config_file) == 0
    profiles = json.loads(output_file.read_text(encoding="utf-8"))
    assert profiles == []


def test_diverse_ordinary_404s_do_not_map_to_wordlist_scanning(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """Endpoint diversity alone is not evidence of sensitive-path enumeration."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    start = datetime(2026, 1, 1, 0, 0, 0)
    paths = [f"/products/missing-{index}" for index in range(6)]
    records = [
        _record(
            (start + timedelta(seconds=index)).isoformat(),
            src_ip="192.0.2.31",
            status_code=404,
            endpoint=paths[index % len(paths)],
        )
        for index in range(36)
    ]
    input_file = tmp_output_dir / "ordinary_404s.jsonl"
    _write_records(input_file, records)
    output_file = tmp_output_dir / "ordinary_404_profiles.json"

    assert run_bigdata_aggregation(input_file, output_file, config_file) == 1
    profiles = json.loads(output_file.read_text(encoding="utf-8"))
    assert profiles
    assert not any(
        detection["rule_id"] == "sensitive_404_scan"
        for detection in profiles[0]["detections"]
    )


def test_configured_threshold_values_and_window_are_applied(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """Rule firing and explanations use the supplied JSON values and operators."""
    sys.path.insert(0, str(SRC_DIR))
    from datetime import datetime, timedelta

    from bigdata_aggregator import run_bigdata_aggregation

    config = json.loads(config_file.read_text(encoding="utf-8"))
    config["aggregate"]["auth_failures_401"].update({"threshold": 0, "operator": ">="})
    config["short_window"].update(
        {
            "window_minutes": 1,
            "requests_per_window": {
                "threshold": 2,
                "operator": ">=",
                "rationale": "Test-only burst rule.",
            },
        }
    )
    custom_config = tmp_output_dir / "custom_thresholds.json"
    custom_config.write_text(json.dumps(config), encoding="utf-8")
    start = datetime(2026, 1, 1, 0, 0, 0)
    records = [
        _record(
            (start + timedelta(seconds=index * 20)).isoformat(),
            src_ip="192.0.2.21",
            status_code=401,
        )
        for index in range(3)
    ]
    input_file = tmp_output_dir / "custom_config.jsonl"
    _write_records(input_file, records)
    output_file = tmp_output_dir / "custom_config_profiles.json"

    assert run_bigdata_aggregation(input_file, output_file, custom_config) == 1
    profile = json.loads(output_file.read_text(encoding="utf-8"))[0]
    assert "auth_failures_401 >= 0" in profile["rules_fired"]
    assert "requests_per_1min_window >= 2" in profile["rules_fired"]


def test_rolling_window_crosses_fixed_bucket_boundary(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """A 101-event burst crossing 00:05 is detected in one rolling window."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    records = [
        _record("2026-01-01T00:04:59Z", src_ip="192.0.2.30") for _ in range(51)
    ] + [_record("2026-01-01T01:05:01+01:00", src_ip="192.0.2.30") for _ in range(50)]
    input_file = tmp_output_dir / "bucket_boundary.jsonl"
    _write_records(input_file, records)
    output_file = tmp_output_dir / "bucket_boundary_profiles.json"

    assert run_bigdata_aggregation(input_file, output_file, config_file) == 1
    profile = json.loads(output_file.read_text(encoding="utf-8"))[0]
    assert "requests_per_5min_window > 100" in profile["rules_fired"]


def test_rolling_window_includes_exact_five_minute_boundary(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """The configured rolling interval includes events exactly five minutes apart."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    records = [_record("2026-01-01T00:00:00Z", src_ip="192.0.2.31")]
    records.extend(
        _record("2026-01-01T00:05:00Z", src_ip="192.0.2.31") for _ in range(100)
    )
    input_file = tmp_output_dir / "inclusive_boundary.jsonl"
    _write_records(input_file, records)
    output_file = tmp_output_dir / "inclusive_boundary_profiles.json"

    assert run_bigdata_aggregation(input_file, output_file, config_file) == 1
    profile = json.loads(output_file.read_text(encoding="utf-8"))[0]
    assert "requests_per_5min_window > 100" in profile["rules_fired"]


def test_rolling_window_excludes_events_just_outside_boundary(
    tmp_output_dir: Path, config_file: Path
) -> None:
    """An event one microsecond older than five minutes is outside the window."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    records = [_record("2026-01-01T00:00:00Z", src_ip="192.0.2.32")]
    records.extend(
        _record("2026-01-01T00:05:00.000001Z", src_ip="192.0.2.32") for _ in range(100)
    )
    input_file = tmp_output_dir / "exclusive_boundary.jsonl"
    _write_records(input_file, records)
    output_file = tmp_output_dir / "exclusive_boundary_profiles.json"

    assert run_bigdata_aggregation(input_file, output_file, config_file) == 0
    assert json.loads(output_file.read_text(encoding="utf-8")) == []


def test_invalid_timestamp_is_rejected(tmp_output_dir: Path, config_file: Path) -> None:
    """Unparseable event timestamps fail validation instead of disappearing."""
    sys.path.insert(0, str(SRC_DIR))
    from bigdata_aggregator import run_bigdata_aggregation

    input_file = tmp_output_dir / "invalid_timestamp.jsonl"
    _write_records(input_file, [_record("not-a-timestamp")])
    with pytest.raises(ValueError, match="missing or invalid required fields"):
        run_bigdata_aggregation(
            input_file, tmp_output_dir / "invalid_timestamp_profiles.json", config_file
        )
