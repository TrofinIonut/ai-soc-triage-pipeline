"""Scenario construction and full-pipeline evaluation tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from evaluate_detection import evaluate_ip_level
from evaluate_scenarios import (
    _aggregate_scenario_counts,
    _metrics_from_counts,
    run_scenario_evaluation,
)
from evaluation_scenarios import SCENARIOS, load_scenario_inputs, write_scenario_events
from generate_logs import LogRecord

LABELS_FILE = REPO_ROOT / "evaluation" / "ground_truth.json"
EVENT_FIELDS = {
    "timestamp",
    "src_ip",
    "method",
    "endpoint",
    "status_code",
    "bytes_sent",
    "user_agent",
}


def test_scenario_ids_are_unique_and_scenario_inputs_are_reproducible(
    tmp_path: Path,
) -> None:
    ids = [scenario.scenario_id for scenario in SCENARIOS]
    assert len(ids) == len(set(ids))

    first = load_scenario_inputs(baseline_labels_file=LABELS_FILE)
    second = load_scenario_inputs(baseline_labels_file=LABELS_FILE)
    assert [item.definition.scenario_id for item in first] == ids
    for left, right in zip(first, second, strict=True):
        assert left.labels == right.labels
        assert left.events == right.events
        if left.definition.kind != "legacy_baseline":
            path_a = tmp_path / f"{left.definition.scenario_id}-a.jsonl"
            path_b = tmp_path / f"{left.definition.scenario_id}-b.jsonl"
            write_scenario_events(path_a, left.events)
            write_scenario_events(path_b, right.events)
            assert path_a.read_bytes() == path_b.read_bytes()


def test_each_generated_scenario_has_schema_valid_events_and_complete_labels() -> None:
    scenarios = load_scenario_inputs(baseline_labels_file=LABELS_FILE)
    for scenario in scenarios:
        assert scenario.definition.scenario_id
        assert scenario.definition.description
        assert scenario.labels
        assert set(scenario.labels.values()) <= {"benign", "malicious"}
        if scenario.definition.kind == "legacy_baseline":
            continue
        observed_ips = {event["src_ip"] for event in scenario.events}
        assert observed_ips == set(scenario.labels)
        assert all(set(event) == EVENT_FIELDS for event in scenario.events)
        assert all(LogRecord(**event) for event in scenario.events)


def test_valid_legacy_baseline_labels_still_load() -> None:
    baseline = next(
        item
        for item in load_scenario_inputs(baseline_labels_file=LABELS_FILE)
        if item.definition.scenario_id == "baseline"
    )
    assert len(baseline.labels) == 219
    assert sum(label == "malicious" for label in baseline.labels.values()) == 4
    assert sum(label == "benign" for label in baseline.labels.values()) == 215


def test_duplicate_legacy_baseline_json_keys_are_rejected(tmp_path: Path) -> None:
    labels_path = tmp_path / "duplicate-ground-truth.json"
    labels_path.write_text(
        '{"dataset_id":"duplicate-test","labels":{'
        '"198.51.100.1":{"label":"benign"},'
        '"198.51.100.1":{"label":"malicious"}}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate JSON object key '198.51.100.1'"):
        load_scenario_inputs(baseline_labels_file=labels_path)


def test_scenario_isolation_and_aggregate_metrics_use_summed_counts() -> None:
    # The same IP is benign in one scenario and malicious in another. Each
    # scenario contributes a distinct (scenario_id, source_ip) observation.
    benign = evaluate_ip_level(
        {"192.0.2.10"}, {"192.0.2.10"}, {"192.0.2.10": "benign"}, dataset_id="benign"
    )
    malicious = evaluate_ip_level(
        {"192.0.2.10"}, {"192.0.2.10"}, {"192.0.2.10": "malicious"}, dataset_id="attack"
    )
    results = [
        {
            "scenario_id": "benign",
            "confusion": {k: benign[k] for k in ("tp", "fp", "tn", "fn")},
        },
        {
            "scenario_id": "attack",
            "confusion": {k: malicious[k] for k in ("tp", "fp", "tn", "fn")},
        },
    ]
    aggregate = _aggregate_scenario_counts(results)
    assert (aggregate["tp"], aggregate["fp"], aggregate["tn"], aggregate["fn"]) == (
        1,
        1,
        0,
        0,
    )
    assert aggregate["precision"] == 0.5
    assert aggregate["recall"] == 1.0
    assert aggregate["f1"] == pytest.approx(2 / 3)


def test_zero_denominators_are_reported_as_null() -> None:
    assert _metrics_from_counts(0, 0, 3, 0) == {
        "precision": None,
        "recall": None,
        "f1": None,
    }
    assert _metrics_from_counts(0, 0, 2, 1) == {
        "precision": None,
        "recall": 0.0,
        "f1": 0.0,
    }
    assert _metrics_from_counts(1, 0, 2, 0) == {
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }


def test_missing_and_invalid_labels_are_rejected() -> None:
    with pytest.raises(ValueError, match="missing labels"):
        evaluate_ip_level({"192.0.2.1"}, set(), {}, dataset_id="missing")
    with pytest.raises(ValueError, match="Unsupported ground-truth labels"):
        evaluate_ip_level(
            {"192.0.2.1"}, set(), {"192.0.2.1": "uncertain"}, dataset_id="invalid"
        )


def test_all_scenarios_run_through_actual_detector_and_report_consistent_metrics(
    tmp_path: Path, config_file: Path
) -> None:
    report = run_scenario_evaluation(tmp_path / "work", config_file)
    scenarios = {item["scenario_id"]: item for item in report["scenarios"]}
    assert set(scenarios) == {definition.scenario_id for definition in SCENARIOS}

    baseline = scenarios["baseline"]
    assert baseline["event_count"] == 50_000
    assert baseline["evaluated_source_ip_count"] == 219
    assert baseline["confusion"] == {
        "tp": 4,
        "fp": 0,
        "tn": 215,
        "fn": 0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }
    assert report["legacy_baseline"]["confusion"] == baseline["confusion"]

    assert scenarios["benign_auth_lookalikes"]["false_positives"] == ["192.0.2.11"]
    assert scenarios["benign_404_lookalikes"]["false_positives"] == ["192.0.2.11"]
    assert scenarios["benign_burst_transfer"]["false_positives"] == [
        "192.0.2.10",
        "192.0.2.11",
    ]
    assert scenarios["obvious_attacks"]["confusion"]["tp"] == 4
    assert scenarios["low_and_slow_attacks"]["false_negatives"] == [
        "198.51.100.20",
        "198.51.100.21",
    ]

    new_scenarios = {
        scenario_id: result
        for scenario_id, result in scenarios.items()
        if scenario_id != "baseline"
    }
    new_aggregate = report["new_scenarios_aggregate"]
    assert new_aggregate["scenario_count"] == 6
    assert new_aggregate["evaluated_source_ip_count"] == 20
    assert new_aggregate["confusion"] == {
        "tp": 4,
        "fp": 4,
        "tn": 10,
        "fn": 2,
        "precision": 0.5,
        "recall": pytest.approx(2 / 3),
        "f1": pytest.approx(4 / 7),
    }
    assert {
        key: sum(item["confusion"][key] for item in new_scenarios.values())
        for key in ("tp", "fp", "tn", "fn")
    } == {key: new_aggregate["confusion"][key] for key in ("tp", "fp", "tn", "fn")}

    aggregate_counts = {
        key: sum(item["confusion"][key] for item in scenarios.values())
        for key in ("tp", "fp", "tn", "fn")
    }
    aggregate = report["aggregate"]
    assert {
        key: aggregate["confusion"][key] for key in aggregate_counts
    } == aggregate_counts
    assert aggregate["confusion"]["precision"] == pytest.approx(8 / 12)
    assert aggregate["confusion"]["recall"] == pytest.approx(8 / 10)
    assert aggregate["confusion"]["f1"] == pytest.approx(16 / 22)
    assert aggregate["confusion"] == {
        "tp": 8,
        "fp": 4,
        "tn": 225,
        "fn": 2,
        "precision": pytest.approx(2 / 3),
        "recall": 0.8,
        "f1": pytest.approx(8 / 11),
    }
    assert aggregate["evaluated_source_ip_count"] == sum(
        item["evaluated_source_ip_count"] for item in scenarios.values()
    )
    assert report["metric_undefined_value"] is None
    assert report["limitations"]


def test_report_json_round_trip_preserves_null_metrics(tmp_path: Path) -> None:
    report = run_scenario_evaluation(tmp_path / "work")
    round_tripped = json.loads(json.dumps(report))
    baseline_benign = next(
        item
        for item in round_tripped["scenarios"]
        if item["scenario_id"] == "baseline_benign"
    )
    assert baseline_benign["confusion"]["precision"] is None
    assert baseline_benign["confusion"]["recall"] is None
    assert baseline_benign["confusion"]["f1"] is None
