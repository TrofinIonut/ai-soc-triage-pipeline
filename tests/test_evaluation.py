"""Ground-truth evaluation tests for synthetic telemetry only."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
LABELS_FILE = REPO_ROOT / "evaluation" / "ground_truth.json"


def _write_events(path: Path, ips: list[str]) -> None:
    path.write_text(
        "".join(json.dumps({"src_ip": src_ip}) + "\n" for src_ip in ips),
        encoding="utf-8",
    )


def _write_detections(path: Path, ips: list[str]) -> None:
    path.write_text(
        json.dumps([{"src_ip": src_ip} for src_ip in ips]),
        encoding="utf-8",
    )


def test_ground_truth_file_has_benign_and_malicious_ip_labels() -> None:
    dataset = json.loads(LABELS_FILE.read_text(encoding="utf-8"))
    labels = dataset["labels"]
    assert dataset["dataset_id"] == "synthetic-web-telemetry-v1"
    assert len(labels) == 219
    assert sum(entry["label"] == "malicious" for entry in labels.values()) == 4
    assert sum(entry["label"] == "benign" for entry in labels.values()) == 215
    assert dataset["limitations"]


def test_ground_truth_evaluation(tmp_path: Path, config_file: Path) -> None:
    """Evaluate baseline pipeline output against its separate authored labels."""
    events = tmp_path / "raw_security_logs.jsonl"
    detections = tmp_path / "suspicious_profiles.json"
    generation = subprocess.run(
        [
            sys.executable,
            str(SRC_DIR / "generate_logs.py"),
            "--output",
            str(events),
            "--events",
            "50000",
            "--seed",
            "42",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert generation.returncode == 0, generation.stderr

    aggregation = subprocess.run(
        [
            sys.executable,
            str(SRC_DIR / "bigdata_aggregator.py"),
            "--input",
            str(events),
            "--output",
            str(detections),
            "--config",
            str(config_file),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert aggregation.returncode == 0, aggregation.stderr

    sys.path.insert(0, str(SRC_DIR))
    from evaluate_detection import run_evaluation

    metrics = run_evaluation(events, detections, LABELS_FILE)
    assert metrics["evaluation_type"] == "synthetic_ground_truth_evaluation"
    assert metrics["evaluation_unit"] == "source_ip"
    assert metrics["tp"] == 4
    assert metrics["fp"] == 0
    assert metrics["fn"] == 0
    assert metrics["tn"] > 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0
    assert "do not demonstrate real-world detection accuracy" in " ".join(
        metrics["limitations"]
    )


def test_metrics_include_false_positive_and_false_negative() -> None:
    sys.path.insert(0, str(SRC_DIR))
    from evaluate_detection import evaluate_ip_level

    metrics = evaluate_ip_level(
        {"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"},
        {"198.51.100.1", "198.51.100.3"},
        {
            "198.51.100.1": "malicious",
            "198.51.100.2": "malicious",
            "198.51.100.3": "benign",
            "198.51.100.4": "benign",
        },
        dataset_id="unit-test",
    )
    assert (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]) == (
        1,
        1,
        1,
        1,
    )
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["f1"] == 0.5


def test_no_predictions_produce_defined_zero_metrics() -> None:
    sys.path.insert(0, str(SRC_DIR))
    from evaluate_detection import evaluate_ip_level

    metrics = evaluate_ip_level(
        {"198.51.100.1", "198.51.100.2"},
        set(),
        {"198.51.100.1": "malicious", "198.51.100.2": "benign"},
        dataset_id="unit-test",
    )
    assert (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]) == (
        0,
        0,
        1,
        1,
    )
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == 0.0


def test_unlabeled_observed_ips_are_rejected() -> None:
    sys.path.insert(0, str(SRC_DIR))
    from evaluate_detection import evaluate_ip_level

    with pytest.raises(ValueError, match="missing labels"):
        evaluate_ip_level(
            {"198.51.100.99"},
            set(),
            {},
            dataset_id="unit-test",
        )


def test_detection_for_unobserved_ip_is_rejected() -> None:
    sys.path.insert(0, str(SRC_DIR))
    from evaluate_detection import evaluate_ip_level

    with pytest.raises(ValueError, match="absent from the evaluated event file"):
        evaluate_ip_level(
            {"198.51.100.1"},
            {"198.51.100.2"},
            {"198.51.100.1": "benign", "198.51.100.2": "malicious"},
            dataset_id="unit-test",
        )


def test_benign_404_detector_output_scores_as_false_positive(tmp_path: Path) -> None:
    """An observed benign source IP detected for repeated 404s is counted as FP."""
    sys.path.insert(0, str(SRC_DIR))
    from evaluate_detection import run_evaluation

    events = tmp_path / "events.jsonl"
    detections = tmp_path / "detections.json"
    _write_events(events, ["192.168.1.10"] * 31)
    _write_detections(detections, ["192.168.1.10"])

    metrics = run_evaluation(events, detections, LABELS_FILE)
    assert metrics["fp"] == 1
    assert metrics["tn"] == 0
    assert metrics["false_positives"] == ["192.168.1.10"]


def test_evaluator_cli_writes_requested_report_path(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    detections = tmp_path / "detections.json"
    report_path = tmp_path / "reports" / "metrics.json"
    _write_events(events, ["185.220.101.42", "192.168.1.10"])
    _write_detections(detections, ["185.220.101.42"])

    result = subprocess.run(
        [
            sys.executable,
            str(SRC_DIR / "evaluate_detection.py"),
            "--events",
            str(events),
            "--detections",
            str(detections),
            "--labels",
            str(LABELS_FILE),
            "--output",
            str(report_path),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["tp"] == 1
    assert report["tn"] == 1
