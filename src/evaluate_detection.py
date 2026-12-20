"""Evaluate source-IP detections against explicit synthetic ground-truth labels."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from output_paths import (
    REPO_ROOT,
    atomic_write_text,
    ensure_distinct_paths,
    resolve_path,
)

DEFAULT_LABELS_FILE = REPO_ROOT / "evaluation" / "ground_truth.json"


def _read_jsonl_ips(events_file: str | Path) -> set[str]:
    observed_ips: set[str] = set()
    with Path(events_file).open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON in {events_file} at line {line_number}: {exc}"
                ) from exc
            if not isinstance(record, dict):
                raise TypeError(
                    f"Invalid event in {events_file} at line {line_number}: "
                    "expected an object."
                )
            src_ip = record.get("src_ip")
            if not isinstance(src_ip, str) or not src_ip.strip():
                raise ValueError(
                    f"Invalid event in {events_file} at line {line_number}: "
                    "src_ip must be a non-empty string."
                )
            observed_ips.add(src_ip)
    return observed_ips


def _read_detected_ips(detections_file: str | Path) -> set[str]:
    try:
        profiles = json.loads(Path(detections_file).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid detection JSON in {detections_file}: {exc}") from exc
    if not isinstance(profiles, list):
        raise TypeError(f"Detection file must contain a JSON list: {detections_file}")

    detected_ips: set[str] = set()
    for index, profile in enumerate(profiles):
        if not isinstance(profile, dict):
            raise TypeError(f"Detection at index {index} must be a JSON object.")
        src_ip = profile.get("src_ip")
        if not isinstance(src_ip, str) or not src_ip.strip():
            raise ValueError(
                f"Detection at index {index} must contain a non-empty src_ip."
            )
        detected_ips.add(src_ip)
    return detected_ips


def _read_label_dataset(labels_file: str | Path) -> dict[str, Any]:
    try:
        dataset = json.loads(Path(labels_file).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid ground-truth JSON in {labels_file}: {exc}") from exc
    if not isinstance(dataset, dict):
        raise TypeError("Ground-truth file must contain a JSON object.")

    labels = dataset.get("labels")
    if not isinstance(labels, dict):
        raise TypeError("Ground-truth 'labels' must be an object.")
    if not labels:
        raise ValueError("Ground-truth file must contain a non-empty 'labels' object.")
    for src_ip, entry in labels.items():
        if not isinstance(src_ip, str) or not src_ip.strip():
            raise ValueError("Ground-truth labels must use non-empty source IP keys.")
        if not isinstance(entry, dict):
            raise TypeError(
                f"Ground-truth label entry for {src_ip!r} must be an object."
            )
        label = entry.get("label")
        if not isinstance(label, str) or label not in {"benign", "malicious"}:
            raise ValueError(
                f"Ground-truth label for {src_ip!r} must be 'benign' or 'malicious'."
            )
    if (
        not isinstance(dataset.get("dataset_id"), str)
        or not dataset["dataset_id"].strip()
    ):
        raise ValueError("Ground-truth file must include a non-empty dataset_id.")
    limitations = dataset.get("limitations", [])
    if not isinstance(limitations, list) or not all(
        isinstance(item, str) for item in limitations
    ):
        raise ValueError("Ground-truth limitations must be a list of strings.")
    return dataset


def evaluate_ip_level(
    observed_ips: set[str],
    detected_ips: set[str],
    labels: dict[str, str],
    *,
    dataset_id: str,
    limitations: list[str] | None = None,
) -> dict[str, Any]:
    """Calculate confusion metrics over labeled IPs observed in the event file."""
    unlabeled = observed_ips - set(labels)
    if unlabeled:
        raise ValueError(
            f"Ground truth is missing labels for observed IPs: {sorted(unlabeled)}"
        )
    unobserved_detections = detected_ips - observed_ips
    if unobserved_detections:
        raise ValueError(
            "Detection output includes IPs absent from the evaluated event file: "
            f"{sorted(unobserved_detections)}"
        )
    invalid_labels = {
        src_ip: label
        for src_ip, label in labels.items()
        if not isinstance(label, str) or label not in {"benign", "malicious"}
    }
    if invalid_labels:
        raise ValueError(f"Unsupported ground-truth labels: {invalid_labels}")

    observed_malicious = {
        src_ip for src_ip in observed_ips if labels[src_ip] == "malicious"
    }
    observed_benign = {src_ip for src_ip in observed_ips if labels[src_ip] == "benign"}
    true_positives = detected_ips & observed_malicious
    false_positives = detected_ips & observed_benign
    false_negatives = observed_malicious - detected_ips
    true_negatives = observed_benign - detected_ips

    tp = len(true_positives)
    fp = len(false_positives)
    tn = len(true_negatives)
    fn = len(false_negatives)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    return {
        "evaluation_type": "synthetic_ground_truth_evaluation",
        "dataset_id": dataset_id,
        "evaluation_unit": "source_ip",
        "observed_ip_count": len(observed_ips),
        "true_positives": sorted(true_positives),
        "false_positives": sorted(false_positives),
        "false_negatives": sorted(false_negatives),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "limitations": limitations or [],
    }


def run_evaluation(
    events_file: str | Path,
    detections_file: str | Path,
    labels_file: str | Path = DEFAULT_LABELS_FILE,
) -> dict[str, Any]:
    dataset = _read_label_dataset(labels_file)
    label_map = {src_ip: entry["label"] for src_ip, entry in dataset["labels"].items()}
    return evaluate_ip_level(
        _read_jsonl_ips(events_file),
        _read_detected_ips(detections_file),
        label_map,
        dataset_id=dataset["dataset_id"],
        limitations=dataset.get("limitations", []),
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate detected IPs against explicit synthetic ground-truth labels"
    )
    parser.add_argument("--events", required=True, help="Evaluated telemetry JSONL")
    parser.add_argument(
        "--detections", required=True, help="Aggregator suspicious profile JSON"
    )
    parser.add_argument(
        "--labels",
        default=str(DEFAULT_LABELS_FILE),
        help="Independent ground-truth label JSON",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional JSON report path; otherwise print the report to stdout",
    )
    args = parser.parse_args()

    report = run_evaluation(args.events, args.detections, args.labels)
    report_json = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        output_path = resolve_path(args.output)
        for input_path, role in (
            (args.events, "events"),
            (args.detections, "detections"),
            (args.labels, "ground truth"),
        ):
            ensure_distinct_paths(
                input_path, output_path, operation=f"Evaluation report vs {role}"
            )
        atomic_write_text(output_path, report_json)
        print(f"[OK] Evaluation report saved to {output_path}")
    print(report_json, end="")


if __name__ == "__main__":
    main()
