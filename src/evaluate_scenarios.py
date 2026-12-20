"""Run deterministic synthetic scenarios through the production detector."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from bigdata_aggregator import DEFAULT_CONFIG_FILE, run_bigdata_aggregation
from evaluate_detection import _read_detected_ips, _read_jsonl_ips, evaluate_ip_level
from evaluation_scenarios import (
    ScenarioInput,
    generate_legacy_baseline,
    load_scenario_inputs,
    write_scenario_events,
)
from output_paths import (
    DEFAULT_OUTPUT_DIR,
    REPO_ROOT,
    atomic_write_text,
    ensure_distinct_paths,
    output_directory_lock,
    prepare_output_path,
    resolve_path,
)

DEFAULT_BASELINE_LABELS = REPO_ROOT / "evaluation" / "ground_truth.json"
LIMITATIONS = [
    "Scenarios are deterministic synthetic examples authored for this project.",
    "Scenario labels describe authored behavior and are not independently validated incident truth.",
    "Results do not estimate real-world SOC detection accuracy or prevalence.",
    "The metric unit is a source IP within one scenario, not an event or incident.",
]


def _metrics_from_counts(tp: int, fp: int, tn: int, fn: int) -> dict[str, float | None]:
    """Use null when a metric denominator is absent; otherwise use standard ratios."""
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1_denominator = 2 * tp + fp + fn
    f1 = 2 * tp / f1_denominator if f1_denominator else None
    return {"precision": precision, "recall": recall, "f1": f1}


def _summarize_counts(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        **_metrics_from_counts(tp, fp, tn, fn),
    }


def _aggregate_scenario_counts(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Sum scenario confusion counts before calculating aggregate metrics."""
    totals = {
        key: sum(result["confusion"][key] for result in results)
        for key in ("tp", "fp", "tn", "fn")
    }
    return _summarize_counts(**totals)


def _evaluate_scenario(
    scenario: ScenarioInput,
    workspace: Path,
    config_file: Path,
) -> dict[str, Any]:
    scenario_dir = workspace / scenario.definition.scenario_id
    scenario_dir.mkdir(parents=True, exist_ok=True)
    events_path = scenario_dir / "events.jsonl"
    detections_path = scenario_dir / "detections.json"

    if scenario.definition.kind == "legacy_baseline":
        event_count = generate_legacy_baseline(events_path)
    else:
        write_scenario_events(events_path, scenario.events)
        event_count = len(scenario.events)

    observed_ips = _read_jsonl_ips(events_path)
    if observed_ips != set(scenario.labels):
        missing = sorted(observed_ips - set(scenario.labels))
        unobserved = sorted(set(scenario.labels) - observed_ips)
        raise ValueError(
            f"Scenario {scenario.definition.scenario_id!r} ground truth does not "
            f"match observed IPs; missing={missing}, unobserved={unobserved}"
        )

    run_bigdata_aggregation(events_path, detections_path, config_file)
    detected_ips = _read_detected_ips(detections_path)
    evaluation = evaluate_ip_level(
        observed_ips,
        detected_ips,
        scenario.labels,
        dataset_id=scenario.definition.scenario_id,
    )
    counts = _summarize_counts(
        evaluation["tp"], evaluation["fp"], evaluation["tn"], evaluation["fn"]
    )
    return {
        "scenario_id": scenario.definition.scenario_id,
        "description": scenario.definition.description,
        "seed": scenario.definition.seed,
        "event_count": event_count,
        "evaluated_source_ip_count": evaluation["observed_ip_count"],
        "confusion": counts,
        "false_positives": evaluation["false_positives"],
        "false_negatives": evaluation["false_negatives"],
    }


def run_scenario_evaluation(
    workspace: str | Path,
    config_file: str | Path = DEFAULT_CONFIG_FILE,
    baseline_labels_file: str | Path = DEFAULT_BASELINE_LABELS,
) -> dict[str, Any]:
    """Run all defined scenarios using actual aggregation and detection output."""
    workspace_path = Path(workspace)
    workspace_path.mkdir(parents=True, exist_ok=True)
    config_path = Path(config_file)
    scenario_inputs = load_scenario_inputs(baseline_labels_file=baseline_labels_file)

    # Keep console output concise while allowing exceptions and failures through.
    results = []
    with redirect_stdout(io.StringIO()):
        for scenario in scenario_inputs:
            results.append(_evaluate_scenario(scenario, workspace_path, config_path))

    legacy_baseline = next(
        result for result in results if result["scenario_id"] == "baseline"
    )
    new_scenarios = [
        result for result in results if result["scenario_id"] != "baseline"
    ]
    new_scenarios_aggregate = _aggregate_scenario_counts(new_scenarios)
    aggregate = _aggregate_scenario_counts(results)
    config_bytes = config_path.read_bytes()
    report = {
        "evaluation_type": "scenario_based_synthetic_detection_evaluation",
        "evaluation_unit": "source_ip_within_scenario",
        "metric_undefined_value": None,
        "metric_undefined_reason": (
            "Precision is null with zero predicted positives, recall is null with "
            "zero actual positives, and F1 is null when its denominator is zero."
        ),
        "configuration": {
            "path": config_path.name,
            "sha256": hashlib.sha256(config_bytes).hexdigest(),
        },
        "scenarios": results,
        "legacy_baseline": {
            "scenario_id": legacy_baseline["scenario_id"],
            "event_count": legacy_baseline["event_count"],
            "evaluated_source_ip_count": legacy_baseline["evaluated_source_ip_count"],
            "confusion": legacy_baseline["confusion"],
        },
        "new_scenarios_aggregate": {
            "scenario_count": len(new_scenarios),
            "event_count": sum(result["event_count"] for result in new_scenarios),
            "evaluated_source_ip_count": sum(
                result["evaluated_source_ip_count"] for result in new_scenarios
            ),
            "confusion": new_scenarios_aggregate,
        },
        "aggregate": {
            "scenario_count": len(results),
            "event_count": sum(result["event_count"] for result in results),
            "evaluated_source_ip_count": sum(
                result["evaluated_source_ip_count"] for result in results
            ),
            "confusion": aggregate,
        },
        "limitations": LIMITATIONS,
    }
    return report


def _format_metric(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _print_summary(report: dict[str, Any]) -> None:
    print("Scenario-based synthetic detection evaluation")
    print("Metric unit: source IP within scenario; undefined metrics are null.")
    for scenario in report["scenarios"]:
        counts = scenario["confusion"]
        prefix = (
            "Legacy baseline" if scenario["scenario_id"] == "baseline" else "Scenario"
        )
        print(
            f"- {prefix} {scenario['scenario_id']}: events={scenario['event_count']} "
            f"IPs={scenario['evaluated_source_ip_count']} "
            f"TP={counts['tp']} FP={counts['fp']} TN={counts['tn']} FN={counts['fn']} "
            f"P={_format_metric(counts['precision'])} "
            f"R={_format_metric(counts['recall'])} F1={_format_metric(counts['f1'])}"
        )
        if scenario["false_positives"]:
            print(f"  false positives: {', '.join(scenario['false_positives'])}")
        if scenario["false_negatives"]:
            print(f"  false negatives: {', '.join(scenario['false_negatives'])}")
    new_aggregate = report["new_scenarios_aggregate"]["confusion"]
    print(
        "New scenario-suite aggregate (excluding legacy baseline): "
        f"TP={new_aggregate['tp']} FP={new_aggregate['fp']} "
        f"TN={new_aggregate['tn']} FN={new_aggregate['fn']} "
        f"P={_format_metric(new_aggregate['precision'])} "
        f"R={_format_metric(new_aggregate['recall'])} "
        f"F1={_format_metric(new_aggregate['f1'])}"
    )
    aggregate = report["aggregate"]["confusion"]
    print(
        "Combined aggregate (including legacy baseline): "
        f"TP={aggregate['tp']} FP={aggregate['fp']} TN={aggregate['tn']} "
        f"FN={aggregate['fn']} P={_format_metric(aggregate['precision'])} "
        f"R={_format_metric(aggregate['recall'])} F1={_format_metric(aggregate['f1'])}"
    )
    for limitation in report["limitations"]:
        print(f"Limitation: {limitation}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run deterministic scenarios through the actual detection pipeline"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_DIR / "scenario_evaluation.json"),
        help="Machine-readable evaluation report path",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_FILE),
        help="Detection threshold configuration used for every scenario",
    )
    args = parser.parse_args()

    output_path = resolve_path(args.output)
    for input_path, role in (
        (args.config, "threshold configuration"),
        (DEFAULT_BASELINE_LABELS, "baseline ground truth"),
    ):
        ensure_distinct_paths(
            input_path, output_path, operation=f"Scenario report vs {role}"
        )
    output_path = prepare_output_path(output_path)
    with output_directory_lock(output_path.parent):
        with tempfile.TemporaryDirectory(prefix="soc-scenario-evaluation-") as temp_dir:
            report = run_scenario_evaluation(temp_dir, args.config)
        atomic_write_text(
            output_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        )
        _print_summary(report)
        print(f"Report saved to {output_path}")


if __name__ == "__main__":
    main()
