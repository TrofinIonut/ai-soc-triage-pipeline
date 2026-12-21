"""Repeated, deterministic offline benchmarks for generation and detection."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT_DISCOVERY_PATH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DISCOVERY_PATH))

from src.output_paths import (
    DEFAULT_OUTPUT_DIR,
    REPO_ROOT,
    atomic_write_text,
    output_directory_lock,
    resolve_path,
)

ROOT = REPO_ROOT
THRESHOLDS_PATH = ROOT / "config" / "thresholds.json"
DEFAULT_EVENT_SIZES = [1_000, 10_000, 50_000]
DEFAULT_REPEATS = 3
DEFAULT_WARMUPS = 1
BENCHMARK_REPORT_NAME = "benchmark_report.json"


class BenchmarkStageError(RuntimeError):
    """A benchmark child process failed with contextual path information."""

    def __init__(self, stage: str, returncode: int, details: str) -> None:
        super().__init__(
            f"Benchmark {stage} failed (exit code {returncode}): {details}"
        )
        self.returncode = returncode


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return parsed


def _nonnegative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be a non-negative integer")
    return parsed


def _configuration_metadata(config_path: Path) -> dict[str, str]:
    resolved_path = config_path.resolve()
    try:
        display_path = resolved_path.relative_to(ROOT).as_posix()
    except ValueError:
        display_path = "external configuration"
    return {
        "thresholds_path": display_path,
        "thresholds_sha256": hashlib.sha256(resolved_path.read_bytes()).hexdigest(),
    }


def _run_stage(
    stage: str, command: list[str], *, input_path: Path | None, output_path: Path
) -> None:
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise RuntimeError(
            f"Could not start benchmark {stage}; input={input_path}, "
            f"output={output_path}: {exc}"
        ) from exc
    if result.returncode:
        stderr = result.stderr.strip() or "(child process produced no stderr)"
        stdout = result.stdout.strip()
        details = f"input={input_path}, output={output_path}\n{stderr}"
        if stdout:
            details += f"\nstdout:\n{stdout}"
        raise BenchmarkStageError(stage, result.returncode, details)


def _run_once(event_count: int, output_dir: Path, seed: int) -> dict[str, Any]:
    """Run the actual generator and detector in a fresh directory."""
    with tempfile.TemporaryDirectory(
        prefix="benchmark-sample-", dir=output_dir
    ) as work:
        work_dir = Path(work).resolve()
        events = work_dir / "events.jsonl"
        profiles = work_dir / "profiles.json"

        total_start = time.perf_counter()
        generation_start = time.perf_counter()
        _run_stage(
            "generation",
            [
                sys.executable,
                str(ROOT / "src" / "generate_logs.py"),
                "--output",
                str(events),
                "--events",
                str(event_count),
                "--seed",
                str(seed),
            ],
            input_path=None,
            output_path=events,
        )
        generation_seconds = time.perf_counter() - generation_start

        aggregation_start = time.perf_counter()
        _run_stage(
            "aggregation and detection",
            [
                sys.executable,
                str(ROOT / "src" / "bigdata_aggregator.py"),
                "--input",
                str(events),
                "--output",
                str(profiles),
                "--config",
                str(THRESHOLDS_PATH),
            ],
            input_path=events,
            output_path=profiles,
        )
        aggregation_seconds = time.perf_counter() - aggregation_start
        total_seconds = time.perf_counter() - total_start

        try:
            alerts = json.loads(profiles.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Reading benchmark profiles from {profiles} failed: {exc}"
            ) from exc

    return {
        "generation_seconds": generation_seconds,
        "aggregation_detection_seconds": aggregation_seconds,
        "total_pipeline_seconds": total_seconds,
        "generation_events_per_second": event_count / generation_seconds,
        "aggregation_detection_events_per_second": event_count / aggregation_seconds,
        "total_pipeline_events_per_second": event_count / total_seconds,
        "alerts": len(alerts),
    }


def _summary(values: list[float]) -> dict[str, float | None]:
    return {
        "mean": round(statistics.mean(values), 6),
        "median": round(statistics.median(values), 6),
        "standard_deviation": round(statistics.stdev(values), 6)
        if len(values) > 1
        else None,
        "minimum": round(min(values), 6),
        "maximum": round(max(values), 6),
    }


def _benchmark_workload(
    event_count: int, output_dir: Path, seed: int, repeats: int, warmups: int
) -> dict[str, Any]:
    for _ in range(warmups):
        _run_once(event_count, output_dir, seed)

    measurements = []
    for repeat_index in range(1, repeats + 1):
        measured = _run_once(event_count, output_dir, seed)
        measurements.append({"repeat": repeat_index, "seed": seed, **measured})

    metric_names = [
        "generation_seconds",
        "aggregation_detection_seconds",
        "total_pipeline_seconds",
        "generation_events_per_second",
        "aggregation_detection_events_per_second",
        "total_pipeline_events_per_second",
    ]
    summaries = {
        metric: _summary([measurement[metric] for measurement in measurements])
        for metric in metric_names
    }
    return {
        "event_count": event_count,
        "seed": seed,
        "repeat_count": repeats,
        "warmup_count": warmups,
        "measurements": measurements,
        "summary": summaries,
    }


def benchmark(
    volumes: list[int],
    output_dir: Path,
    seed: int,
    repeats: int = DEFAULT_REPEATS,
    warmups: int = DEFAULT_WARMUPS,
) -> dict[str, Any]:
    if repeats <= 0:
        raise ValueError("repeats must be a positive integer")
    if warmups < 0:
        raise ValueError("warmups must be a non-negative integer")
    if not volumes or any(volume <= 0 for volume in volumes):
        raise ValueError("event sizes must all be positive integers")

    resolved_output_dir = resolve_path(output_dir)
    with output_directory_lock(resolved_output_dir):
        workloads = [
            _benchmark_workload(volume, resolved_output_dir, seed, repeats, warmups)
            for volume in volumes
        ]
        measured_runs = [
            {
                "events": workload["event_count"],
                "seed": measurement["seed"],
                "repeat": measurement["repeat"],
                "generation_seconds": measurement["generation_seconds"],
                "aggregation_and_detection_seconds": measurement[
                    "aggregation_detection_seconds"
                ],
                "total_pipeline_seconds": measurement["total_pipeline_seconds"],
                "events_per_second": measurement[
                    "aggregation_detection_events_per_second"
                ],
                "alerts": measurement["alerts"],
            }
            for workload in workloads
            for measurement in workload["measurements"]
        ]
        report = {
            "benchmark_type": "synthetic_offline",
            "schema_version": 1,
            "created_at_utc": datetime.now(UTC).isoformat(),
            "environment": {
                "python_version": platform.python_version(),
                "platform": platform.platform(),
                "system": platform.system(),
                "machine": platform.machine(),
            },
            "configuration": {
                "seed": seed,
                "repeat_count": repeats,
                "warmup_count": warmups,
                "event_sizes": volumes,
                **_configuration_metadata(THRESHOLDS_PATH),
                "memory_metrics_included": False,
            },
            "limitations": "Synthetic local timings do not establish production scalability.",
            "methodology_notes": [
                "Synthetic local timings are machine-dependent and do not establish production scalability.",
                "Stage timings include child-process startup and output writing; total pipeline time is measured around both stages.",
                "Each measured repetition uses a fresh temporary directory; operating-system caches may still affect timings.",
                "Memory profiling is omitted because no existing cross-platform process-memory measurement mechanism is configured.",
            ],
            "runs": measured_runs,
            "workloads": workloads,
        }
        atomic_write_text(
            resolved_output_dir / BENCHMARK_REPORT_NAME,
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        )
    return report


def _print_summary(report: dict[str, Any]) -> None:
    print(
        "Repeated offline benchmark (mean seconds; stage timing includes child startup):",
        file=sys.stderr,
    )
    print(
        "events | generation mean (sd) | detection mean (sd) | total mean (sd) | detection events/s",
        file=sys.stderr,
    )
    for workload in report["workloads"]:
        summary = workload["summary"]
        generation = summary["generation_seconds"]
        detection = summary["aggregation_detection_seconds"]
        total = summary["total_pipeline_seconds"]
        throughput = summary["aggregation_detection_events_per_second"]
        generation_sd = generation["standard_deviation"]
        detection_sd = detection["standard_deviation"]
        total_sd = total["standard_deviation"]
        print(
            f"{workload['event_count']:>6} | "
            f"{generation['mean']:.3f} ({generation_sd if generation_sd is not None else 'n/a'}) | "
            f"{detection['mean']:.3f} ({detection_sd if detection_sd is not None else 'n/a'}) | "
            f"{total['mean']:.3f} ({total_sd if total_sd is not None else 'n/a'}) | "
            f"{throughput['mean']:.1f}",
            file=sys.stderr,
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark synthetic generation and local detection; never calls Gemini."
    )
    parser.add_argument(
        "--events",
        nargs="+",
        type=_positive_int,
        default=DEFAULT_EVENT_SIZES,
        help="Event-count workloads (default: 1000 10000 50000)",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--repeats",
        type=_positive_int,
        default=DEFAULT_REPEATS,
        help="Measured runs per workload (default: 3)",
    )
    parser.add_argument(
        "--warmups",
        type=_nonnegative_int,
        default=DEFAULT_WARMUPS,
        help="Unreported warm-up runs per workload (default: 1)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR / "benchmarks"),
        help="Directory for the atomic JSON report and temporary benchmark files",
    )
    args = parser.parse_args()
    try:
        report = benchmark(
            args.events,
            Path(args.output_dir),
            args.seed,
            repeats=args.repeats,
            warmups=args.warmups,
        )
    except BenchmarkStageError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(exc.returncode) from exc
    _print_summary(report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(
        f"Benchmark JSON saved to {resolve_path(args.output_dir) / BENCHMARK_REPORT_NAME}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
