"""Reproducible offline generator + DuckDB benchmark at multiple event volumes."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT_DISCOVERY_PATH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DISCOVERY_PATH))

from src.output_paths import (
    DEFAULT_OUTPUT_DIR,
    REPO_ROOT,
    ensure_distinct_paths,
    output_directory_lock,
    resolve_path,
)

ROOT = REPO_ROOT


class BenchmarkStageError(RuntimeError):
    """A benchmark child process failed with contextual path information."""

    def __init__(self, stage: str, returncode: int, details: str) -> None:
        super().__init__(
            f"Benchmark {stage} failed (exit code {returncode}): {details}"
        )
        self.returncode = returncode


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


def benchmark(volumes: list[int], output_dir: Path, seed: int) -> list[dict]:
    resolved_output_dir = resolve_path(output_dir)
    with output_directory_lock(resolved_output_dir):
        return _benchmark_locked(volumes, resolved_output_dir, seed)


def _benchmark_locked(volumes: list[int], output_dir: Path, seed: int) -> list[dict]:
    output_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for volume in volumes:
        events = output_dir / f"events_{volume}.jsonl"
        profiles = output_dir / f"profiles_{volume}.json"
        events, profiles = ensure_distinct_paths(
            events, profiles, operation=f"Benchmark volume {volume}"
        )
        generation_start = time.perf_counter()
        _run_stage(
            "generation",
            [
                sys.executable,
                str(ROOT / "src" / "generate_logs.py"),
                "--output",
                str(events),
                "--events",
                str(volume),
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
            ],
            input_path=events,
            output_path=profiles,
        )
        aggregation_seconds = time.perf_counter() - aggregation_start
        try:
            alerts = json.loads(profiles.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Reading benchmark profiles from {profiles} failed: {exc}"
            ) from exc
        results.append(
            {
                "events": volume,
                "seed": seed,
                "generation_seconds": round(generation_seconds, 6),
                "aggregation_and_detection_seconds": round(aggregation_seconds, 6),
                "events_per_second": round(volume / aggregation_seconds, 2),
                "alerts": len(alerts),
            }
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", nargs="+", type=int, default=[1000, 10000, 50000])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR / "benchmarks"))
    args = parser.parse_args()
    try:
        results = benchmark(args.events, Path(args.output_dir), args.seed)
    except BenchmarkStageError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(exc.returncode) from exc
    print(
        json.dumps(
            {
                "benchmark_type": "synthetic_offline",
                "limitations": "Synthetic local timings do not establish production scalability.",
                "runs": results,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
