"""Reproducible offline generator + DuckDB benchmark at multiple event volumes."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def benchmark(volumes: list[int], output_dir: Path, seed: int) -> list[dict]:
    output_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for volume in volumes:
        events = output_dir / f"events_{volume}.jsonl"
        profiles = output_dir / f"profiles_{volume}.json"
        generation_start = time.perf_counter()
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "src/generate_logs.py"),
                "--output",
                str(events),
                "--events",
                str(volume),
                "--seed",
                str(seed),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        generation_seconds = time.perf_counter() - generation_start
        aggregation_start = time.perf_counter()
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "src/bigdata_aggregator.py"),
                "--input",
                str(events),
                "--output",
                str(profiles),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        aggregation_seconds = time.perf_counter() - aggregation_start
        alerts = json.loads(profiles.read_text(encoding="utf-8"))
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
    parser.add_argument("--output-dir", default="output/benchmarks")
    args = parser.parse_args()
    results = benchmark(args.events, Path(args.output_dir), args.seed)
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
