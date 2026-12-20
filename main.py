import argparse
import json
import logging
import math
import os
import subprocess
import sys
import time

from src.output_paths import (
    DEFAULT_OUTPUT_DIR,
    REPO_ROOT,
    atomic_write_text,
    output_directory_lock,
    prepare_output_path,
    resolve_path,
)

STAGES = [
    (
        "Stage 1/3: Security Telemetry Generation",
        str(REPO_ROOT / "src" / "generate_logs.py"),
    ),
    (
        "Stage 2/3: DuckDB OLAP Log Reduction",
        str(REPO_ROOT / "src" / "bigdata_aggregator.py"),
    ),
    (
        "Stage 3/3: AI SOC Threat Triage (MITRE ATT&CK)",
        str(REPO_ROOT / "src" / "ai_triage_agent.py"),
    ),
]

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("soc-pipeline")


def _run_pipeline_locked(
    output_dir: str | os.PathLike[str],
    events: int = 50000,
    seed: int = 42,
    start_time: str | None = None,
    skip_ai: bool = False,
    request_timeout: int = 25,
    max_attempts: int = 2,
    retry_delay: float = 1.0,
    profile_delay: float = 6.0,
) -> int:
    if not math.isfinite(request_timeout) or request_timeout <= 0:
        raise ValueError("--request-timeout must be finite and positive")
    if max_attempts < 1:
        raise ValueError("--max-attempts must be at least one")
    if not math.isfinite(retry_delay) or retry_delay < 0:
        raise ValueError("--retry-delay must be finite and non-negative")
    if not math.isfinite(profile_delay) or profile_delay < 0:
        raise ValueError("--profile-delay must be finite and non-negative")
    start_total = time.perf_counter()
    print("=" * 60)
    print("  AI-DRIVEN SOC TRIAGE & BIG DATA LOG REDUCTION PIPELINE")
    print("=" * 60)

    gen_args = [
        sys.executable,
        STAGES[0][1],
        "--output",
        os.path.join(output_dir, "raw_security_logs.jsonl"),
        "--events",
        str(events),
        "--seed",
        str(seed),
    ]
    if start_time:
        gen_args += ["--start-time", start_time]

    agg_args = [
        sys.executable,
        STAGES[1][1],
        "--input",
        os.path.join(output_dir, "raw_security_logs.jsonl"),
        "--output",
        os.path.join(output_dir, "suspicious_profiles.json"),
        "--config",
        str(REPO_ROOT / "config" / "thresholds.json"),
    ]

    stage_commands = [
        (STAGES[0][0], gen_args),
        (STAGES[1][0], agg_args),
        (
            "Stage 2 evaluation: synthetic ground truth",
            [
                sys.executable,
                str(REPO_ROOT / "src" / "evaluate_detection.py"),
                "--events",
                os.path.join(output_dir, "raw_security_logs.jsonl"),
                "--detections",
                os.path.join(output_dir, "suspicious_profiles.json"),
                "--output",
                os.path.join(output_dir, "evaluation_report.json"),
            ],
        ),
    ]

    if not skip_ai:
        stage_commands.append(
            (
                STAGES[2][0],
                [
                    sys.executable,
                    STAGES[2][1],
                    "--input",
                    os.path.join(output_dir, "suspicious_profiles.json"),
                    "--output",
                    os.path.join(output_dir, "triage_report.json"),
                    "--request-timeout",
                    str(request_timeout),
                    "--max-attempts",
                    str(max_attempts),
                    "--retry-delay",
                    str(retry_delay),
                    "--profile-delay",
                    str(profile_delay),
                ],
            )
        )

    timings: dict[str, float] = {}
    stage_results: dict[str, int] = {}
    for title, cmd in stage_commands:
        script_path = cmd[1]
        if not os.path.exists(script_path):
            raise FileNotFoundError(f"Missing pipeline module: {script_path}")

        print(f"\n>>> {title}")
        stage_start = time.perf_counter()
        result = subprocess.run(cmd, check=False)
        elapsed = time.perf_counter() - stage_start
        timings[title] = round(elapsed, 6)
        if result.returncode != 0:
            log.error(f"Stage failed with exit code {result.returncode}: {title}")
            return result.returncode
        print(f"[DONE] Completed in {elapsed:.2f}s")
        if title == STAGES[1][0]:
            with open(
                agg_args[agg_args.index("--output") + 1], encoding="utf-8"
            ) as file:
                stage_results["alerts_generated"] = len(json.load(file))

    total_elapsed = time.perf_counter() - start_total
    event_path = os.path.join(output_dir, "raw_security_logs.jsonl")
    event_count = 0
    if os.path.exists(event_path):
        with open(event_path, encoding="utf-8") as event_file:
            event_count = sum(1 for line in event_file if line.strip())
    metrics_path = prepare_output_path(os.path.join(output_dir, "run_metrics.json"))
    atomic_write_text(
        metrics_path,
        json.dumps(
            {
                "stage_durations_seconds": timings,
                "total_duration_seconds": round(total_elapsed, 6),
                "events_processed": event_count,
                "events_per_second": round(event_count / total_elapsed, 2)
                if total_elapsed
                else 0,
                **stage_results,
                "ai_triage_enabled": not skip_ai,
            },
            indent=2,
        )
        + "\n",
    )
    print("\n" + "=" * 60)
    print(f"[SUCCESS] Full pipeline finished in {total_elapsed:.2f}s")
    print(f"Output directory: {os.path.abspath(output_dir)}")
    print("=" * 60)
    return 0


def run_pipeline(
    output_dir: str | os.PathLike[str] = DEFAULT_OUTPUT_DIR,
    events: int = 50000,
    seed: int = 42,
    start_time: str | None = None,
    skip_ai: bool = False,
    request_timeout: int = 25,
    max_attempts: int = 2,
    retry_delay: float = 1.0,
    profile_delay: float = 6.0,
) -> int:
    """Resolve output paths once and serialize runs targeting the same directory."""
    resolved_output_dir = resolve_path(output_dir)
    with output_directory_lock(resolved_output_dir):
        return _run_pipeline_locked(
            resolved_output_dir,
            events=events,
            seed=seed,
            start_time=start_time,
            skip_ai=skip_ai,
            request_timeout=request_timeout,
            max_attempts=max_attempts,
            retry_delay=retry_delay,
            profile_delay=profile_delay,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the SOC triage pipeline")
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Directory for pipeline outputs",
    )
    parser.add_argument(
        "--events", type=int, default=50000, help="Total events to generate"
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument(
        "--start-time", default=None, help="Fixed UTC start timestamp (ISO 8601)"
    )
    parser.add_argument(
        "--skip-ai",
        action="store_true",
        help="Skip Stage 3 (AI triage) when no API key is available",
    )
    parser.add_argument(
        "--request-timeout",
        type=int,
        default=25,
        help="Gemini HTTP request timeout in seconds (default: 25)",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=2,
        help="Maximum application attempts per model (default: 2)",
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=1.0,
        help="Delay in seconds between retry rounds (default: 1)",
    )
    parser.add_argument(
        "--profile-delay",
        type=float,
        default=6.0,
        help="Delay in seconds between profiles (default: 6)",
    )
    args = parser.parse_args()

    sys.exit(
        run_pipeline(
            output_dir=args.output_dir,
            events=args.events,
            seed=args.seed,
            start_time=args.start_time,
            skip_ai=args.skip_ai,
            request_timeout=args.request_timeout,
            max_attempts=args.max_attempts,
            retry_delay=args.retry_delay,
            profile_delay=args.profile_delay,
        )
    )


if __name__ == "__main__":
    main()
