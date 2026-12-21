"""Path resolution and shared lock integration tests for orchestrated runs."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_main_pipeline_runs_from_outside_repository_with_relative_output_dir(
    tmp_path: Path,
) -> None:
    output_dir = Path("nested pipeline output")
    result = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "main.py"),
            "--skip-ai",
            "--events",
            "50",
            "--output-dir",
            str(output_dir),
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    resolved_output = tmp_path / output_dir
    assert (resolved_output / "raw_security_logs.jsonl").is_file()
    assert (resolved_output / "suspicious_profiles.json").is_file()
    assert (resolved_output / "evaluation_report.json").is_file()
    assert (resolved_output / "run_metrics.json").is_file()
    assert not (resolved_output / ".ai-soc-triage.lock").exists()


def test_benchmark_runs_from_outside_repository_with_relative_output_dir(
    tmp_path: Path,
) -> None:
    output_dir = Path("nested benchmark output")
    result = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_benchmarks.py"),
            "--events",
            "5",
            "--repeats",
            "2",
            "--warmups",
            "1",
            "--output-dir",
            str(output_dir),
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    resolved_output = tmp_path / output_dir
    report_path = resolved_output / "benchmark_report.json"
    assert report_path.is_file()
    assert not (resolved_output / ".ai-soc-triage.lock").exists()
    report = json.loads(result.stdout)
    assert report_path.read_text(encoding="utf-8") == result.stdout
    assert report["configuration"]["repeat_count"] == 2
    assert report["configuration"]["warmup_count"] == 1
    assert report["workloads"][0]["event_count"] == 5
    assert len(report["workloads"][0]["measurements"]) == 2
    assert len(report["runs"]) == 2
    assert report["runs"][0]["events"] == 5
    assert list(resolved_output.glob("benchmark-sample-*")) == []


def test_main_and_benchmark_share_the_same_output_lock(tmp_path: Path) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import main
    from benchmarks.run_benchmarks import benchmark
    from output_paths import OUTPUT_DIRECTORY_LOCK_NAME

    output_dir = tmp_path / "locked"
    output_dir.mkdir()
    lock_path = output_dir / OUTPUT_DIRECTORY_LOCK_NAME
    lock_path.write_text('{"pid":999999}\n', encoding="utf-8")

    with pytest.raises(RuntimeError, match="already locked"):
        main.run_pipeline(output_dir=output_dir, events=5, skip_ai=True)
    with pytest.raises(RuntimeError, match="already locked"):
        benchmark([5], output_dir, seed=42)
    assert lock_path.read_text(encoding="utf-8") == '{"pid":999999}\n'


def test_internal_paths_are_repository_anchored() -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import main
    from ai_triage_agent import DEFAULT_INPUT_FILE, DEFAULT_OUTPUT_FILE
    from bigdata_aggregator import DEFAULT_CONFIG_FILE
    from bigdata_aggregator import DEFAULT_INPUT_FILE as RAW_INPUT
    from generate_logs import DEFAULT_OUTPUT_FILE as RAW_OUTPUT
    from output_paths import DEFAULT_OUTPUT_DIR

    assert DEFAULT_OUTPUT_DIR == REPO_ROOT / "output"
    assert DEFAULT_CONFIG_FILE == REPO_ROOT / "config" / "thresholds.json"
    assert RAW_INPUT == REPO_ROOT / "output" / "raw_security_logs.jsonl"
    assert RAW_OUTPUT == REPO_ROOT / "output" / "raw_security_logs.jsonl"
    assert DEFAULT_INPUT_FILE == REPO_ROOT / "output" / "suspicious_profiles.json"
    assert DEFAULT_OUTPUT_FILE == REPO_ROOT / "output" / "triage_report.json"
    assert all(Path(script).is_absolute() for _, script in main.STAGES)


def test_benchmark_child_failure_reports_stage_paths_and_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from benchmarks import run_benchmarks

    def failed_child(*_args, **_kwargs) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["child"], returncode=7, stdout="child output", stderr="input rejected"
        )

    monkeypatch.setattr(run_benchmarks.subprocess, "run", failed_child)
    input_path = tmp_path / "events.jsonl"
    output_path = tmp_path / "profiles.json"
    with pytest.raises(run_benchmarks.BenchmarkStageError) as caught:
        run_benchmarks._run_stage(
            "aggregation and detection",
            ["child"],
            input_path=input_path,
            output_path=output_path,
        )
    assert caught.value.returncode == 7
    assert "aggregation and detection" in str(caught.value)
    assert str(input_path) in str(caught.value)
    assert str(output_path) in str(caught.value)
    assert "input rejected" in str(caught.value)
    assert "child output" in str(caught.value)


def test_benchmark_child_failure_releases_output_directory_lock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from benchmarks import run_benchmarks
    from output_paths import OUTPUT_DIRECTORY_LOCK_NAME

    def failed_child(*_args, **_kwargs) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["child"], returncode=9, stdout="", stderr="generation failed"
        )

    monkeypatch.setattr(run_benchmarks.subprocess, "run", failed_child)
    output_dir = tmp_path / "benchmark failure"
    lock_path = output_dir / OUTPUT_DIRECTORY_LOCK_NAME

    with pytest.raises(
        run_benchmarks.BenchmarkStageError, match="Benchmark generation"
    ):
        run_benchmarks.benchmark([5], output_dir, seed=42)

    assert lock_path.parent.is_dir()
    assert not lock_path.exists()
