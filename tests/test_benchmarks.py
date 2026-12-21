"""Tests for repeated benchmark statistics and sample isolation."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from benchmarks import run_benchmarks


def test_default_threshold_metadata_uses_repository_relative_posix_path() -> None:
    metadata = run_benchmarks._configuration_metadata(run_benchmarks.THRESHOLDS_PATH)

    assert metadata["thresholds_path"] == "config/thresholds.json"
    assert (
        metadata["thresholds_sha256"]
        == hashlib.sha256(run_benchmarks.THRESHOLDS_PATH.read_bytes()).hexdigest()
    )


def test_external_threshold_metadata_hides_absolute_path_but_keeps_hash() -> None:
    with tempfile.TemporaryDirectory(prefix="benchmark-external-config-") as temp_dir:
        external_config = Path(temp_dir) / "thresholds.json"
        external_config.write_text('{"threshold": 17}\n', encoding="utf-8")

        metadata = run_benchmarks._configuration_metadata(external_config)

        assert metadata["thresholds_path"] == "external configuration"
        assert str(temp_dir) not in metadata["thresholds_path"]
        assert (
            metadata["thresholds_sha256"]
            == hashlib.sha256(external_config.read_bytes()).hexdigest()
        )


def test_summary_calculates_statistics_for_repeated_measurements() -> None:
    assert run_benchmarks._summary([1.0, 2.0, 3.0]) == {
        "mean": 2.0,
        "median": 2.0,
        "standard_deviation": 1.0,
        "minimum": 1.0,
        "maximum": 3.0,
    }
    assert run_benchmarks._summary([2.0])["standard_deviation"] is None


def test_workload_excludes_warmups_and_reports_only_repeated_measurements(
    monkeypatch, tmp_path: Path
) -> None:
    calls = []

    def fake_run_once(event_count: int, output_dir: Path, seed: int) -> dict:
        calls.append((event_count, output_dir, seed))
        elapsed = float(len(calls))
        return {
            "generation_seconds": elapsed,
            "aggregation_detection_seconds": elapsed * 2,
            "total_pipeline_seconds": elapsed * 3,
            "generation_events_per_second": event_count / elapsed,
            "aggregation_detection_events_per_second": event_count / (elapsed * 2),
            "total_pipeline_events_per_second": event_count / (elapsed * 3),
            "alerts": 1,
        }

    monkeypatch.setattr(run_benchmarks, "_run_once", fake_run_once)
    workload = run_benchmarks._benchmark_workload(
        100, tmp_path, 42, repeats=3, warmups=2
    )

    assert len(calls) == 5
    assert all(call == (100, tmp_path, 42) for call in calls)
    assert workload["warmup_count"] == 2
    assert workload["repeat_count"] == 3
    assert [sample["repeat"] for sample in workload["measurements"]] == [1, 2, 3]
    assert [sample["generation_seconds"] for sample in workload["measurements"]] == [
        3.0,
        4.0,
        5.0,
    ]
    assert workload["summary"]["generation_seconds"]["mean"] == 4.0


def test_each_sample_uses_and_cleans_a_fresh_temporary_directory(
    monkeypatch, tmp_path: Path
) -> None:
    sample_dirs = []

    def fake_stage(
        stage: str,
        _command: list[str],
        *,
        input_path: Path | None,
        output_path: Path,
    ) -> None:
        sample_dirs.append(output_path.parent)
        output_path.write_text("[]\n", encoding="utf-8")

    monkeypatch.setattr(run_benchmarks, "_run_stage", fake_stage)
    first = run_benchmarks._run_once(5, tmp_path, 42)
    second = run_benchmarks._run_once(5, tmp_path, 42)

    assert first["alerts"] == second["alerts"] == 0
    assert len(sample_dirs) == 4
    assert sample_dirs[0] == sample_dirs[1]
    assert sample_dirs[2] == sample_dirs[3]
    assert sample_dirs[0] != sample_dirs[2]
    assert all(not directory.exists() for directory in {p for p in sample_dirs})


def test_benchmark_writes_machine_readable_report_atomically(
    monkeypatch, tmp_path: Path
) -> None:
    def fake_run_once(event_count: int, _output_dir: Path, _seed: int) -> dict:
        return {
            "generation_seconds": 1.0,
            "aggregation_detection_seconds": 2.0,
            "total_pipeline_seconds": 3.0,
            "generation_events_per_second": float(event_count),
            "aggregation_detection_events_per_second": event_count / 2,
            "total_pipeline_events_per_second": event_count / 3,
            "alerts": 1,
        }

    monkeypatch.setattr(run_benchmarks, "_run_once", fake_run_once)
    report = run_benchmarks.benchmark([100], tmp_path, seed=42, repeats=1, warmups=0)
    report_path = tmp_path / run_benchmarks.BENCHMARK_REPORT_NAME

    assert json.loads(report_path.read_text(encoding="utf-8")) == report
    assert report["configuration"]["event_sizes"] == [100]
    assert report["environment"]["python_version"]
    assert not (tmp_path / ".ai-soc-triage.lock").exists()
