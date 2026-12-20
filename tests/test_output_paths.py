"""Atomic output and output-directory lock tests."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

import output_paths
from output_paths import (
    OUTPUT_DIRECTORY_LOCK_NAME,
    atomic_text_writer,
    atomic_write_text,
    ensure_distinct_paths,
    output_directory_lock,
)


def _temporary_outputs(directory: Path, destination: Path) -> list[Path]:
    return list(directory.glob(f".{destination.name}.*.tmp"))


def test_atomic_write_replaces_existing_file_and_creates_nested_directories(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "nested" / "reports" / "result.json"
    destination.parent.mkdir(parents=True)
    destination.write_text('{"old":true}\n', encoding="utf-8")

    atomic_write_text(destination, '{"new":true}\n')

    assert destination.read_text(encoding="utf-8") == '{"new":true}\n'
    assert _temporary_outputs(destination.parent, destination) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission modes only")
def test_atomic_replace_preserves_existing_permission_bits(tmp_path: Path) -> None:
    destination = tmp_path / "report.json"
    destination.write_text("previous output\n", encoding="utf-8")
    destination.chmod(0o640)

    atomic_write_text(destination, "replacement output\n")

    assert stat.S_IMODE(destination.stat().st_mode) == 0o640


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission modes only")
def test_atomic_replace_clears_existing_special_permission_bits(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "special-mode-report.json"
    destination.write_text("previous output\n", encoding="utf-8")
    destination.chmod(0o7751)
    original_mode = stat.S_IMODE(destination.stat().st_mode)
    assert original_mode & 0o7000 == 0o7000

    atomic_write_text(destination, "replacement output\n")

    replacement_mode = stat.S_IMODE(destination.stat().st_mode)
    assert replacement_mode & 0o777 == 0o751
    assert replacement_mode & 0o7000 == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission modes only")
def test_new_atomic_output_respects_process_umask(tmp_path: Path) -> None:
    destination = tmp_path / "new-report.json"
    previous_umask = os.umask(0o027)
    try:
        atomic_write_text(destination, "new output\n")
    finally:
        os.umask(previous_umask)

    assert stat.S_IMODE(destination.stat().st_mode) == 0o640


def test_atomic_writer_preserves_existing_file_and_cleans_temp_after_write_error(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "report.json"
    destination.write_text("previous valid output\n", encoding="utf-8")

    with (
        pytest.raises(OSError, match="Writing temporary output.*report.json"),
        atomic_text_writer(destination) as output,
    ):
        output.write("partial output")
        raise RuntimeError("simulated serialization failure")

    assert destination.read_text(encoding="utf-8") == "previous valid output\n"
    assert _temporary_outputs(tmp_path, destination) == []


def test_atomic_writer_preserves_existing_file_and_cleans_temp_after_replace_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "report.json"
    destination.write_text("previous valid output\n", encoding="utf-8")

    def fail_replace(_source: Path, _destination: Path) -> None:
        raise PermissionError("simulated replacement failure")

    monkeypatch.setattr(output_paths.os, "replace", fail_replace)
    with pytest.raises(OSError, match="Replacing output.*report.json"):
        atomic_write_text(destination, "new output\n")

    assert destination.read_text(encoding="utf-8") == "previous valid output\n"
    assert _temporary_outputs(tmp_path, destination) == []


def test_atomic_writer_preserves_json_and_streamed_jsonl_content(
    tmp_path: Path,
) -> None:
    json_path = tmp_path / "reports" / "result.json"
    atomic_write_text(json_path, json.dumps({"items": [1, 2]}, indent=2) + "\n")
    assert json.loads(json_path.read_text(encoding="utf-8")) == {"items": [1, 2]}

    jsonl_path = tmp_path / "events.jsonl"
    with atomic_text_writer(jsonl_path) as output:
        for index in range(10_000):
            output.write(json.dumps({"index": index}, separators=(",", ":")))
            output.write("\n")
    rows = jsonl_path.read_text(encoding="utf-8").splitlines()
    assert len(rows) == 10_000
    assert json.loads(rows[-1]) == {"index": 9_999}


def test_ensure_distinct_paths_compares_resolved_paths(tmp_path: Path) -> None:
    input_path = tmp_path / "nested" / ".." / "input.json"
    output_path = tmp_path / "input.json"
    with pytest.raises(ValueError, match="refer to the same file"):
        ensure_distinct_paths(input_path, output_path, operation="Test")


def test_output_directory_lock_has_owner_data_and_releases_for_reuse(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "nested" / "output"
    lock_path = output_dir / OUTPUT_DIRECTORY_LOCK_NAME
    with output_directory_lock(output_dir):
        owner = json.loads(lock_path.read_text(encoding="utf-8"))
        assert owner["pid"] == os.getpid()
        assert owner["acquired_at"]
        assert owner["token"]
        with (
            pytest.raises(RuntimeError, match="already locked"),
            output_directory_lock(output_dir),
        ):
            pytest.fail("second lock acquisition unexpectedly succeeded")

    assert not lock_path.exists()
    with output_directory_lock(output_dir):
        assert lock_path.exists()


def test_output_directory_lock_releases_after_exception(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    lock_path = output_dir / OUTPUT_DIRECTORY_LOCK_NAME
    with (
        pytest.raises(RuntimeError, match="simulated run failure"),
        output_directory_lock(output_dir),
    ):
        raise RuntimeError("simulated run failure")
    assert not lock_path.exists()


def test_output_directory_lock_does_not_remove_existing_stale_lock(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    lock_path = output_dir / OUTPUT_DIRECTORY_LOCK_NAME
    stale_contents = '{"pid":999999,"acquired_at":"old","token":"stale"}\n'
    lock_path.write_text(stale_contents, encoding="utf-8")

    with (
        pytest.raises(RuntimeError, match="inspect and remove this lock file manually"),
        output_directory_lock(output_dir),
    ):
        pytest.fail("stale lock was unexpectedly accepted")

    assert lock_path.read_text(encoding="utf-8") == stale_contents


def test_output_directory_lock_conflicts_across_processes_and_can_be_reacquired(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "shared output"
    lock_path = output_dir / OUTPUT_DIRECTORY_LOCK_NAME
    child_code = """
import sys
sys.path.insert(0, sys.argv[1])
from output_paths import output_directory_lock

try:
    with output_directory_lock(sys.argv[2]):
        print('acquired')
except RuntimeError as exc:
    print(str(exc))
    if 'already locked' in str(exc):
        raise SystemExit(23)
    raise
"""

    with output_directory_lock(output_dir):
        owner_token = json.loads(lock_path.read_text(encoding="utf-8"))["token"]
        conflict = subprocess.run(
            [sys.executable, "-c", child_code, str(REPO_ROOT / "src"), str(output_dir)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert conflict.returncode == 23, (
            f"unexpected child result {conflict.returncode}; stdout={conflict.stdout!r}; "
            f"stderr={conflict.stderr!r}"
        )
        assert "already locked" in conflict.stdout
        assert json.loads(lock_path.read_text(encoding="utf-8"))["token"] == owner_token

    assert not lock_path.exists()
    acquired = subprocess.run(
        [sys.executable, "-c", child_code, str(REPO_ROOT / "src"), str(output_dir)],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert acquired.returncode == 0, (
        f"child failed to acquire released lock; stdout={acquired.stdout!r}; "
        f"stderr={acquired.stderr!r}"
    )
    assert "acquired" in acquired.stdout
    assert not lock_path.exists()


def test_different_output_directories_can_be_locked_independently(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    with output_directory_lock(first), output_directory_lock(second):
        assert (first / OUTPUT_DIRECTORY_LOCK_NAME).exists()
        assert (second / OUTPUT_DIRECTORY_LOCK_NAME).exists()
    assert not (first / OUTPUT_DIRECTORY_LOCK_NAME).exists()
    assert not (second / OUTPUT_DIRECTORY_LOCK_NAME).exists()
