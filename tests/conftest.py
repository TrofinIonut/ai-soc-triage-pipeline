import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
CONFIG_FILE = REPO_ROOT / "config" / "thresholds.json"


def _run_stage(
    script_name: str, *extra_args: str, cwd: Path | None = None
) -> subprocess.CompletedProcess:
    """Run a pipeline stage script using the repo's venv python."""
    python = sys.executable
    script = SRC_DIR / script_name
    cmd = [python, str(script), *extra_args]
    return subprocess.run(
        cmd, check=False, cwd=cwd or REPO_ROOT, capture_output=True, text=True
    )


@pytest.fixture
def tmp_output_dir(tmp_path: Path) -> Path:
    """Isolated output directory for each test; never touches committed data/ samples."""
    out = tmp_path / "output"
    out.mkdir()
    return out


@pytest.fixture
def config_file() -> Path:
    """Path to the validated thresholds configuration file."""
    return CONFIG_FILE


@pytest.fixture
def generated_jsonl(tmp_output_dir: Path) -> Path:
    """Generate a small deterministic dataset into the tmp output dir."""
    jsonl = tmp_output_dir / "raw_security_logs.jsonl"
    result = _run_stage(
        "generate_logs.py",
        "--output",
        str(jsonl),
        "--events",
        "50000",
        "--seed",
        "42",
    )
    assert result.returncode == 0, result.stderr
    assert jsonl.exists(), f"Generator did not produce {jsonl}"
    return jsonl


@pytest.fixture
def aggregated_profiles(
    tmp_output_dir: Path, generated_jsonl: Path, config_file: Path
) -> list[dict]:
    """Aggregate the generated dataset into the tmp output dir."""
    profiles = tmp_output_dir / "suspicious_profiles.json"
    result = _run_stage(
        "bigdata_aggregator.py",
        "--input",
        str(generated_jsonl),
        "--output",
        str(profiles),
        "--config",
        str(config_file),
    )
    assert result.returncode == 0, result.stderr
    assert profiles.exists(), f"Aggregator did not produce {profiles}"
    return json.loads(profiles.read_text(encoding="utf-8"))
