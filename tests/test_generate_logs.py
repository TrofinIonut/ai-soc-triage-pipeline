"""Tests for the synthetic telemetry generator (src/generate_logs.py)."""

from __future__ import annotations

import json
from pathlib import Path


def test_record_count_matches_events(generated_jsonl: Path) -> None:
    """The generator writes exactly --events records."""
    records = [
        json.loads(line)
        for line in generated_jsonl.read_text(encoding="utf-8").splitlines()
    ]
    assert len(records) == 50000


def test_deterministic_same_seed(tmp_output_dir: Path) -> None:
    """Same seed + same start time produces byte-identical output."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"

    def generate(tag: str) -> Path:
        out = tmp_output_dir / f"det_{tag}.jsonl"
        run(
            [
                sys.executable,
                str(src_dir / "generate_logs.py"),
                "--output",
                str(out),
                "--events",
                "5000",
                "--seed",
                "42",
            ],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        return out

    a = generate("a").read_bytes()
    b = generate("b").read_bytes()
    assert a == b


def test_all_attack_scenarios_present(generated_jsonl: Path) -> None:
    """All four attack scenarios appear in the output."""
    endpoints = set()
    user_agents = set()
    for line in generated_jsonl.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        endpoints.add(rec["endpoint"])
        user_agents.add(rec["user_agent"])

    assert any("/api/login" in e for e in endpoints), "missing brute-force endpoint"
    assert any("sqlmap" in ua for ua in user_agents), "missing sqlmap UA"
    assert any("Gobuster" in ua for ua in user_agents), "missing Gobuster UA"
    assert any("curl" in ua for ua in user_agents), "missing curl UA"


def test_schema_validation(generated_jsonl: Path) -> None:
    """Every generated record validates against the LogRecord schema."""
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo_root / "src"))
    from generate_logs import LogRecord

    for line in generated_jsonl.read_text(encoding="utf-8").splitlines():
        LogRecord(**json.loads(line))


def test_generator_honors_requested_output_path(tmp_path: Path) -> None:
    """The generator writes to the exact custom path, even without a parent folder."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    output = tmp_path / "direct.jsonl"
    result = run(
        [
            sys.executable,
            str(repo_root / "src" / "generate_logs.py"),
            "--output",
            output.name,
            "--events",
            "5",
            "--seed",
            "42",
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert output.is_file()
    assert len(output.read_text(encoding="utf-8").splitlines()) == 5


def test_generator_refuses_protected_data_path(tmp_path: Path) -> None:
    """The generator leaves committed samples intact when given a data/ path."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    protected_sample = repo_root / "data" / "suspicious_profiles.json"
    original_bytes = protected_sample.read_bytes()
    result = run(
        [
            sys.executable,
            str(repo_root / "src" / "generate_logs.py"),
            "--output",
            str(protected_sample),
            "--events",
            "5",
            "--seed",
            "42",
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "protected data directory" in result.stderr
    assert protected_sample.read_bytes() == original_bytes


def test_minimum_event_count(tmp_output_dir: Path) -> None:
    """Exactly MIN_TOTAL_EVENTS (5) events: one per attack + one benign."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"
    out = tmp_output_dir / "min_events.jsonl"
    result = run(
        [
            sys.executable,
            str(src_dir / "generate_logs.py"),
            "--output",
            str(out),
            "--events",
            "5",
            "--seed",
            "42",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    records = [
        json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()
    ]
    assert len(records) == 5
    # All four attack scenarios must be present.
    user_agents = {r["user_agent"] for r in records}
    assert "python-requests/2.31.0" in user_agents  # brute force
    assert "sqlmap/1.8.4#stable" in user_agents  # SQLi
    assert "Gobuster/3.6" in user_agents  # recon
    assert "curl/8.4.0" in user_agents  # exfil


def test_below_minimum_event_count(tmp_output_dir: Path) -> None:
    """Fewer than MIN_TOTAL_EVENTS events raises ValueError."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"
    out = tmp_output_dir / "below_min.jsonl"
    result = run(
        [
            sys.executable,
            str(src_dir / "generate_logs.py"),
            "--output",
            str(out),
            "--events",
            "4",
            "--seed",
            "42",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "too small" in result.stderr


def test_zero_event_count(tmp_output_dir: Path) -> None:
    """Zero events raises ValueError."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"
    out = tmp_output_dir / "zero_events.jsonl"
    result = run(
        [
            sys.executable,
            str(src_dir / "generate_logs.py"),
            "--output",
            str(out),
            "--events",
            "0",
            "--seed",
            "42",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "positive integer" in result.stderr


def test_negative_event_count(tmp_output_dir: Path) -> None:
    """Negative events raises ValueError."""
    import sys
    from subprocess import run

    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src"
    out = tmp_output_dir / "neg_events.jsonl"
    result = run(
        [
            sys.executable,
            str(src_dir / "generate_logs.py"),
            "--output",
            str(out),
            "--events",
            "-5",
            "--seed",
            "42",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "positive integer" in result.stderr
