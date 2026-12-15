"""Shared safeguards for pipeline output paths."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PROTECTED_DATA_DIR = (REPO_ROOT / "data").resolve()


def prepare_output_path(path: str | Path) -> Path:
    """Create an output's parent directory, refusing writes under committed data/."""
    output_path = Path(path).expanduser().resolve()
    if output_path == PROTECTED_DATA_DIR or PROTECTED_DATA_DIR in output_path.parents:
        raise ValueError(
            f"Refusing to write pipeline output under protected data directory: "
            f"{output_path}"
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    return output_path
