"""Shared path resolution, atomic output, and output-directory locking."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = REPO_ROOT / "output"
PROTECTED_DATA_DIR = (REPO_ROOT / "data").resolve()
OUTPUT_DIRECTORY_LOCK_NAME = ".ai-soc-triage.lock"


def resolve_path(path: str | Path) -> Path:
    """Resolve a user path relative to the caller's current working directory."""
    return Path(path).expanduser().resolve()


def prepare_output_path(path: str | Path) -> Path:
    """Create an output's parent directory, refusing writes under committed data/."""
    output_path = resolve_path(path)
    if output_path == PROTECTED_DATA_DIR or PROTECTED_DATA_DIR in output_path.parents:
        raise ValueError(
            f"Refusing to write pipeline output under protected data directory: "
            f"{output_path}"
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    return output_path


def ensure_distinct_paths(
    input_path: str | Path, output_path: str | Path, *, operation: str
) -> tuple[Path, Path]:
    """Resolve and reject an input/output collision before any output is opened."""
    resolved_input = resolve_path(input_path)
    resolved_output = resolve_path(output_path)
    if resolved_input == resolved_output:
        raise ValueError(
            f"{operation} input and output refer to the same file: {resolved_input}"
        )
    return resolved_input, resolved_output


def _new_file_mode(temporary_path: Path) -> int:
    """Return ordinary file-creation mode without reading or changing the umask."""
    probe_path = temporary_path.with_name(f"{temporary_path.name}.mode-probe")
    descriptor = os.open(
        probe_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o666,
    )
    try:
        return stat.S_IMODE(os.fstat(descriptor).st_mode)
    finally:
        try:
            os.close(descriptor)
        finally:
            probe_path.unlink(missing_ok=True)


@contextmanager
def atomic_text_writer(
    path: str | Path,
    *,
    encoding: str = "utf-8",
    newline: str | None = None,
) -> Iterator[TextIO]:
    """Write text to a sibling temporary file and atomically replace the destination."""
    destination = prepare_output_path(path)
    temporary_path: Path | None = None
    existing_mode: int | None = None
    if os.name == "posix":
        try:
            existing_mode = stat.S_IMODE(destination.stat().st_mode) & 0o777
        except FileNotFoundError:
            pass
    try:
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding=encoding,
                newline=newline,
                prefix=f".{destination.name}.",
                suffix=".tmp",
                dir=destination.parent,
                delete=False,
            ) as stream:
                temporary_path = Path(stream.name)
                yield stream
        except Exception as exc:
            raise OSError(
                f"Writing temporary output for {destination} failed: {exc}"
            ) from exc

        if os.name == "posix":
            try:
                mode = (
                    existing_mode
                    if existing_mode is not None
                    else _new_file_mode(temporary_path)
                )
                os.chmod(temporary_path, mode)
            except OSError as exc:
                raise OSError(
                    f"Setting permissions for output {destination} failed: {exc}"
                ) from exc

        try:
            os.replace(temporary_path, destination)
        except OSError as exc:
            raise OSError(f"Replacing output {destination} failed: {exc}") from exc
    except BaseException:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError as cleanup_error:
                raise OSError(
                    f"Failed to clean temporary output {temporary_path} for "
                    f"destination {destination}: {cleanup_error}"
                ) from cleanup_error
        raise


def atomic_write_text(
    path: str | Path,
    content: str,
    *,
    encoding: str = "utf-8",
    newline: str | None = None,
) -> Path:
    """Atomically replace a text destination and return its resolved path."""
    with atomic_text_writer(path, encoding=encoding, newline=newline) as stream:
        stream.write(content)
    return resolve_path(path)


@contextmanager
def output_directory_lock(path: str | Path) -> Iterator[Path]:
    """Exclusively lock an output directory for one orchestrated run.

    Existing locks are never removed automatically. After confirming that the
    recorded process is no longer running, an operator may remove the lock file
    manually from the reported output directory.
    """
    output_dir = resolve_path(path)
    lock_path = prepare_output_path(output_dir / OUTPUT_DIRECTORY_LOCK_NAME)
    token = uuid.uuid4().hex
    ownership = {
        "pid": os.getpid(),
        "acquired_at": datetime.now(UTC).isoformat(),
        "token": token,
    }
    lock_contents = json.dumps(ownership, sort_keys=True) + "\n"

    try:
        descriptor = os.open(
            lock_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError as exc:
        try:
            existing = lock_path.read_text(encoding="utf-8").strip()
        except OSError as read_error:
            existing = f"unreadable lock ({read_error})"
        raise RuntimeError(
            f"Output directory is already locked: {output_dir}; lock file "
            f"{lock_path} contains {existing}. If the owner has crashed, verify "
            "that its process is no longer running, then inspect and remove this "
            "lock file manually."
        ) from exc
    except OSError as exc:
        raise OSError(
            f"Creating output-directory lock {lock_path} failed: {exc}"
        ) from exc

    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as lock_file:
            lock_file.write(lock_contents)
            lock_file.flush()
            os.fsync(lock_file.fileno())
    except BaseException as exc:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError as cleanup_error:
            raise OSError(
                f"Writing lock {lock_path} failed and cleanup also failed: "
                f"{cleanup_error}"
            ) from exc
        if isinstance(exc, Exception):
            raise OSError(
                f"Writing output-directory lock {lock_path} failed: {exc}"
            ) from exc
        raise

    try:
        yield output_dir
    finally:
        try:
            current = json.loads(lock_path.read_text(encoding="utf-8"))
            if current.get("token") == token:
                lock_path.unlink()
        except FileNotFoundError:
            pass
        except Exception as exc:
            raise OSError(
                f"Releasing output-directory lock {lock_path} failed: {exc}"
            ) from exc
