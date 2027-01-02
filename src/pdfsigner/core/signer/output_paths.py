"""
output_paths.py - Collision-safe output paths and atomic commit helpers.

Provides:
- resolve_output_path: pick a unique output path (creating optional output_dir)
- reserve_output_path: atomically claim a unique output path with O_CREAT|O_EXCL
- release_output_path: remove only a placeholder owned by this process
- commit_output: replace the final path from a sibling temporary file
"""

from __future__ import annotations

import errno
import os
import stat
import threading
import uuid
from pathlib import Path

from pdfsigner.core.security.path_sanitizer import PathTraversalError, sanitize_output_suffix

# Reservation tracking is process-local. Reserved placeholder files are empty
# and owned by the process that created them; releasing them is guarded by the
# inode recorded at creation time so foreign or committed files are never
# deleted.
_reservation_lock = threading.RLock()
# key -> (path, (st_dev, st_ino) | None). None means a claim without a
# placeholder (overwrite=True), which must never be deleted on release.
_reservations: dict[str, tuple[Path, tuple[int, int] | None]] = {}
# key -> sets that received the key (for cleanup on release/commit)
_reservation_sets: dict[str, list[set[str]]] = {}


def _key(path: Path | str) -> str:
    """Return a case-insensitive normalized key for a path."""
    try:
        resolved = Path(path).expanduser().resolve(strict=False)
    except OSError:
        resolved = Path(os.path.abspath(os.fspath(path)))
    return os.path.normcase(str(resolved)).casefold()


def _paths_equal(first: Path, second: Path) -> bool:
    """Return True if two paths refer to the same location."""
    if os.path.abspath(os.fspath(first)) == os.path.abspath(os.fspath(second)):
        return True
    try:
        if first.resolve(strict=False) == second.resolve(strict=False):
            return True
    except OSError:
        pass
    try:
        if first.exists() and second.exists() and os.path.samefile(first, second):
            return True
    except OSError:
        pass
    return os.path.normcase(os.path.abspath(os.fspath(first))).casefold() == (
        os.path.normcase(os.path.abspath(os.fspath(second))).casefold()
    )


def _validate_suffix(suffix: str) -> str:
    if not isinstance(suffix, str):
        raise ValueError("Output suffix must be a string")
    if not suffix:
        raise ValueError("Output suffix cannot be empty")
    try:
        return sanitize_output_suffix(suffix)
    except PathTraversalError as exc:
        raise ValueError(str(exc)) from exc


def prepare_output_dir(output_dir: Path | str | None) -> Path | None:
    """Validate and create the optional output directory.

    ``None`` keeps the input file's directory. An existing non-directory path
    raises ``ValueError``; a missing directory is created with its parents.
    """
    if output_dir is None:
        return None
    if isinstance(output_dir, os.PathLike):
        raw = os.fspath(output_dir)
    else:
        raw = output_dir
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    if not isinstance(raw, str):
        raise ValueError("Output directory must be a path")
    if not raw.strip():
        raise ValueError("Output directory must not be empty")
    path = Path(raw).expanduser()
    if path.exists():
        if not path.is_dir():
            raise ValueError(f"Output directory is not a directory: {path}")
        return path
    path.mkdir(parents=True, exist_ok=True)
    if not path.is_dir():
        raise ValueError(f"Output directory is not a directory: {path}")
    return path


def _base_candidate(
    input_path: Path,
    suffix: str,
    index: int = 1,
    *,
    output_dir: Path | None = None,
) -> Path:
    stem = f"{input_path.stem}{suffix}" if index == 1 else f"{input_path.stem}{suffix} ({index})"
    filename = f"{stem}{input_path.suffix}"
    if output_dir is not None:
        return output_dir / filename
    return input_path.with_name(filename)


def _reserved_contains(candidate: Path, reserved: set[str] | None) -> bool:
    key = _key(candidate)
    with _reservation_lock:
        if key in _reservations:
            return True
    if not reserved:
        return False
    if key in reserved or str(candidate) in reserved:
        return True
    # Callers may put raw path strings in the set; compare normalized keys.
    for item in reserved:
        if item == key:
            return True
        if isinstance(item, (str, os.PathLike)):
            try:
                if _key(item) == key:
                    return True
            except (OSError, TypeError, ValueError):
                continue
    return False


def _filesystem_contains(candidate: Path) -> bool:
    """Check exact and casefold/normcase collisions in the parent directory."""
    if candidate.exists() or candidate.is_symlink():
        return True
    parent = candidate.parent if str(candidate.parent) else Path(".")
    try:
        entries = os.listdir(parent)
    except FileNotFoundError:
        return False
    except OSError:
        return candidate.exists() or candidate.is_symlink()
    wanted = os.path.normcase(candidate.name).casefold()
    for entry in entries:
        if os.path.normcase(entry).casefold() == wanted:
            return True
    return False


def _is_taken(candidate: Path, reserved: set[str] | None) -> bool:
    return _reserved_contains(candidate, reserved) or _filesystem_contains(candidate)


def resolve_output_path(
    input_path: Path,
    suffix: str = "_signed",
    *,
    overwrite: bool = False,
    reserved: set[str] | None = None,
    output_dir: Path | str | None = None,
) -> Path:
    """
    Resolve a collision-free output path for a signed PDF.

    Does not create the signed output; when ``output_dir`` is provided the
    directory is validated/created so the returned path is ready for atomic
    reservation. Existing files (including casefold/normcase variants),
    symlinks and reserved keys are treated as collisions. The input path is
    never returned as the output target.
    """
    input_path = Path(input_path)
    suffix = _validate_suffix(suffix)
    target_dir = prepare_output_dir(output_dir)

    base = _base_candidate(input_path, suffix, output_dir=target_dir)
    if _paths_equal(base, input_path):
        raise ValueError("Output path must be different from input path")
    if overwrite:
        return base

    index = 1
    while True:
        candidate = _base_candidate(input_path, suffix, index, output_dir=target_dir)
        if _paths_equal(candidate, input_path):
            raise ValueError("Output path must be different from input path")
        if not _is_taken(candidate, reserved):
            return candidate
        index += 1


def reserve_output_path(
    input_path: Path,
    suffix: str = "_signed",
    *,
    overwrite: bool = False,
    reserved: set[str] | None = None,
    output_dir: Path | str | None = None,
) -> Path:
    """
    Atomically reserve an output path for writing.

    With overwrite=False, creates an empty placeholder with O_CREAT|O_EXCL and
    retries on concurrent collisions. With overwrite=True, returns the explicit
    target without creating a placeholder. When ``output_dir`` is provided it
    is validated/created first and the input path is never overwritten.
    """
    input_path = Path(input_path)
    suffix = _validate_suffix(suffix)
    target_dir = prepare_output_dir(output_dir)

    base = _base_candidate(input_path, suffix, output_dir=target_dir)
    if _paths_equal(base, input_path):
        raise ValueError("Output path must be different from input path")

    if overwrite:
        key = _key(base)
        with _reservation_lock:
            _reservations[key] = (base, None)
            if reserved is not None:
                reserved.add(key)
                _reservation_sets.setdefault(key, []).append(reserved)
        return base

    index = 1
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    while True:
        candidate = _base_candidate(input_path, suffix, index, output_dir=target_dir)
        if _paths_equal(candidate, input_path):
            raise ValueError("Output path must be different from input path")

        with _reservation_lock:
            if _is_taken(candidate, reserved):
                index += 1
                continue
            try:
                fd = os.open(candidate, flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.EEXIST or isinstance(exc, FileExistsError):
                    index += 1
                    continue
                raise
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                st = os.stat(candidate, follow_symlinks=False)
                identity: tuple[int, int] | None = (st.st_dev, st.st_ino)
            except OSError:
                identity = None
            key = _key(candidate)
            _reservations[key] = (candidate, identity)
            if reserved is not None:
                reserved.add(key)
                _reservation_sets.setdefault(key, []).append(reserved)
            return candidate


def _clear_tracking(key: str) -> None:
    _reservations.pop(key, None)
    sets = _reservation_sets.pop(key, [])
    for owner_set in sets:
        owner_set.discard(key)


def release_output_path(path: Path) -> None:
    """
    Release a reservation created by this process.

    Deletes a placeholder only when it is still the empty file created by
    reserve_output_path (same device/inode and size 0). Foreign files,
    symlinks and overwritten/committed targets are never deleted.
    """
    path = Path(path)
    key = _key(path)
    with _reservation_lock:
        reservation = _reservations.pop(key, None)
        sets = _reservation_sets.pop(key, [])
        for owner_set in sets:
            owner_set.discard(key)
    if reservation is None:
        return
    _, identity = reservation
    if identity is None:
        return
    # Only delete the exact empty placeholder created by this process.
    try:
        st = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode):
        return
    if (st.st_dev, st.st_ino) != identity:
        return
    if st.st_size != 0:
        return
    try:
        path.unlink()
    except OSError:
        return


def commit_output(temp_path: Path, final_path: Path) -> None:
    """Atomically replace final_path with the completed temporary file."""
    temp_path = Path(temp_path)
    final_path = Path(final_path)
    if not temp_path.exists():
        raise FileNotFoundError(f"Temporary output not found: {temp_path}")
    os.replace(temp_path, final_path)
    key = _key(final_path)
    with _reservation_lock:
        _clear_tracking(key)


def make_temp_output_path(final_path: Path) -> Path:
    """Create a sibling temporary path name for atomic replacement."""
    final_path = Path(final_path)
    return final_path.with_name(f".{final_path.name}.tmp.{uuid.uuid4().hex}")
