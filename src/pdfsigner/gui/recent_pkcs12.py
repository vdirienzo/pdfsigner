"""Opt-in recent PKCS#12 profile metadata (never stores passwords).

Profiles hold only the canonical bundle path plus label, file fingerprint,
serial number and modification time. Files are written atomically with owner
read/write permissions (0600) and profiles whose file is missing or changed
are discarded instead of being reused.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from loguru import logger

from pdfsigner.config.settings import get_settings
from pdfsigner.core.certificate.pkcs12_certificate import pkcs12_file_fingerprint
from pdfsigner.exceptions import CertificateLoadError

MAX_RECENT_PKCS12_PROFILES = 5


@dataclass(frozen=True)
class RecentPkcs12Profile:
    """Metadata for one recently imported PKCS#12 bundle (no secret fields)."""

    path: Path
    label: str
    fingerprint: str
    serial: str
    mtime: int
    added_at: datetime

    @property
    def fingerprint_sha256(self) -> str:
        """Alias matching the PKCS#12 certificate metadata naming."""
        return self.fingerprint

    @property
    def serial_number(self) -> str:
        """Alias matching certificate serial naming."""
        return self.serial

    @property
    def display_name(self) -> str:
        """Human friendly label for menus and combos."""
        return f"{self.label} ({self.path.name})"

    @property
    def exists(self) -> bool:
        """Whether the bundle path currently exists as a file."""
        return self.path.is_file()


ProfileStatus = Literal["ok", "missing", "changed"]


def default_recent_pkcs12_path() -> Path:
    """Default location for the recent PKCS#12 profiles JSON file."""
    from pdfsigner.core.platform import get_app_config_dir

    return get_app_config_dir() / "recent_pkcs12.json"


def _canonical_path(path: Path) -> Path:
    candidate = Path(path).expanduser()
    try:
        return candidate.resolve()
    except OSError:
        return candidate


def validate_pkcs12_profile(profile: RecentPkcs12Profile) -> ProfileStatus:
    """Check a profile against the current file on disk."""
    if not profile.path.is_file():
        return "missing"
    try:
        current = pkcs12_file_fingerprint(profile.path)
    except CertificateLoadError:
        return "missing"
    if current.sha256 != profile.fingerprint:
        return "changed"
    return "ok"


class RecentPkcs12Store:
    """Thread-safe opt-in store for up to five recent PKCS#12 profiles."""

    def __init__(
        self, path: Path | None = None, *, max_profiles: int = MAX_RECENT_PKCS12_PROFILES
    ) -> None:
        self._path = Path(path) if path is not None else default_recent_pkcs12_path()
        self._max_profiles = max(1, min(int(max_profiles), MAX_RECENT_PKCS12_PROFILES))
        self._lock = threading.Lock()
        self._profiles: list[RecentPkcs12Profile] = []
        self._load()

    @property
    def path(self) -> Path:
        """Storage file path."""
        return self._path

    def _enabled(self) -> bool:
        try:
            return bool(get_settings().remember_pkcs12_profiles)
        except Exception:
            return False

    def validate(self, profile: RecentPkcs12Profile) -> ProfileStatus:
        """Return ok, missing or changed for one stored profile."""
        return validate_pkcs12_profile(profile)

    def validate_profile(self, profile: RecentPkcs12Profile) -> ProfileStatus:
        """Alias for :meth:`validate`."""
        return validate_pkcs12_profile(profile)

    def is_valid(self, profile: RecentPkcs12Profile) -> bool:
        """True when the profile still matches its file on disk."""
        return validate_pkcs12_profile(profile) == "ok"

    def _load(self) -> None:
        try:
            if not self._path.exists():
                return
            try:
                if os.name != "nt" and self._path.is_file():
                    os.chmod(self._path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug(f"Could not read recent PKCS#12 profile store: {exc}")
            return
        profiles: list[RecentPkcs12Profile] = []
        valid_paths: set[Path] = set()
        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, dict):
                    continue
                raw_path = item.get("path")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    continue
                path = _canonical_path(Path(raw_path))
                if path in valid_paths:
                    continue
                try:
                    mtime = int(item.get("mtime") or 0)
                except (TypeError, ValueError):
                    mtime = 0
                try:
                    added = datetime.fromisoformat(str(item.get("added_at") or ""))
                except ValueError:
                    added = datetime.now(UTC)
                if added.tzinfo is None:
                    added = added.replace(tzinfo=UTC)
                profile = RecentPkcs12Profile(
                    path=path,
                    label=str(item.get("label") or path.name),
                    fingerprint=str(item.get("fingerprint") or ""),
                    serial=str(item.get("serial") or ""),
                    mtime=mtime,
                    added_at=added,
                )
                # Missing or changed bundles are discarded instead of reused.
                if not profile.fingerprint or validate_pkcs12_profile(profile) != "ok":
                    continue
                valid_paths.add(path)
                profiles.append(profile)
        self._profiles = profiles[: self._max_profiles]
        if len(self._profiles) != (len(raw) if isinstance(raw, list) else 0):
            self._save()

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            payload = [
                {
                    "path": str(profile.path),
                    "label": profile.label,
                    "fingerprint": profile.fingerprint,
                    "serial": profile.serial,
                    "mtime": profile.mtime,
                    "added_at": profile.added_at.astimezone(UTC).isoformat(),
                }
                for profile in self._profiles
            ]
            tmp = self._path.with_suffix(self._path.suffix + f".{os.getpid()}.tmp")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            fd = os.open(tmp, flags, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, indent=2, ensure_ascii=False)
            finally:
                try:
                    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
            tmp.replace(self._path)
            try:
                os.chmod(self._path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
        except Exception as exc:
            logger.debug(f"Could not write recent PKCS#12 profile store: {exc}")

    def add_profile(
        self,
        path: Path,
        *,
        label: str,
        fingerprint: str,
        serial: str,
        mtime: int | None = None,
        added_at: datetime | None = None,
    ) -> RecentPkcs12Profile | None:
        """Record a profile when opt-in remembering is enabled."""
        if not self._enabled():
            return None
        canonical = _canonical_path(path)
        if not canonical.is_file() or not fingerprint:
            return None
        if mtime is None:
            try:
                mtime = int(canonical.stat().st_mtime_ns)
            except OSError:
                return None
        timestamp = added_at or datetime.now(UTC)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        profile = RecentPkcs12Profile(
            path=canonical,
            label=str(label or canonical.name),
            fingerprint=str(fingerprint),
            serial=str(serial or ""),
            mtime=int(mtime),
            added_at=timestamp,
        )
        with self._lock:
            self._profiles = [item for item in self._profiles if item.path != canonical]
            self._profiles.insert(0, profile)
            self._profiles = self._profiles[: self._max_profiles]
            self._save()
        return profile

    def add_certificate(
        self,
        certificate: object,
        *,
        path: Path | None = None,
        fingerprint: str | None = None,
    ) -> RecentPkcs12Profile | None:
        """Convenience helper recording a CertificateChoice-like object."""
        resolved = path if path is not None else getattr(certificate, "p12_path", None)
        if resolved is None:
            return None
        label = str(
            getattr(certificate, "display_name", "")
            or getattr(certificate, "label", "")
            or Path(resolved).name
        )
        serial = str(getattr(certificate, "serial_number", "") or "")
        if fingerprint is not None:
            try:
                mtime = int(Path(resolved).stat().st_mtime_ns)
            except OSError:
                return None
            return self.add_profile(
                Path(resolved),
                label=label,
                fingerprint=fingerprint,
                serial=serial,
                mtime=mtime,
            )
        return self.add_from_file(Path(resolved), label=label, serial=serial)

    def add_from_file(self, path: Path, *, label: str, serial: str) -> RecentPkcs12Profile | None:
        """Compute the current fingerprint and record a profile when enabled."""
        if not self._enabled():
            return None
        canonical = _canonical_path(path)
        try:
            fingerprint = pkcs12_file_fingerprint(canonical)
        except CertificateLoadError:
            return None
        return self.add_profile(
            canonical,
            label=label,
            fingerprint=fingerprint.sha256,
            serial=serial,
            mtime=fingerprint.mtime_ns,
        )

    def profiles(self) -> list[RecentPkcs12Profile]:
        """Return valid recent profiles newest first (respects opt-in setting)."""
        if not self._enabled():
            return []
        with self._lock:
            valid = [p for p in self._profiles if validate_pkcs12_profile(p) == "ok"]
            if len(valid) != len(self._profiles):
                self._profiles = valid
                self._save()
            return list(self._profiles[: self._max_profiles])

    # Common aliases used by UI/tests.
    def get_recent(self) -> list[RecentPkcs12Profile]:
        return self.profiles()

    def list_profiles(self) -> list[RecentPkcs12Profile]:
        return self.profiles()

    def prune_invalid(self) -> list[RecentPkcs12Profile]:
        """Drop missing/changed profiles and return the remaining valid entries."""
        return self.profiles()

    def remove(self, path: Path | str) -> bool:
        """Remove one profile by path; return whether it existed."""
        canonical = _canonical_path(Path(path))
        with self._lock:
            before = len(self._profiles)
            self._profiles = [item for item in self._profiles if item.path != canonical]
            changed = len(self._profiles) != before
            if changed:
                self._save()
            return changed

    def clear(self) -> None:
        """Remove every profile and delete the backing file."""
        with self._lock:
            self._profiles = []
            try:
                self._path.unlink(missing_ok=True)
            except OSError as exc:
                logger.debug(f"Could not remove recent PKCS#12 profile file: {exc}")


_store: RecentPkcs12Store | None = None
_store_lock = threading.Lock()


def get_recent_pkcs12_store() -> RecentPkcs12Store:
    """Get the process-wide recent PKCS#12 profile store."""
    global _store
    with _store_lock:
        if _store is None:
            _store = RecentPkcs12Store()
        return _store
