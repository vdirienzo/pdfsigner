"""Qt-friendly recent files store (no GTK dependency).

The legacy ``core.recent`` module is coupled to GTK's RecentManager, so
the PySide6 GUI keeps its own small JSON-backed list under the user's
config directory while honoring the same ``recent_files_enabled`` and
``recent_files_limit`` settings.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from loguru import logger

from pdfsigner.config.settings import get_settings


@dataclass(frozen=True)
class RecentFile:
    """One recent PDF entry."""

    path: Path
    display_name: str
    added_time: datetime

    @property
    def exists(self) -> bool:
        """Whether the file still exists on disk."""
        return self.path.is_file()


def default_recent_store_path() -> Path:
    """Default location for the recent files JSON file."""
    from pdfsigner.core.platform import get_app_config_dir

    return get_app_config_dir() / "recent_files.json"


class RecentFilesStore:
    """Thread-safe JSON persistence for recently opened/signed PDFs."""

    def __init__(self, path: Path | None = None, limit: int | None = None) -> None:
        self._path = path or default_recent_store_path()
        self._limit = limit
        self._lock = threading.Lock()
        self._entries: list[RecentFile] = []
        self._load()

    def _load(self) -> None:
        try:
            if not self._path.exists():
                return
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug(f"Could not read recent files store: {exc}")
            return
        entries: list[RecentFile] = []
        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, dict):
                    continue
                raw_path = item.get("path")
                raw_time = item.get("added_time")
                if not isinstance(raw_path, str) or not raw_path:
                    continue
                try:
                    added = datetime.fromisoformat(raw_time) if isinstance(raw_time, str) else None
                except ValueError:
                    added = None
                if added is None:
                    added = datetime.now(UTC)
                if added.tzinfo is None:
                    added = added.replace(tzinfo=UTC)
                path = Path(raw_path)
                entries.append(
                    RecentFile(
                        path=path,
                        display_name=str(item.get("display_name") or path.name),
                        added_time=added,
                    )
                )
        self._entries = entries

    def _effective_limit(self) -> int:
        if self._limit is not None:
            return max(1, int(self._limit))
        settings = get_settings()
        return max(1, int(settings.recent_files_limit))

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            payload = [
                {
                    "path": str(entry.path),
                    "display_name": entry.display_name,
                    "added_time": entry.added_time.astimezone(UTC).isoformat(),
                }
                for entry in self._entries
            ]
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self._path)
        except Exception as exc:
            logger.debug(f"Could not write recent files store: {exc}")

    def add_file(self, path: Path) -> None:
        """Record a file as most-recently used (deduplicated by absolute path)."""
        settings = get_settings()
        if not settings.recent_files_enabled:
            return
        resolved = Path(path).expanduser()
        try:
            resolved = resolved.resolve()
        except OSError:
            pass
        if not resolved.is_file():
            return
        with self._lock:
            self._entries = [e for e in self._entries if e.path != resolved]
            self._entries.insert(
                0,
                RecentFile(
                    path=resolved,
                    display_name=resolved.name,
                    added_time=datetime.now(UTC),
                ),
            )
            limit = self._effective_limit()
            self._entries = self._entries[:limit]
            self._save()

    def get_recent(self) -> list[RecentFile]:
        """Return recent entries newest first, respecting current settings."""
        settings = get_settings()
        if not settings.recent_files_enabled:
            return []
        with self._lock:
            limit = self._effective_limit()
            return list(self._entries[:limit])

    def clear(self) -> None:
        """Remove all recent entries."""
        with self._lock:
            self._entries = []
            self._save()


_store: RecentFilesStore | None = None
_store_lock = threading.Lock()


def get_recent_files_store() -> RecentFilesStore:
    """Get the process-wide recent files store."""
    global _store
    with _store_lock:
        if _store is None:
            _store = RecentFilesStore()
        return _store
