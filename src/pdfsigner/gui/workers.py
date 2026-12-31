"""Qt worker objects and thread bootstrap for blocking PDFSigner operations.

All blocking core calls (PKCS#11, signing, validation) run in QThreads so
the GUI thread never freezes. Results travel back to the UI through Qt
signals, which are delivered with queued connections automatically.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Protocol

from loguru import logger
from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot

from pdfsigner.gui.models import SignOutcome, SignRequest
from pdfsigner.gui.services import (
    friendly_error_message,
    load_certificates,
    sign_files,
    validate_files,
)


class _ThreadCleanup(QObject):
    """Removes a finished thread from the owner's registry on the GUI thread."""

    def __init__(self, thread: QThread, registry: set[QThread], parent: QObject) -> None:
        super().__init__(parent)
        self._thread = thread
        self._registry = registry

    @Slot()
    def cleanup(self) -> None:
        self._registry.discard(self._thread)
        self.deleteLater()


class WorkerLike(Protocol):
    """Structural interface implemented by the QObject workers below."""

    finished: Any
    failed: Any

    def run(self) -> None: ...

    def moveToThread(self, thread: QThread, /) -> bool: ...  # noqa: N802

    def deleteLater(self) -> None: ...  # noqa: N802


class ListCertificatesWorker(QObject):
    """Read certificates from the token in a background thread."""

    finished = Signal(object)  # list[CertificateChoice]
    failed = Signal(str)

    def __init__(
        self,
        *,
        dry_run: bool,
        pin: str | None = None,
        nss_db_path: Path | None = None,
    ) -> None:
        super().__init__()
        self._dry_run = dry_run
        self._pin = pin
        self._nss_db_path = nss_db_path

    @Slot()
    def run(self) -> None:
        try:
            try:
                certificates = load_certificates(
                    dry_run=self._dry_run,
                    pin=self._pin,
                    nss_db_path=self._nss_db_path,
                )
            finally:
                self._pin = None
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.warning(f"Certificate loading failed: {exc}")
            self.failed.emit(friendly_error_message(exc))
            return
        self.finished.emit(certificates)


class SignWorker(QObject):
    """Sign a batch of PDFs in a background thread."""

    progress = Signal(object)  # ProgressInfo
    finished = Signal(object)  # SignOutcome
    failed = Signal(str)

    def __init__(self, request: SignRequest) -> None:
        super().__init__()
        self._request = request
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        """Request cancellation. Safe to call from the GUI thread."""
        self._cancel_event.set()

    @Slot()
    def run(self) -> None:
        try:
            try:
                outcome: SignOutcome = sign_files(
                    self._request,
                    progress_callback=self.progress.emit,
                    cancel_event=self._cancel_event,
                )
            finally:
                self._request.pin = ""
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.warning(f"Signing failed: {exc}")
            self.failed.emit(friendly_error_message(exc))
            return
        self.finished.emit(outcome)


class ValidateWorker(QObject):
    """Validate PDFs and emit one result per file plus the final list."""

    file_validated = Signal(object)  # ValidationResult
    finished = Signal(object)  # list[ValidationResult]
    failed = Signal(str)

    def __init__(self, files: list[Path]) -> None:
        super().__init__()
        self._files = [Path(path) for path in files]

    @Slot()
    def run(self) -> None:
        try:
            results = validate_files(
                self._files,
                result_callback=self.file_validated.emit,
            )
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.warning(f"Validation batch failed: {exc}")
            self.failed.emit(friendly_error_message(exc))
            return
        self.finished.emit(results)


def start_worker(worker: WorkerLike, parent: QObject, registry: set[QThread]) -> QThread:
    """Move ``worker`` to a fresh QThread, start it and manage cleanup.

    ``registry`` holds strong references to running threads until they finish.
    The returned thread can be waited on in tests.
    """
    thread = QThread(parent)
    worker.moveToThread(thread)
    # Keep a Python reference alive for the lifetime of the thread.
    setattr(thread, "_worker", worker)
    thread.started.connect(worker.run)
    worker.finished.connect(thread.quit)
    worker.failed.connect(thread.quit)
    worker.finished.connect(worker.deleteLater)
    worker.failed.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    registry.add(thread)

    cleaner = _ThreadCleanup(thread, registry, parent)
    thread.finished.connect(cleaner.cleanup, Qt.ConnectionType.QueuedConnection)
    thread.start()
    return thread
