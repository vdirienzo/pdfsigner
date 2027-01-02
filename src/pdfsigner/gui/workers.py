"""Qt worker objects and thread bootstrap for blocking PDFSigner operations.

All blocking core calls (PKCS#11, signing, validation) run in QThreads so
the GUI thread never freezes. Results travel back to the UI through Qt
signals, which are delivered with queued connections automatically.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol

from loguru import logger
from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot

from pdfsigner.core.signer.signing_plan import SigningDefaults, SigningPlanOverride
from pdfsigner.exceptions import CertificatePasswordError
from pdfsigner.gui.models import SignOutcome, SignRequest, normalize_pdf_passwords
from pdfsigner.gui.services import (
    build_signing_plan_for_files,
    friendly_error_message,
    inspect_pdfs,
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
    """Read certificates from a token or PKCS#12 file in a background thread."""

    finished = Signal(object)  # list[CertificateChoice]
    failed = Signal(str)
    password_rejected = Signal(str)

    def __init__(
        self,
        *,
        dry_run: bool,
        pin: str | None = None,
        nss_db_path: Path | None = None,
        p12_path: Path | None = None,
        p12_password: str | None = None,
    ) -> None:
        super().__init__()
        self._dry_run = dry_run
        self._pin = pin
        self._nss_db_path = nss_db_path
        self._p12_path = Path(p12_path) if p12_path is not None else None
        self._p12_password = p12_password

    @Slot()
    def run(self) -> None:
        try:
            try:
                certificates = load_certificates(
                    dry_run=self._dry_run,
                    pin=self._pin,
                    nss_db_path=self._nss_db_path,
                    p12_path=self._p12_path,
                    p12_password=self._p12_password,
                )
            finally:
                self._pin = None
                self._p12_password = None
        except CertificatePasswordError as exc:
            logger.warning("Certificate password rejected")
            self.password_rejected.emit(friendly_error_message(exc))
            return
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.warning(f"Certificate loading failed: {exc}")
            self.failed.emit(friendly_error_message(exc))
            return
        self.finished.emit(certificates)


class PdfInspectWorker(QObject):
    """Inspect selected PDFs for encryption/password requirements off the GUI thread."""

    finished = Signal(object)  # list[PdfInspection]
    failed = Signal(str)

    def __init__(
        self,
        files: list[Path],
        passwords: dict[Path, str] | None = None,
        *,
        create_new_field: bool = True,
    ) -> None:
        super().__init__()
        self._files = [Path(path) for path in files]
        self._passwords = normalize_pdf_passwords(passwords)
        self._create_new_field = create_new_field

    @Slot()
    def run(self) -> None:
        try:
            try:
                inspections = inspect_pdfs(
                    self._files,
                    self._passwords,
                    create_new_field=self._create_new_field,
                )
            finally:
                self._passwords.clear()
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.warning(f"PDF inspection failed: {exc}")
            self.failed.emit(friendly_error_message(exc))
            return
        self.finished.emit(inspections)


class SigningPlanWorker(QObject):
    """Build a per-file signing plan off the GUI thread (worker-only)."""

    finished = Signal(object)  # SigningPlan
    failed = Signal(str)
    finished_generation = Signal(object, int)  # SigningPlan, generation
    failed_generation = Signal(str, int)

    def __init__(
        self,
        files: list[Path],
        passwords: Mapping[Path, str] | None,
        defaults: SigningDefaults,
        overrides: Mapping[Path, SigningPlanOverride] | None = None,
        generation: int = 0,
    ) -> None:
        super().__init__()
        self._files = [Path(path) for path in files]
        self._passwords = normalize_pdf_passwords(passwords)
        self._defaults = defaults
        self._overrides = dict(overrides) if overrides else None
        self._generation = int(generation)

    @Slot()
    def run(self) -> None:
        try:
            try:
                plan = build_signing_plan_for_files(
                    self._files,
                    self._passwords,
                    self._defaults,
                    self._overrides,
                )
            finally:
                self._passwords.clear()
        except Exception as exc:  # noqa: BLE001 - worker boundary
            logger.warning(f"Signing plan build failed: {exc}")
            message = friendly_error_message(exc)
            self.failed.emit(message)
            self.failed_generation.emit(message, self._generation)
            return
        self.finished.emit(plan)
        self.finished_generation.emit(plan, self._generation)


class SignWorker(QObject):
    """Sign a batch of PDFs in a background thread."""

    progress = Signal(object)  # ProgressInfo
    finished = Signal(object)  # SignOutcome
    failed = Signal(str)
    password_rejected = Signal(str)

    def __init__(
        self,
        request: SignRequest,
        p12_path: Path | None = None,
        p12_password: str | None = None,
    ) -> None:
        super().__init__()
        self._request = request
        if p12_path is not None:
            request.p12_path = Path(p12_path)
        if p12_password is not None:
            request.p12_password = p12_password
        self._p12_path = request.p12_path
        self._p12_password: str | None = request.p12_password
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
                self._request.p12_password = ""
                self._request.pdf_passwords.clear()
                self._p12_password = None
        except CertificatePasswordError as exc:
            logger.warning("Signing password rejected")
            self.password_rejected.emit(friendly_error_message(exc))
            return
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

    def __init__(
        self,
        files: list[Path],
        passwords: Mapping[Path, str] | None = None,
    ) -> None:
        super().__init__()
        self._files = [Path(path) for path in files]
        self._passwords = normalize_pdf_passwords(passwords)

    @Slot()
    def run(self) -> None:
        try:
            try:
                results = validate_files(
                    self._files,
                    passwords=dict(self._passwords),
                    result_callback=self.file_validated.emit,
                )
            finally:
                self._passwords.clear()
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
    password_rejected = getattr(worker, "password_rejected", None)
    if password_rejected is not None:
        password_rejected.connect(thread.quit)
        password_rejected.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    registry.add(thread)

    cleaner = _ThreadCleanup(thread, registry, parent)
    thread.finished.connect(cleaner.cleanup, Qt.ConnectionType.QueuedConnection)
    thread.start()
    return thread
