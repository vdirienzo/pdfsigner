"""
batch_manager.py - Batch signing manager

Author: Homero Thompson del Lago del Terror

Orchestrates signing of multiple PDFs, handling
progress, partial errors, and reports.
"""

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from loguru import logger
from pyhanko.sign import signers

from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance, SigningResult
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.exceptions import ConfigurationError


@dataclass
class BatchProgress:
    """Batch progress state."""

    total: int
    completed: int
    failed: int
    current_file: str | None

    @property
    def pending(self) -> int:
        """Pending files."""
        return self.total - self.completed - self.failed

    @property
    def percentage(self) -> float:
        """Completion percentage."""
        if self.total == 0:
            return 100.0
        return (self.completed + self.failed) / self.total * 100


@dataclass
class BatchResult:
    """Batch signing result."""

    total: int
    successful: int
    failed: int
    results: list[SigningResult] = field(default_factory=list)
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @property
    def all_successful(self) -> bool:
        """True if all files were signed successfully."""
        return self.failed == 0

    @property
    def duration_seconds(self) -> float | None:
        """Total duration in seconds."""
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    def get_failed_files(self) -> list[tuple[Path, str]]:
        """List of failed files with their errors."""
        return [(r.input_path, r.error or "Unknown error") for r in self.results if not r.success]

    def get_successful_files(self) -> list[Path]:
        """List of successfully signed files."""
        return [r.output_path for r in self.results if r.success and r.output_path]


# Type for progress callback
ProgressCallback = Callable[[BatchProgress], None]


class BatchManager:
    """
    Batch signing manager.

    Coordinates signing of multiple PDFs with:
    - Partial error handling (continues with other files)
    - Progress callbacks to update UI
    - Cancellation support
    """

    def __init__(
        self,
        nss_handler: NSSHandler | None = None,
        lta_handler: LTAHandler | None = None,
        signer: signers.Signer | None = None,
    ):
        """
        Initializes the batch manager.

        Args:
            nss_handler: Authenticated NSS handler (optional when signer is injected)
            lta_handler: LTA handler for timestamp
            signer: Optional pyHanko signer (e.g. from a PKCS#12 file)
        """
        if nss_handler is None and signer is None:
            raise ConfigurationError("BatchManager requires an NSS handler or an injected signer")
        self.nss_handler = nss_handler
        self.lta_handler = lta_handler
        self.signer = signer
        self._cancelled = threading.Event()
        self._signer: PDFSigner | None = None

    def _get_signer(self) -> PDFSigner:
        """Gets or creates the signer."""
        if self._signer is None:
            self._signer = PDFSigner(
                self.nss_handler,
                self.lta_handler,
                signer=self.signer,
            )
        return self._signer

    def cancel(self) -> None:
        """Requests cancellation of the current batch."""
        self._cancelled.set()
        logger.info("Cancellation requested")

    def reset(self) -> None:
        """Resets the cancellation state."""
        self._cancelled.clear()

    def sign_batch(
        self,
        pdf_files: list[Path],
        appearance: SignatureAppearance | None = None,
        cert_id: bytes | None = None,
        progress_callback: ProgressCallback | None = None,
        template_override: str | None = None,
        reason: str | None = None,
        location: str | None = None,
        contact_info: str | None = None,
        field_name: str | None = None,
        passwords: dict[Path, str] | None = None,
        overwrite: bool | None = None,
        output_dir: Path | None = None,
        embed_ltv: bool | None = None,
    ) -> BatchResult:
        """
        Signs a batch of PDFs.

        Args:
            pdf_files: List of paths to PDFs
            appearance: Appearance configuration
            cert_id: Certificate ID to use
            progress_callback: Callback to update progress
            template_override: Template name to use instead of settings default
            reason: Signature reason (e.g., "I approve this document")
            location: Signature location (e.g., "New York, NY")
            contact_info: Contact information (e.g., "email@company.com")
            field_name: Existing signature field name to sign in place
            passwords: Per-file PDF passwords keyed by path. Keys are
                normalized with ``Path.resolve()``; passwords are never
                reused across files.
            overwrite: Whether to replace existing outputs (None = setting default)
            output_dir: Optional directory for signed outputs (created if missing)
            embed_ltv: Explicit DSS/LTV embedding override (None = setting default)

        Returns:
            Batch result with statistics and details
        """
        self.reset()

        normalized_passwords: dict[Path, str] = {}
        if passwords:
            for password_path, password_value in passwords.items():
                try:
                    key = Path(password_path).resolve()
                except OSError:
                    key = Path(password_path)
                normalized_passwords[key] = password_value

        total = len(pdf_files)
        result = BatchResult(
            total=total,
            successful=0,
            failed=0,
            started_at=datetime.now(UTC),
        )

        if total == 0:
            result.finished_at = datetime.now(UTC)
            return result

        signer = self._get_signer()
        reserved: set[str] = set()
        logger.info(f"Starting signing of {total} file(s)")

        for i, pdf_path in enumerate(pdf_files):
            # Check for cancellation
            if self._cancelled.is_set():
                logger.info("Signing cancelled by user")
                break

            # Notify progress
            if progress_callback:
                progress = BatchProgress(
                    total=total,
                    completed=result.successful,
                    failed=result.failed,
                    current_file=pdf_path.name,
                )
                progress_callback(progress)

            # Resolve the per-file password independently; never reuse a
            # password from another file in the batch.
            try:
                resolved_path = Path(pdf_path).resolve()
            except OSError:
                resolved_path = Path(pdf_path)
            password = normalized_passwords.get(resolved_path)

            # Sign file; a per-file exception must not abort the batch.
            try:
                signing_result = signer.sign_pdf(
                    input_path=pdf_path,
                    appearance=appearance,
                    cert_id=cert_id,
                    template_override=template_override,
                    reason=reason,
                    location=location,
                    contact_info=contact_info,
                    field_name=field_name,
                    overwrite=overwrite,
                    reserved=reserved,
                    password=password,
                    output_dir=output_dir,
                    embed_ltv=embed_ltv,
                )
            except Exception as exc:
                logger.warning(f"Error in {pdf_path.name}: {exc}")
                signing_result = SigningResult(
                    success=False,
                    input_path=pdf_path,
                    output_path=None,
                    error=str(exc),
                )

            result.results.append(signing_result)

            if signing_result.success:
                result.successful += 1
            else:
                result.failed += 1
                logger.warning(f"Error in {pdf_path.name}: {signing_result.error}")

        result.finished_at = datetime.now(UTC)

        # Notify final progress
        if progress_callback:
            progress = BatchProgress(
                total=total,
                completed=result.successful,
                failed=result.failed,
                current_file=None,
            )
            progress_callback(progress)

        # Log summary
        duration = result.duration_seconds or 0
        logger.info(
            f"Batch completed: {result.successful}/{total} successful, "
            f"{result.failed} failed, {duration:.1f}s"
        )

        return result


def create_batch_manager(
    nss_handler: NSSHandler | None = None,
    lta_handler: LTAHandler | None = None,
    signer: signers.Signer | None = None,
) -> BatchManager:
    """
    Factory to create BatchManager.

    Args:
        nss_handler: Authenticated NSS handler
        lta_handler: Optional LTA handler
        signer: Optional pyHanko signer

    Returns:
        Configured BatchManager
    """
    return BatchManager(nss_handler, lta_handler, signer=signer)
