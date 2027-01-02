"""
Signing service for background PDF signing operations.

Manages signing jobs, coordinates with PDFSigner, and handles file lifecycle.
"""

import asyncio
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from loguru import logger

from pdfsigner.api.config import get_api_settings
from pdfsigner.api.schemas.sign import SignRequest
from pdfsigner.config.settings import get_settings
from pdfsigner.core.signer.appearance_defaults import appearance_from_settings
from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.output_paths import resolve_output_path
from pdfsigner.core.signer.pdf_signer import PDFSigner
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.core.validator import post_sign as _post_sign_module
from pdfsigner.core.validator.post_sign import verify_signed_output
from pdfsigner.exceptions import PDFCorruptedError, PDFProtectedError

_ORIGINAL_VERIFY_SIGNED_OUTPUT = verify_signed_output


@dataclass
class SigningJob:
    """Represents a signing job in the system."""

    job_id: str
    status: Literal["pending", "processing", "completed", "failed"]
    filename: str
    input_path: Path
    output_path: Path | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    error: str | None = None
    error_code: str | None = None
    pades_level: str | None = None
    verified: bool | None = None
    trusted: bool | None = None
    warnings: list[str] = field(default_factory=list)
    user_id: str | None = None  # Track which user owns this job


class SigningService:
    """
    Service for managing PDF signing operations.

    Handles job lifecycle, background signing, and file cleanup.
    Uses in-memory storage for MVP (replace with Redis/DB for production).
    """

    def __init__(self):
        """Initialize signing service with job storage."""
        self._jobs: dict[str, SigningJob] = {}
        self._lock = threading.Lock()
        self._settings = get_api_settings()

    def create_job(
        self,
        filename: str,
        input_path: Path,
        user_id: str,
    ) -> str:
        """
        Create a new signing job.

        Args:
            filename: Original filename
            input_path: Path to uploaded PDF
            user_id: User identifier who owns this job

        Returns:
            Job ID (UUID)
        """
        job_id = str(uuid.uuid4())
        output_path = self._generate_output_path(input_path, filename=filename)

        job = SigningJob(
            job_id=job_id,
            status="pending",
            filename=filename,
            input_path=input_path,
            output_path=output_path,
            user_id=user_id,
        )

        with self._lock:
            # Prevent unbounded memory growth
            if len(self._jobs) > 1000:
                self.cleanup_old_jobs()
            self._jobs[job_id] = job
        logger.info(f"Created signing job {job_id} for {filename}")
        return job_id

    def get_job(self, job_id: str) -> SigningJob | None:
        """
        Retrieve job by ID.

        Args:
            job_id: Job identifier

        Returns:
            SigningJob if found, None otherwise
        """
        with self._lock:
            return self._jobs.get(job_id)

    def verify_job_ownership(self, job_id: str, user_id: str) -> bool:
        """
        Verify user owns the job.

        Args:
            job_id: Job identifier
            user_id: User identifier

        Returns:
            True if user owns the job
        """
        with self._lock:
            job = self._jobs.get(job_id)
        if not job:
            return False
        return job.user_id == user_id

    async def sign_pdf_background(
        self,
        job_id: str,
        request: SignRequest,
        nss_handler: NSSHandler,
        lta_handler: LTAHandler | None = None,
    ) -> None:
        """
        Background task to sign PDF.

        Updates job status as it progresses. Handles errors gracefully.

        Args:
            job_id: Job identifier
            request: Signing parameters
            nss_handler: Authenticated NSS handler
            lta_handler: LTA handler for timestamping
        """
        with self._lock:
            job = self._jobs.get(job_id)
        if not job:
            logger.error(f"Job {job_id} not found")
            return

        try:
            with self._lock:
                job.status = "processing"
            logger.info(f"Starting signing job {job_id}")

            # Create PDFSigner
            signer = PDFSigner(nss_handler=nss_handler, lta_handler=lta_handler)

            # Build appearance from settings plus only explicit request values.
            appearance = appearance_from_settings(
                get_settings(),
                visible=request.visible_signature,
                page=request.signature_page,
            )

            # Sign the PDF off the event loop: pyHanko uses asyncio.run()
            # internally, which cannot run inside the active API loop.
            result = await asyncio.to_thread(
                signer.sign_pdf,
                input_path=job.input_path,
                output_path=job.output_path,
                appearance=appearance,
                reason=request.reason,
                location=request.location,
                contact_info=request.contact_info,
                embed_ltv=request.embed_ltv,
                overwrite=False,
            )

            if result.success:
                output_candidate = result.output_path or job.output_path
                if output_candidate is None:
                    with self._lock:
                        job.status = "failed"
                        job.completed_at = datetime.now(UTC)
                        job.error = "Post-sign verification failed: no signed output"
                        job.error_code = "verification_failed"
                        job.verified = False
                        job.trusted = None
                        job.pades_level = None
                        job.output_path = None
                    logger.error(f"Job {job_id} failed verification: no signed output")
                    return
                output_path = Path(output_candidate)
                field_name = getattr(result, "field_name", None)
                verification = getattr(result, "verification", None)
                if verification is None:
                    verifier = verify_signed_output
                    if verifier is _ORIGINAL_VERIFY_SIGNED_OUTPUT:
                        verifier = _post_sign_module.verify_signed_output
                    # Run offline validation in a worker thread: pyHanko's
                    # sync validation API cannot run inside the active API loop.
                    verification = await asyncio.to_thread(
                        verifier,
                        output_path,
                        signature_field=field_name,
                    )
                warnings = [
                    str(item).strip()
                    for item in (getattr(result, "warnings", None) or [])
                    if str(item).strip()
                ]
                level = getattr(getattr(verification, "pades_level", None), "value", None)
                if not isinstance(level, str):
                    level = None
                if verification.checked and verification.valid:
                    if not verification.trusted:
                        trust_warning = "Signer certificate is not trusted"
                        if trust_warning not in warnings:
                            warnings.append(trust_warning)
                    with self._lock:
                        job.status = "completed"
                        job.completed_at = datetime.now(UTC)
                        job.output_path = output_path
                        job.pades_level = level
                        job.verified = True
                        job.trusted = bool(verification.trusted)
                        job.error = None
                        job.error_code = None
                        job.warnings = warnings
                    logger.info(
                        f"Job {job_id} completed successfully "
                        f"(verified, PAdES {level or 'unknown'})"
                    )
                else:
                    reasons = getattr(verification, "reasons", None) or []
                    human_reason = reasons[0] if reasons else None
                    detail = (
                        human_reason
                        or getattr(verification, "error", None)
                        or "signature verification failed"
                    )
                    if str(detail) not in warnings:
                        warnings.append(str(detail))
                    try:
                        output_path.unlink(missing_ok=True)
                    except OSError as cleanup_error:
                        logger.warning(
                            f"Could not delete unverified output for job {job_id}: {cleanup_error}"
                        )
                    with self._lock:
                        job.status = "failed"
                        job.completed_at = datetime.now(UTC)
                        job.output_path = None
                        job.error = f"Post-sign verification failed: {detail}"
                        job.error_code = "verification_failed"
                        job.verified = False
                        job.trusted = None
                        job.pades_level = None
                        job.warnings = warnings
                    logger.error(f"Job {job_id} failed verification: {detail}")
            else:
                warnings = [
                    str(item).strip()
                    for item in (getattr(result, "warnings", None) or [])
                    if str(item).strip()
                ]
                with self._lock:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error = result.error or "Unknown signing error"
                    job.error_code = getattr(result, "error_code", None)
                    job.verified = False
                    job.trusted = None
                    job.warnings = warnings
                logger.error(f"Job {job_id} failed: {job.error}")

        except (PDFCorruptedError, PDFProtectedError) as e:
            with self._lock:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error = str(e)
            logger.error(f"Job {job_id} failed with PDF error: {e}")

        except Exception as e:
            with self._lock:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error = f"Signing error: {str(e)}"
            logger.exception(f"Job {job_id} failed with unexpected error")

        finally:
            # Clean up input file (keep output for download)
            self._cleanup_input_file(job)

    def cleanup_job_files(self, job_id: str) -> None:
        """
        Clean up all files associated with a job.

        Args:
            job_id: Job identifier
        """
        with self._lock:
            job = self._jobs.get(job_id)
        if not job:
            return

        self._cleanup_input_file(job)
        self._cleanup_output_file(job)

    def cleanup_old_jobs(self, max_age_hours: int | None = None) -> int:
        """
        Clean up jobs older than max_age_hours.

        Args:
            max_age_hours: Maximum age in hours (default from settings)

        Returns:
            Number of jobs cleaned up
        """
        max_age = max_age_hours or self._settings.temp_file_retention_hours
        cutoff_time = datetime.now(UTC).timestamp() - (max_age * 3600)
        cleaned = 0

        with self._lock:
            job_ids_to_remove = []
            for job_id, job in self._jobs.items():
                if job.created_at.timestamp() < cutoff_time:
                    job_ids_to_remove.append(job_id)

        for job_id in job_ids_to_remove:
            self.cleanup_job_files(job_id)
            cleaned += 1

        with self._lock:
            for job_id in job_ids_to_remove:
                self._jobs.pop(job_id, None)

        if cleaned > 0:
            logger.info(f"Cleaned up {cleaned} old signing jobs")

        return cleaned

    def _generate_output_path(self, input_path: Path, filename: str | None = None) -> Path:
        """
        Generate a collision-safe output path for signed PDF.

        When the sanitized original filename is provided, the output name is
        derived from it (not from the temporary upload name). The configured
        suffix and collision numbering are preserved. The API always uses
        overwrite=False.
        """
        settings = get_settings()
        suffix = getattr(settings, "output_suffix", "_signed")
        if not isinstance(suffix, str) or not suffix:
            suffix = "_signed"
        input_path = Path(input_path)
        source = input_path
        if filename:
            safe_name = Path(filename).name
            if safe_name:
                source = input_path.parent / safe_name
        return resolve_output_path(source, suffix, overwrite=False)

    def _cleanup_input_file(self, job: SigningJob) -> None:
        """
        Remove input file if it exists.

        Args:
            job: Signing job
        """
        if job.input_path and job.input_path.exists():
            try:
                job.input_path.unlink()
                logger.debug(f"Cleaned up input file: {job.input_path}")
            except Exception as e:
                logger.warning(f"Failed to clean up input file: {e}")

    def _cleanup_output_file(self, job: SigningJob) -> None:
        """
        Remove output file if it exists.

        Args:
            job: Signing job
        """
        if job.output_path and job.output_path.exists():
            try:
                job.output_path.unlink()
                logger.debug(f"Cleaned up output file: {job.output_path}")
            except Exception as e:
                logger.warning(f"Failed to clean up output file: {e}")

    @staticmethod
    def validate_pdf_file(file_content: bytes, filename: str) -> None:
        """
        Validate uploaded file is a valid PDF.

        Uses python-magic for robust MIME type detection to prevent
        file extension spoofing attacks.

        Args:
            file_content: File content bytes
            filename: Original filename

        Raises:
            ValueError: If file is not a valid PDF
        """
        # Check file extension
        if not filename.lower().endswith(".pdf"):
            raise ValueError("File must have .pdf extension")

        # Check minimum size (empty PDFs are ~100 bytes)
        if len(file_content) < 100:
            raise ValueError("File is too small to be a valid PDF")

        # Check PDF magic bytes (basic check)
        if not file_content.startswith(b"%PDF-"):
            raise ValueError("File is not a valid PDF (invalid magic bytes)")

        # Validate MIME type using python-magic (deep inspection). Imported
        # lazily because python-magic needs an external libmagic DLL on
        # Windows; without it the basic %PDF- check above still applies.
        try:
            import magic
        except ImportError:
            logger.debug("python-magic not available; skipping deep MIME inspection")
            return

        try:
            mime_type = magic.from_buffer(file_content, mime=True)
        except Exception as e:
            # If the probe fails, log warning and fall back to the basic check.
            logger.warning(f"python-magic validation failed: {e}")
            return

        if mime_type != "application/pdf":
            raise ValueError(f"File is not a valid PDF (detected MIME type: {mime_type})")


# Global service instance (singleton for MVP)
_signing_service: SigningService | None = None
_signing_service_lock = threading.Lock()


def get_signing_service() -> SigningService:
    """Get signing service instance (singleton)."""
    global _signing_service
    with _signing_service_lock:
        if _signing_service is None:
            _signing_service = SigningService()
        return _signing_service
