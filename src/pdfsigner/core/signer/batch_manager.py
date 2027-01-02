"""
batch_manager.py - Batch signing manager

Author: Homero Thompson del Lago del Terror

Orchestrates signing of multiple PDFs, handling
progress, partial errors, and reports.
"""

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from loguru import logger
from pyhanko.sign import signers

from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance, SigningResult
from pdfsigner.core.signer.signing_plan import (
    SigningPlan,
    path_lookup_key,
    redact_secret,
    revalidate_plan_entry,
)
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.exceptions import ConfigurationError
from pdfsigner.i18n import _


@dataclass
class BatchProgress:
    """Batch progress state."""

    total: int
    completed: int
    failed: int
    current_file: str | None
    skipped: int = 0

    @property
    def pending(self) -> int:
        """Pending files."""
        return self.total - self.completed - self.failed - self.skipped

    @property
    def percentage(self) -> float:
        """Completion percentage."""
        if self.total == 0:
            return 100.0
        return (self.completed + self.failed + self.skipped) / self.total * 100


@dataclass
class BatchResult:
    """Batch signing result."""

    total: int
    successful: int
    failed: int
    results: list[SigningResult] = field(default_factory=list)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    skipped: int = 0
    skipped_files: list[tuple[Path, str]] = field(default_factory=list)

    @property
    def all_successful(self) -> bool:
        """True if all files were signed successfully (no failures or skips)."""
        return self.failed == 0 and self.skipped == 0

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

    def get_skipped_files(self) -> list[tuple[Path, str]]:
        """List of blocked/skipped plan entries with their reasons."""
        return list(self.skipped_files)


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

    @staticmethod
    def _normalize_auth_passwords(auth: Any) -> dict[str, str]:
        """Normalize a passwords mapping (or auth object) without storing secrets."""
        if auth is None:
            return {}
        mapping: Any = None
        if isinstance(auth, Mapping):
            mapping = auth
        else:
            candidate = getattr(auth, "passwords", None)
            if isinstance(candidate, Mapping):
                mapping = candidate
        if not isinstance(mapping, Mapping):
            return {}
        normalized: dict[str, str] = {}
        for key, value in mapping.items():
            if not isinstance(value, str):
                continue
            try:
                normalized[path_lookup_key(key)] = value
            except (TypeError, ValueError):
                continue
        return normalized

    @staticmethod
    def _auth_password(passwords: Mapping[Any, str], path: Path) -> str | None:
        try:
            return passwords.get(path_lookup_key(path))
        except (TypeError, ValueError):
            return None

    def sign_plan(
        self,
        plan: SigningPlan,
        auth: Any = None,
        progress_callback: ProgressCallback | None = None,
        *,
        overwrite: bool | None = None,
    ) -> BatchResult:
        """Execute a per-file :class:`SigningPlan` safely.

        Blocked and skipped entries are reported separately and never count as
        failures or trigger silent fallbacks. Every ready entry revalidates its
        file fingerprint and target before signing; per-entry field, reviewed
        placement, appearance and shared metadata are forwarded to
        :meth:`PDFSigner.sign_pdf`.

        ``auth`` supplies per-file PDF passwords (mapping keyed by path or an
        object exposing a ``passwords`` mapping); passwords are never read from
        the plan itself.
        """
        if not isinstance(plan, SigningPlan):
            raise TypeError("plan must be a SigningPlan instance")
        self.reset()
        passwords = self._normalize_auth_passwords(auth)
        total = len(plan.entries)
        result = BatchResult(
            total=total,
            successful=0,
            failed=0,
            started_at=datetime.now(UTC),
        )
        if total == 0:
            result.finished_at = datetime.now(UTC)
            passwords.clear()
            return result

        overwrite_effective = (
            bool(overwrite) if overwrite is not None else bool(plan.defaults.overwrite)
        )
        reserved: set[str] = set()
        logger.info(f"Starting planned signing of {total} file(s)")
        password: str | None = None

        try:
            signer = self._get_signer()
            for entry in plan.entries:
                if self._cancelled.is_set():
                    logger.info("Signing cancelled by user")
                    break

                if progress_callback:
                    progress_callback(
                        BatchProgress(
                            total=total,
                            completed=result.successful,
                            failed=result.failed,
                            current_file=entry.input_path.name,
                            skipped=result.skipped,
                        )
                    )

                if entry.status != "ready":
                    if entry.status == "blocked":
                        reason = "; ".join(entry.blockers) or _("Blocked")
                    elif entry.status == "needs_choice":
                        reason = "; ".join(entry.blockers) or _(
                            "Multiple usable signature fields require a choice"
                        )
                    else:
                        reason = "; ".join(entry.blockers) or _("Skipped")
                    result.skipped += 1
                    result.skipped_files.append((entry.input_path, reason))
                    logger.info(f"Skipping {entry.input_path.name} ({entry.status}): {reason}")
                    continue

                password = self._auth_password(passwords, entry.input_path)
                revalidation = revalidate_plan_entry(entry, password=password)
                if not revalidation.ok:
                    signing_result = SigningResult(
                        success=False,
                        input_path=entry.input_path,
                        output_path=None,
                        error=revalidation.message,
                        error_code=revalidation.code,
                    )
                    result.results.append(signing_result)
                    result.failed += 1
                    logger.warning(
                        f"Plan entry {entry.input_path.name} cannot be signed: "
                        f"{revalidation.message}"
                    )
                    password = None
                    continue

                appearance = entry.appearance or plan.defaults.appearance
                entry_template_override = plan.defaults.template_override
                if (
                    entry.appearance is not None
                    and entry.appearance is not plan.defaults.appearance
                ):
                    raw_template = getattr(entry.appearance, "template", "")
                    entry_template_override = raw_template if isinstance(raw_template, str) else ""
                archive_urls = (
                    list(plan.defaults.archive_ts_tsa_urls)
                    if plan.defaults.archive_ts_tsa_urls is not None
                    else None
                )
                try:
                    signing_result = signer.sign_pdf(
                        input_path=entry.input_path,
                        appearance=appearance,
                        cert_id=plan.defaults.cert_id,
                        template_override=entry_template_override,
                        reason=plan.defaults.reason,
                        location=plan.defaults.location,
                        contact_info=plan.defaults.contact_info,
                        field_name=entry.field_name if entry.target == "field" else None,
                        placement=entry.placement if entry.target == "new" else None,
                        overwrite=overwrite_effective,
                        reserved=reserved,
                        password=password,
                        output_dir=plan.defaults.output_dir,
                        output_suffix=plan.defaults.output_suffix,
                        embed_ltv=plan.defaults.embed_ltv,
                        add_archive_ts=plan.defaults.add_archive_ts,
                        archive_ts_tsa_urls=archive_urls,
                    )
                except Exception as exc:
                    safe_error = redact_secret(exc, password)
                    logger.warning(f"Error in {entry.input_path.name}: {safe_error}")
                    signing_result = SigningResult(
                        success=False,
                        input_path=entry.input_path,
                        output_path=None,
                        error=safe_error,
                    )

                if not signing_result.success and signing_result.error:
                    signing_result.error = redact_secret(signing_result.error, password)
                result.results.append(signing_result)
                password = None
                if signing_result.success:
                    result.successful += 1
                else:
                    result.failed += 1
                    logger.warning(f"Error in {entry.input_path.name}: {signing_result.error}")
        finally:
            password = None
            passwords.clear()

        result.finished_at = datetime.now(UTC)
        if progress_callback:
            progress_callback(
                BatchProgress(
                    total=total,
                    completed=result.successful,
                    failed=result.failed,
                    current_file=None,
                    skipped=result.skipped,
                )
            )

        duration = result.duration_seconds or 0
        logger.info(
            f"Batch completed: {result.successful}/{total} successful, "
            f"{result.failed} failed, {result.skipped} skipped, {duration:.1f}s"
        )
        return result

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
        output_dir: Path | None = None,
        embed_ltv: bool | None = None,
        field_name: str | None = None,
        passwords: dict[Path, str] | None = None,
        overwrite: bool | None = None,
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
            output_dir: Optional directory for signed outputs (created if missing)
            embed_ltv: Explicit DSS/LTV embedding override (None = setting default)
            field_name: Existing signature field name to sign in place
            passwords: Per-file PDF passwords keyed by path. Keys are
                normalized with ``Path.resolve()``; passwords are never
                reused across files.
            overwrite: Whether to replace existing outputs (None = setting default)

        Compatibility note: callers should pass options by keyword. The last
        three parameters are kept in the order (field_name, passwords,
        overwrite) for the CLI/test contract, with output_dir/embed_ltv
        preceding them.

        Returns:
            Batch result with statistics and details
        """
        self.reset()

        normalized_passwords: dict[str, str] = {}
        password: str | None = None
        try:
            if passwords:
                for password_path, password_value in passwords.items():
                    try:
                        key = path_lookup_key(password_path)
                    except (TypeError, ValueError):
                        key = str(password_path)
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
                    password = normalized_passwords.get(path_lookup_key(pdf_path))
                except (TypeError, ValueError):
                    password = None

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
                    safe_error = redact_secret(exc, password)
                    logger.warning(f"Error in {pdf_path.name}: {safe_error}")
                    signing_result = SigningResult(
                        success=False,
                        input_path=pdf_path,
                        output_path=None,
                        error=safe_error,
                    )

                if not signing_result.success and signing_result.error:
                    signing_result.error = redact_secret(signing_result.error, password)
                result.results.append(signing_result)
                password = None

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
        finally:
            password = None
            normalized_passwords.clear()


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
