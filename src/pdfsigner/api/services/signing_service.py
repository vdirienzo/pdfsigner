"""
Signing service for background PDF signing operations.

Manages signing jobs, builds server-side signing credentials/NSS/LTA inside
the worker, coordinates with PDFSigner, verifies the signed output and handles
file lifecycle. Signing secrets are never stored on jobs, logged or returned.
"""

import asyncio
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from loguru import logger

from pdfsigner.api.config import get_api_settings, signing_status
from pdfsigner.api.schemas.sign import SignRequest
from pdfsigner.config.settings import get_settings
from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.platform import Platform, get_platform
from pdfsigner.core.reports.verification_receipt import build_verification_receipt
from pdfsigner.core.signer.appearance_defaults import (
    appearance_from_settings,
    validate_template_name,
)
from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.output_paths import resolve_output_path
from pdfsigner.core.signer.pdf_signer import PDFSigner
from pdfsigner.core.signer.signature_fields import (
    field_has_seed_constraints,
    list_signature_fields,
)
from pdfsigner.core.signer.signing_plan import SigningDefaults, build_signing_plan
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.core.validator import post_sign as _post_sign_module
from pdfsigner.core.validator.post_sign import verify_signed_output
from pdfsigner.exceptions import (
    CertificateError,
    CertificateNotFoundError,
    CertificatePasswordError,
    ConfigurationError,
    NSSConfigError,
    PDFCorruptedError,
    PDFProtectedError,
    SigningError,
    TimestampError,
    TokenAuthenticationError,
    TokenNotFoundError,
)

_ORIGINAL_VERIFY_SIGNED_OUTPUT = verify_signed_output


def _secret_value(value: Any) -> str | None:
    """Extract a secret string without exposing it through repr/logs."""
    if value is None:
        return None
    if hasattr(value, "get_secret_value"):
        try:
            return str(value.get_secret_value())
        except Exception:
            return None
    return str(value)


def _redact_secrets(text: Any, secrets: list[str | None]) -> str:
    """Remove any known secret values from a diagnostic string."""
    cleaned = str(text)
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _truncate(text: str, max_length: int = 4096) -> str:
    if len(text) <= max_length:
        return text
    return text[: max(0, max_length - 3)] + "..."


def _strip_traceback(text: str) -> str:
    """Remove Python traceback sections from a diagnostic string."""
    for marker in (
        "Traceback (most recent call last):",
        "During handling of the above exception",
        "The above exception was the direct cause",
    ):
        marker_index = text.find(marker)
        if marker_index != -1:
            text = text[:marker_index]
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('File "') and ", line " in stripped:
            continue
        if stripped.startswith("^") or stripped.startswith("~") or stripped.startswith("|"):
            continue
        lines.append(line)
    return "\n".join(lines).strip()


def _sanitize_diagnostic(text: Any, secrets: list[str | None]) -> str:
    """Redact known secrets and strip tracebacks from diagnostics."""
    cleaned = _redact_secrets(text, secrets)
    cleaned = _strip_traceback(cleaned)
    return _truncate(cleaned)


def _safe_error_code(candidate: Any) -> str | None:
    """Return a normalized stable error code or None."""
    if not isinstance(candidate, str):
        return None
    code = candidate.strip().lower()
    if not code:
        return None
    if re.fullmatch(r"[a-z0-9_]{1,64}", code):
        return code
    return None


def resolve_request_appearance(settings: Any, request: SignRequest) -> Any:
    """Resolve a signing request into the shared SignatureAppearance."""
    visible = request.visible_signature
    if request.qr_code and visible is None:
        visible = True
    return appearance_from_settings(
        settings,
        visible=visible,
        page=request.signature_page,
        qr_enabled=request.qr_code,
        template=request.signature_template,
        position=request.signature_position,
        width_mm=request.width_mm,
        height_mm=request.height_mm,
    )


class AutoFieldResolutionError(Exception):
    """Structured 422 error for unambiguous auto field resolution failures."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        available_fields: list[str] | None = None,
        reasons: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.available_fields = list(available_fields or [])
        self.reasons = list(reasons or [])


def resolve_auto_field_name(
    pdf_path: Path,
    request: SignRequest,
    password: str | None = None,
    *,
    settings: Any | None = None,
) -> str:
    """Resolve ``field_name='auto'`` only when exactly one usable field exists.

    Never creates a new field or falls back silently: multiple usable fields,
    zero usable fields, or blocked targets raise :class:`AutoFieldResolutionError`
    with the available field names and per-field reasons.
    """
    app_settings = settings if settings is not None else get_settings()
    appearance = resolve_request_appearance(app_settings, request)
    suffix = getattr(app_settings, "output_suffix", "_signed")
    if not isinstance(suffix, str) or not suffix:
        suffix = "_signed"
    defaults = SigningDefaults(
        appearance=appearance,
        reason=request.reason or None,
        location=request.location or None,
        contact_info=request.contact_info or None,
        template_override=request.signature_template,
        embed_ltv=request.embed_ltv,
        output_suffix=suffix,
        overwrite=False,
    )
    passwords: dict[Path, str] = {}
    if password is not None:
        passwords[Path(pdf_path)] = password
    try:
        plan = build_signing_plan([Path(pdf_path)], passwords, defaults)
    finally:
        passwords.clear()
    entry = plan.entries[0]
    if entry.status == "ready" and entry.target == "field" and entry.field_name:
        return entry.field_name
    try:
        fields = list_signature_fields(pdf_path, password=password)
    except Exception:
        fields = []
    available = [
        str(info.name)
        for info in fields
        if not getattr(info, "rejection_reason", None) and not field_has_seed_constraints(info)
    ]
    reasons = [str(reason) for reason in entry.blockers if str(reason).strip()]
    if entry.status == "needs_choice":
        if not reasons:
            reasons = ["Multiple usable signature fields require a choice"]
        names_text = ", ".join(available)
        message = (
            f"Multiple usable signature fields available: {names_text}; choose one with field_name"
            if names_text
            else "Multiple usable signature fields available; choose one with field_name"
        )
        raise AutoFieldResolutionError(
            "ambiguous_field",
            message,
            available_fields=available,
            reasons=reasons,
        )
    if entry.status == "blocked":
        if not reasons:
            reasons = ["Signing target is blocked"]
        code = "blocked_field" if fields else "no_usable_field"
        message = (
            "No usable signature fields are available"
            if code == "no_usable_field"
            else "Signature field is blocked"
        )
        raise AutoFieldResolutionError(
            code,
            message,
            available_fields=available,
            reasons=reasons,
        )
    reasons = reasons or ["No usable signature fields are available"]
    raise AutoFieldResolutionError(
        "no_usable_field",
        "No usable signature fields are available",
        available_fields=available,
        reasons=reasons,
    )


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
    receipt_path: Path | None = None
    user_id: str | None = None  # Track which user owns this job


class SigningService:
    """
    Service for managing PDF signing operations.

    Handles job lifecycle, background signing, and file cleanup.
    Uses in-memory storage for MVP (replace with Redis/DB for production).
    """

    def __init__(self, settings: Any | None = None):
        """Initialize signing service with job storage."""
        self._jobs: dict[str, SigningJob] = {}
        self._lock = threading.Lock()
        self._injected_settings = settings
        self._settings = settings if settings is not None else get_api_settings()
        self._semaphore_lock = threading.Lock()
        self._semaphores: dict[int, tuple[Any, int, threading.BoundedSemaphore]] = {}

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

    def _api_settings(self) -> Any:
        """Return injected settings when provided, else the current API settings.

        Constructor injection is authoritative: a configured injected settings
        object is used even if the global singleton differs. Without injection,
        the current settings object is resolved on every call so reloading
        configuration takes effect for existing service instances.
        """
        if self._injected_settings is not None:
            return self._injected_settings
        current = get_api_settings()
        self._settings = current
        return current

    def _get_semaphore(self) -> threading.BoundedSemaphore:
        """Return a bounded signing semaphore cached per settings/limit pair."""
        settings = self._api_settings()
        raw_limit = getattr(settings, "signing_max_concurrency", 1)
        try:
            limit = max(1, int(raw_limit))
        except (TypeError, ValueError):
            limit = 1
        key = id(settings)
        with self._semaphore_lock:
            entry = self._semaphores.get(key)
            if entry is None or entry[0] is not settings or entry[1] != limit:
                semaphore = threading.BoundedSemaphore(limit)
                self._semaphores[key] = (settings, limit, semaphore)
                return semaphore
            return entry[2]

    async def sign_pdf_background(
        self,
        job_id: str,
        request: SignRequest,
        *,
        uploaded_p12_path: Path | None = None,
    ) -> None:
        """
        Background task to sign PDF.

        Builds the credential/NSS/LTA context inside a worker thread and
        closes token sessions in ``finally``. Updates job status as it
        progresses and sanitizes all errors.

        Args:
            job_id: Job identifier
            request: Signing parameters (secrets cleared when finished)
        """
        with self._lock:
            job = self._jobs.get(job_id)
        if not job:
            logger.error(f"Job {job_id} not found")
            self._cleanup_uploaded_p12(uploaded_p12_path)
            self._clear_request_secrets(request)
            return

        try:
            with self._lock:
                job.status = "processing"
            logger.info(f"Starting signing job {job_id}")

            # Run credential setup, pyHanko signing and offline verification in
            # one worker thread: pyHanko uses asyncio.run() internally, which
            # cannot run inside the active API event loop.
            await asyncio.to_thread(
                self._run_signing_job_sync,
                job_id,
                job,
                request,
                uploaded_p12_path,
            )

        except Exception:
            self._fail_job(job, "signing_failed", "Signing failed")
            logger.error(f"Job {job_id} failed: signing_failed")

        finally:
            # Never retain per-request secrets after the job completes.
            self._clear_request_secrets(request)
            # Clean up input files (keep output for download only on success)
            self._cleanup_input_file(job)
            self._cleanup_uploaded_p12(uploaded_p12_path)

    def _run_signing_job_sync(
        self,
        job_id: str,
        job: SigningJob,
        request: SignRequest,
        uploaded_p12_path: Path | None = None,
    ) -> None:
        """Acquire a bounded signing slot and execute the job synchronously."""
        with self._get_semaphore():
            self._execute_signing_job(job_id, job, request, uploaded_p12_path)

    def _execute_signing_job(
        self,
        job_id: str,
        job: SigningJob,
        request: SignRequest,
        uploaded_p12_path: Path | None = None,
    ) -> None:
        """Build credentials, sign and verify inside the worker thread."""
        api_settings = self._api_settings()
        backend = getattr(api_settings, "signing_backend", "pkcs11")
        uploaded_p12 = uploaded_p12_path is not None
        if uploaded_p12 and backend == "pkcs11":
            self._fail_job(
                job,
                "conflicting_credentials",
                "Uploaded PKCS#12 cannot be combined with the token backend",
            )
            logger.error(f"Job {job_id} failed: conflicting_credentials")
            return
        if not uploaded_p12 and not signing_status(api_settings)["configured"]:
            self._fail_job(job, "signing_not_configured", "Signing is not configured")
            logger.error(f"Job {job_id} failed: signing_not_configured")
            return

        try:
            validate_template_name(getattr(request, "signature_template", None))
        except ValueError:
            self._fail_job(job, "invalid_template", "Signature template does not exist")
            logger.error(f"Job {job_id} failed: invalid_template")
            return

        app_settings = get_settings()
        pdf_password = _secret_value(getattr(request, "pdf_password", None))
        request_pin = _secret_value(getattr(request, "pin", None))
        request_p12_password = _secret_value(getattr(request, "p12_password", None))
        configured_p12_password = _secret_value(getattr(api_settings, "pkcs12_password", None))
        tsa_password = _secret_value(getattr(app_settings, "tsa_password", None))
        secrets_to_redact: list[str | None] = [
            pdf_password,
            request_pin,
            request_p12_password,
            configured_p12_password,
            tsa_password,
        ]
        nss_handler: NSSHandler | None = None

        try:
            if getattr(request, "tsa_url", None) is not None:
                lta_handler = LTAHandler.from_settings(
                    app_settings,
                    validate_connection=False,
                    tsa_url_override=request.tsa_url,
                )
            else:
                lta_handler = LTAHandler.from_settings(
                    app_settings,
                    validate_connection=False,
                )
            appearance = resolve_request_appearance(app_settings, request)

            cert_id: bytes | None = None
            if uploaded_p12:
                if uploaded_p12_path is None or request_p12_password is None:
                    self._fail_job(
                        job,
                        "p12_password_required",
                        "A password is required for the uploaded PKCS#12 file",
                    )
                    logger.error(f"Job {job_id} failed: p12_password_required")
                    return
                signer = create_pkcs12_signer(
                    Path(uploaded_p12_path),
                    request_p12_password,
                )
                signer_obj = PDFSigner(signer=signer, lta_handler=lta_handler)
            elif backend == "pkcs12":
                pkcs12_path = getattr(api_settings, "pkcs12_path", None)
                if not pkcs12_path or configured_p12_password is None:
                    self._fail_job(
                        job,
                        "signing_not_configured",
                        "PKCS#12 signing credentials are not configured",
                    )
                    logger.error(f"Job {job_id} failed: signing_not_configured")
                    return
                signer = create_pkcs12_signer(Path(pkcs12_path), configured_p12_password)
                signer_obj = PDFSigner(signer=signer, lta_handler=lta_handler)
            elif backend == "pkcs11":
                pin = self._resolve_pkcs11_pin(api_settings, request_pin)
                if not pin:
                    self._fail_job(
                        job,
                        "signing_credentials_unavailable",
                        "Token PIN is not configured",
                    )
                    logger.error(f"Job {job_id} failed: signing_credentials_unavailable")
                    return
                secrets_to_redact.append(pin)

                nss_db_path = getattr(app_settings, "nss_db_path", None)
                nss_handler = (
                    NSSHandler(nss_db_path=nss_db_path) if nss_db_path is not None else NSSHandler()
                )
                nss_handler.initialize()
                nss_handler.connect_token(getattr(api_settings, "pkcs11_token_label", None))
                nss_handler.authenticate(pin)
                cert_id = self._select_pkcs11_cert_id(nss_handler, api_settings)
                signer_obj = PDFSigner(nss_handler=nss_handler, lta_handler=lta_handler)
            else:
                self._fail_job(job, "signing_not_configured", "Unsupported signing backend")
                logger.error(f"Job {job_id} failed: signing_not_configured")
                return

            result = signer_obj.sign_pdf(
                input_path=job.input_path,
                output_path=job.output_path,
                appearance=appearance,
                reason=request.reason,
                location=request.location,
                contact_info=request.contact_info,
                embed_ltv=request.embed_ltv,
                field_name=request.field_name,
                password=pdf_password,
                overwrite=False,
                cert_id=cert_id,
                add_archive_ts=request.add_archive_ts,
                archive_ts_tsa_urls=None,
            )
            self._handle_signing_result(
                job_id,
                job,
                request,
                result,
                pdf_password=pdf_password,
                secrets_to_redact=secrets_to_redact,
            )

        except Exception as exc:
            error_code, error_message = self._classify_exception(exc)
            self._fail_job(job, error_code, error_message)
            logger.error(f"Job {job_id} failed: {error_code}")

        finally:
            if nss_handler is not None:
                try:
                    nss_handler.close()
                except Exception as exc:  # pragma: no cover - defensive cleanup
                    logger.debug(
                        f"Could not close token session for job {job_id}: {type(exc).__name__}"
                    )
            pdf_password = None
            request_pin = None
            request_p12_password = None
            configured_p12_password = None
            tsa_password = None
            secrets_to_redact.clear()

    def _resolve_pkcs11_pin(
        self,
        api_settings: Any,
        request_pin: str | None,
    ) -> str | None:
        """Resolve the token PIN precedence: opt-in request, config, PIN file."""
        allow_request_pin = bool(getattr(api_settings, "allow_request_pin", False))
        if request_pin:
            if not allow_request_pin:
                raise ConfigurationError("Per-request PIN is not allowed")
            return request_pin
        configured_pin = _secret_value(getattr(api_settings, "pkcs11_pin", None))
        if configured_pin:
            return configured_pin
        pin_file = getattr(api_settings, "pkcs11_pin_file", None)
        if pin_file:
            try:
                contents = Path(pin_file).read_text(encoding="utf-8").rstrip("\r\n")
            except OSError as exc:
                raise ConfigurationError("Token PIN file could not be read") from exc
            if contents:
                return contents
        return None

    def _select_pkcs11_cert_id(
        self,
        nss_handler: Any,
        api_settings: Any,
    ) -> bytes | None:
        """Select the signing certificate ID configured for the token."""
        cert_id_hex = getattr(api_settings, "pkcs11_cert_id_hex", None)
        if cert_id_hex:
            try:
                return bytes.fromhex(str(cert_id_hex).strip())
            except ValueError as exc:
                raise ConfigurationError("Invalid pkcs11_cert_id_hex value") from exc

        cert_label = getattr(api_settings, "pkcs11_cert_label", None)
        try:
            certificates = list(nss_handler.list_certificates() or [])
        except TypeError:
            certificates = []

        if cert_label:
            for cert in certificates:
                if getattr(cert, "label", None) != cert_label:
                    continue
                if not getattr(cert, "can_sign", True):
                    continue
                cert_id = getattr(cert, "pkcs11_id", None)
                return bytes(cert_id) if cert_id else None
            raise CertificateNotFoundError(
                f"Certificate labelled '{cert_label}' was not found on the token"
            )

        for cert in certificates:
            if getattr(cert, "can_sign", False):
                cert_id = getattr(cert, "pkcs11_id", None)
                return bytes(cert_id) if cert_id else None
        return None

    def _handle_signing_result(
        self,
        job_id: str,
        job: SigningJob,
        request: SignRequest,
        result: Any,
        *,
        pdf_password: str | None,
        secrets_to_redact: list[str | None],
    ) -> None:
        """Process a SigningResult, run fallback verification and update the job."""
        warnings: list[str] = []
        for item in getattr(result, "warnings", None) or []:
            if not str(item).strip():
                continue
            cleaned_warning = _sanitize_diagnostic(item, secrets_to_redact)
            if cleaned_warning and cleaned_warning not in warnings:
                warnings.append(cleaned_warning)

        if not getattr(result, "success", False):
            error_candidate = getattr(result, "output_path", None) or job.output_path
            if error_candidate:
                self._delete_output_file(Path(error_candidate), job_id)
            error_text = _sanitize_diagnostic(
                getattr(result, "error", None) or "Unknown signing error",
                secrets_to_redact,
            )
            if not error_text:
                error_text = "Signing failed"
            error_code = self._classify_result_error(result)
            self._fail_job(
                job,
                error_code,
                error_text,
                warnings=warnings,
                verified=False,
            )
            logger.error(f"Job {job_id} failed: {error_code}")
            return

        output_candidate = getattr(result, "output_path", None) or job.output_path
        if output_candidate is None:
            failure_message = "Post-sign verification failed: no signed output"
            self._fail_job(
                job,
                "verification_failed",
                failure_message,
                warnings=warnings,
                verified=False,
            )
            logger.error(f"Job {job_id} failed: verification_failed")
            return

        output_path = Path(output_candidate)
        field_name = getattr(result, "field_name", None) or request.field_name
        verification = getattr(result, "verification", None)
        if verification is None:
            verifier = verify_signed_output
            if verifier is _ORIGINAL_VERIFY_SIGNED_OUTPUT:
                verifier = _post_sign_module.verify_signed_output
            try:
                if pdf_password is not None:
                    try:
                        verification = verifier(
                            output_path,
                            signature_field=field_name,
                            password=pdf_password,
                        )
                    except TypeError as type_error:
                        if "password" not in str(type_error).lower():
                            raise
                        verification = verifier(
                            output_path,
                            signature_field=field_name,
                        )
                else:
                    verification = verifier(
                        output_path,
                        signature_field=field_name,
                    )
            except Exception as exc:
                detail = _sanitize_diagnostic(
                    str(exc).strip() or type(exc).__name__, secrets_to_redact
                )
                if detail not in warnings:
                    warnings.append(detail)
                self._delete_output_file(output_path, job_id)
                self._fail_job(
                    job,
                    "verification_failed",
                    _truncate(f"Post-sign verification failed: {detail}"),
                    warnings=warnings,
                    verified=False,
                )
                logger.error(f"Job {job_id} failed: verification_failed")
                return

        raw_level = getattr(verification, "pades_level", None)
        level = getattr(raw_level, "value", raw_level)
        if not isinstance(level, str):
            level = None

        if verification.checked and verification.valid:
            if not verification.trusted:
                trust_warning = "Signer certificate is not trusted"
                if trust_warning not in warnings:
                    warnings.append(trust_warning)
            receipt_path: Path | None = None
            if bool(getattr(request, "receipt", False)):
                receipt_path = self._generate_receipt_for_output(
                    output_path=output_path,
                    verification=verification,
                    pdf_password=pdf_password,
                    warnings=warnings,
                    secrets_to_redact=secrets_to_redact,
                )
            with self._lock:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.output_path = output_path
                job.receipt_path = receipt_path
                job.pades_level = level
                job.verified = True
                job.trusted = bool(verification.trusted)
                job.error = None
                job.error_code = None
                job.warnings = warnings
            logger.info(
                f"Job {job_id} completed successfully (verified, PAdES {level or 'unknown'})"
            )
            return

        reasons = getattr(verification, "reasons", None) or []
        human_reason = reasons[0] if reasons else None
        detail = (
            human_reason or getattr(verification, "error", None) or "signature verification failed"
        )
        detail = _sanitize_diagnostic(str(detail), secrets_to_redact)
        if not detail:
            detail = "signature verification failed"
        if detail not in warnings:
            warnings.append(detail)
        self._delete_output_file(output_path, job_id)
        self._fail_job(
            job,
            "verification_failed",
            _truncate(f"Post-sign verification failed: {detail}"),
            warnings=warnings,
            verified=False,
        )
        logger.error(f"Job {job_id} failed: verification_failed")

    @staticmethod
    def _classify_error_text(error_text: str | None) -> str:
        """Classify a raw signing/diagnostic error string into a stable code."""
        text = str(error_text or "").lower()
        if "timestamp" in text or "tsa" in text:
            return "tsa_failed"
        if ("pkcs#12" in text or "pkcs12" in text or ".p12" in text or ".pfx" in text) and (
            "password" in text or "decrypt" in text or "certificate" in text
        ):
            return "signing_credentials_invalid"
        if "incorrect pin" in text or "token locked" in text:
            return "token_authentication_failed"
        if ("pin" in text or "token" in text) and any(
            token in text
            for token in ("incorrect", "locked", "authentication failed", "failed to authenticate")
        ):
            return "token_authentication_failed"
        if "certificate" in text and ("not found" in text or "labelled" in text):
            return "certificate_not_found"
        if "certificate" in text and ("password" in text or "decrypt" in text):
            return "signing_credentials_invalid"
        if "certificate" in text:
            return "signing_credentials_invalid"
        if ("token" in text or "pkcs#11" in text or "pkcs11" in text) and any(
            token in text for token in ("not found", "unavailable", "no active", "nss")
        ):
            return "token_unavailable"
        if "pkcs#11" in text or "pkcs11" in text:
            return "token_unavailable"
        if "pdf" in text and any(
            token in text
            for token in (
                "encrypt",
                "password",
                "protect",
                "corrupt",
                "cannot be signed",
                "permission",
            )
        ):
            return "pdf_error"
        if "password" in text and ("pdf" in text or "decrypt" in text):
            return "pdf_error"
        return "signing_failed"

    @staticmethod
    def _classify_result_error(result: Any) -> str:
        """Resolve a stable error code from a legacy or structured SigningResult."""
        explicit_code = _safe_error_code(getattr(result, "error_code", None))
        if explicit_code:
            return explicit_code
        return SigningService._classify_error_text(str(getattr(result, "error", None) or ""))

    @staticmethod
    def _classify_exception(exc: Exception) -> tuple[str, str]:
        """Map worker exceptions to stable codes and non-secret messages."""
        if isinstance(exc, CertificatePasswordError):
            return ("signing_credentials_invalid", "Signing credentials could not be loaded")
        if isinstance(exc, CertificateNotFoundError):
            return ("certificate_not_found", "Signing certificate was not found")
        if isinstance(exc, CertificateError):
            return ("signing_credentials_invalid", "Signing credentials are invalid")
        if isinstance(exc, TokenAuthenticationError):
            return ("token_authentication_failed", "Token authentication failed")
        if isinstance(exc, (TokenNotFoundError, NSSConfigError)):
            return ("token_unavailable", "Signing token is unavailable")
        if isinstance(exc, ConfigurationError):
            return ("signing_not_configured", "Signing configuration is invalid")
        if isinstance(exc, TimestampError):
            return ("tsa_failed", "Timestamp service failed")
        if isinstance(exc, ValueError) and "tsa url" in str(exc).lower():
            return ("invalid_tsa_url", "Invalid TSA URL")
        if isinstance(exc, (PDFCorruptedError, PDFProtectedError)):
            return ("pdf_error", "PDF could not be opened for signing")
        text = str(exc).lower()
        if "timestamp" in text or "tsa" in text:
            return ("tsa_failed", "Timestamp service failed")
        if isinstance(exc, SigningError):
            if "password" in text or "encrypt" in text or "pdf" in text:
                return ("pdf_error", "PDF could not be opened for signing")
            return ("signing_failed", "Signing failed")
        generic_code = SigningService._classify_error_text(str(exc))
        messages = {
            "signing_credentials_invalid": "Signing credentials are invalid",
            "certificate_not_found": "Signing certificate was not found",
            "token_authentication_failed": "Token authentication failed",
            "token_unavailable": "Signing token is unavailable",
            "pdf_error": "PDF could not be opened for signing",
            "tsa_failed": "Timestamp service failed",
        }
        return (generic_code, messages.get(generic_code, "Signing failed"))

    def _generate_receipt_for_output(
        self,
        *,
        output_path: Path,
        verification: Any,
        pdf_password: str | None,
        warnings: list[str],
        secrets_to_redact: list[str | None],
    ) -> Path | None:
        """Generate a separate receipt for a verified output; warn on failure."""
        receipt_path = output_path.with_name(f"{output_path.stem}_receipt.pdf")
        try:
            build_verification_receipt(
                verification,
                output_path,
                receipt_path,
                password=pdf_password,
                warnings=warnings,
            )
        except Exception as exc:
            detail = _sanitize_diagnostic(
                str(exc).strip() or type(exc).__name__,
                secrets_to_redact,
            )
            message = f"Verification receipt could not be generated: {detail}"
            if message not in warnings:
                warnings.append(message)
            logger.warning(f"Verification receipt could not be generated for {output_path.name}")
            return None
        return receipt_path

    def _fail_job(
        self,
        job: SigningJob,
        error_code: str,
        error: str,
        *,
        warnings: list[str] | None = None,
        verified: bool | None = None,
    ) -> None:
        """Mark a job failed and clear any downloadable output reference."""
        if job.receipt_path is not None:
            self._delete_receipt_file(job.receipt_path, job.job_id)
        with self._lock:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.output_path = None
            job.receipt_path = None
            job.error = _truncate(error)
            job.error_code = error_code
            job.verified = verified
            job.trusted = None
            job.pades_level = None
            if warnings is not None:
                job.warnings = warnings

    def _delete_output_file(self, output_path: Path, job_id: str) -> None:
        try:
            output_path.unlink(missing_ok=True)
        except OSError as cleanup_error:
            logger.warning(f"Could not delete unverified output for job {job_id}: {cleanup_error}")

    def _delete_receipt_file(self, receipt_path: Path, job_id: str) -> None:
        try:
            receipt_path.unlink(missing_ok=True)
        except OSError as cleanup_error:
            logger.warning(f"Could not delete receipt for job {job_id}: {cleanup_error}")

    @staticmethod
    def _cleanup_uploaded_p12(path: Path | None) -> None:
        """Delete a temporary per-request PKCS#12 upload after the job."""
        if path is None:
            return
        try:
            candidate = Path(path)
            candidate.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning(f"Could not clean up uploaded PKCS#12 file: {exc}")

    @staticmethod
    def _clear_request_secrets(request: SignRequest) -> None:
        """Drop secret fields from the transient request object."""
        for attribute in ("pdf_password", "pin", "p12_password"):
            if hasattr(request, attribute):
                try:
                    setattr(request, attribute, None)
                except Exception as exc:  # pragma: no cover - defensive cleanup
                    logger.debug(f"Could not clear transient request secret field: {exc}")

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
        self._cleanup_receipt_file(job)

    def cleanup_old_jobs(self, max_age_hours: int | None = None) -> int:
        """
        Clean up jobs older than max_age_hours.

        Args:
            max_age_hours: Maximum age in hours (default from settings)

        Returns:
            Number of jobs cleaned up
        """
        max_age = max_age_hours or self._api_settings().temp_file_retention_hours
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

    def _cleanup_receipt_file(self, job: SigningJob) -> None:
        """Remove generated verification receipt if it exists."""
        if job.receipt_path and job.receipt_path.exists():
            try:
                job.receipt_path.unlink()
                logger.debug(f"Cleaned up verification receipt: {job.receipt_path}")
            except Exception as e:
                logger.warning(f"Failed to clean up verification receipt: {e}")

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

        # Validate MIME type using python-magic (deep inspection). Skip the
        # probe on Windows: python-magic does not bundle libmagic and its
        # import-time DLL search can pick up the incompatible MSYS/Cygwin
        # libmagic DLL from Git for Windows, hanging or crashing the process.
        # The PDF header checks above still apply there.
        if get_platform() == Platform.WINDOWS:
            logger.debug("python-magic disabled on Windows; relying on PDF header checks")
            return

        try:
            import magic
        except Exception as exc:
            logger.debug(f"python-magic not available; skipping deep MIME inspection: {exc}")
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
