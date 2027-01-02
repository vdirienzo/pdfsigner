"""
Sign endpoints for PDF signing operations.

Provides REST API for asynchronous PDF signing with job tracking.
Signing credentials (PKCS#12/PKCS#11) are configured server-side and built
inside the background worker; per-request secrets are never stored or logged.
"""

import asyncio
import math
import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    UploadFile,
    status,
)
from fastapi.responses import FileResponse
from loguru import logger
from pydantic import SecretStr, ValidationError

from pdfsigner.api.config import get_api_settings, signing_status
from pdfsigner.api.middleware.auth import get_current_user_or_api_key
from pdfsigner.api.schemas.sign import SignJobStatus, SignRequest, SignResponse
from pdfsigner.api.services.signing_service import (
    AutoFieldResolutionError,
    SigningJob,
    SigningService,
    get_signing_service,
    resolve_auto_field_name,
)
from pdfsigner.api.services.upload_handler import validate_and_save_upload
from pdfsigner.core.certificate.pkcs12_certificate import (
    MAX_PKCS12_BYTES,
    create_pkcs12_signer,
)
from pdfsigner.core.pdf_security import PdfAccessInfo, probe_pdf_access
from pdfsigner.core.rbac import Permission, check_permission
from pdfsigner.core.signer.appearance_defaults import validate_template_name
from pdfsigner.core.users.user_model import User
from pdfsigner.exceptions import CertificateError

router = APIRouter(prefix="/api/v1/sign", tags=["signing"])


def _error_detail(
    code: str,
    message: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Stable error payload with both common code keys for clients."""
    detail: dict[str, Any] = {"error_code": code, "code": code, "message": message}
    if extra:
        detail.update(extra)
    return detail


def _http_error(
    status_code: int,
    code: str,
    message: str,
    *,
    extra: dict[str, Any] | None = None,
) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail=_error_detail(code, message, extra),
    )


def _signing_not_configured_error() -> HTTPException:
    return _http_error(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "signing_not_configured",
        "Signing is not configured on this server",
    )


def _map_validation_error(exc: ValidationError) -> tuple[str, str]:
    """Map a Pydantic request error to a stable code without echoing input."""
    errors = exc.errors()
    messages: list[str] = []
    code = "invalid_request"
    for error in errors:
        location = tuple(str(part) for part in error.get("loc", ()))
        raw_message = str(error.get("msg", "Invalid request"))
        message = raw_message.removeprefix("Value error, ")
        messages.append(message)
        if "add_archive_ts" in raw_message or "add_archive_ts" in location:
            code = "archive_requires_ltv"
        elif "tsa_url" in location or "tsa url" in message.lower():
            code = "invalid_tsa_url"
        elif "signature_page" in location or "signature_page" in message:
            code = "invalid_page"
        elif "signature_position" in location or "signature_position" in message:
            code = "invalid_position"
        elif "signature_template" in location or "signature_template" in message:
            code = "invalid_template"
        elif "qr_code" in location or "qr_code" in raw_message:
            code = "qr_requires_visible"
        elif "width_mm" in location or "height_mm" in location:
            code = "invalid_dimensions"
        elif "pdf_password" in location:
            code = "invalid_password"
        elif "p12_password" in location or "p12_password" in raw_message:
            code = "conflicting_credentials" if "pin" in raw_message else "invalid_password"
    message = "; ".join(messages) if messages else "Invalid signing request"
    return code, message


def _map_probe_failure(info: PdfAccessInfo) -> HTTPException:
    """Translate an encrypted/unreadable upload probe into a safe HTTP error."""
    if info.state == "password_required":
        return _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "password_required",
            "PDF is encrypted and requires a password",
        )
    if info.state == "password_incorrect":
        return _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "password_incorrect",
            "Incorrect PDF password",
        )
    if info.state == "owner_required":
        return _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "owner_password_required",
            "The supplied PDF password does not allow signing; owner password required",
        )
    if info.state == "unsupported":
        return _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "unsupported_encryption",
            "PDF encryption is not supported for signing",
        )
    return _http_error(
        status.HTTP_400_BAD_REQUEST,
        "invalid_pdf",
        "PDF could not be read",
    )


def _get_pdf_page_count(path: Any, password: str | None) -> int | None:
    """Return the number of pages in a PDF, authenticating when needed."""
    try:
        import fitz

        doc = fitz.open(path)
        try:
            if getattr(doc, "needs_pass", False):
                if not doc.authenticate(password or ""):
                    return None
            return int(doc.page_count)
        finally:
            doc.close()
    except Exception:
        return None


def _cleanup_temp_input(temp_path: Any) -> None:
    try:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
    except OSError as exc:
        logger.warning(f"Could not clean up rejected upload: {exc}")


async def _save_pkcs12_upload(p12_file: UploadFile, username: str) -> Path:
    """Stream an uploaded PKCS#12 bundle to a bounded temp file (mode 0600)."""
    settings = get_api_settings()
    temp_dir = settings.temp_dir
    temp_dir.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        suffix=".p12",
        prefix=f"p12_{username}_",
        dir=str(temp_dir),
    )
    temp_path = Path(temp_name)
    total = 0
    try:
        with os.fdopen(fd, "wb") as handle:
            while chunk := await p12_file.read(8192):
                total += len(chunk)
                if total > MAX_PKCS12_BYTES:
                    raise _http_error(
                        status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        "p12_too_large",
                        f"PKCS#12 file exceeds the maximum size of {MAX_PKCS12_BYTES} bytes",
                    )
                handle.write(chunk)
        if total == 0:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "invalid_p12_file",
                "Uploaded PKCS#12 file is empty",
            )
    except HTTPException:
        _cleanup_temp_input(temp_path)
        raise
    except OSError as exc:
        _cleanup_temp_input(temp_path)
        logger.error(f"Failed to save uploaded PKCS#12 file: {type(exc).__name__}")
        raise _http_error(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "signing_job_failed",
            "Failed to save uploaded PKCS#12 file",
        ) from None
    return temp_path


def _parse_dimension(raw: str | None, field_label: str) -> float | None:
    """Parse a form dimension without echoing raw input in validation errors."""
    if raw is None:
        return None
    stripped = raw.strip()
    if not stripped:
        return None
    try:
        value = float(stripped)
    except (TypeError, ValueError):
        raise _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_dimensions",
            f"{field_label} must be a number",
        ) from None
    if not math.isfinite(value):
        raise _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_dimensions",
            f"{field_label} must be a finite number",
        )
    return value


@router.post(
    "/",
    response_model=SignResponse,
    summary="Sign a PDF document",
    description=(
        "Create an asynchronous PDF signing job using the server-side PKCS#11 or "
        "PKCS#12 credential. Supports appearance template/position, page selection, "
        "existing /Sig fields, offline-verifiable QR payloads, LTV/archive timestamps, "
        "optional TSA override and passwords for encrypted inputs. Completed jobs are "
        "verified offline before download; set receipt=true to also generate a separate, "
        "non-modifying verification receipt PDF."
    ),
)
async def sign_document(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description="PDF file to sign"),
    reason: str | None = Form(None, max_length=255),
    location: str | None = Form(None, max_length=255),
    contact_info: str | None = Form(None, max_length=255),
    visible_signature: bool | None = Form(None),
    signature_page: str | None = Form(None, max_length=64),
    signature_template: str | None = Form(None, max_length=255),
    signature_position: str | None = Form(None, max_length=64),
    qr_code: bool | None = Form(None),
    field_name: str | None = Form(None, max_length=255),
    width_mm: str | None = Form(None),
    height_mm: str | None = Form(None),
    tsa_url: str | None = Form(None),
    embed_ltv: bool = Form(True),
    add_archive_ts: bool = Form(False),
    receipt: bool = Form(False),
    pdf_password: SecretStr | None = Form(None),
    p12_file: UploadFile | None = File(
        None,
        description="Optional per-request PKCS#12 (.p12/.pfx) bundle (max 5 MB)",
    ),
    p12_password: SecretStr | None = Form(None),
    pin: SecretStr | None = Form(None),
    current_user: User = Depends(get_current_user_or_api_key),
    _perm: None = Depends(check_permission(Permission.SIGN)),
    signing_service: SigningService = Depends(get_signing_service),
) -> SignResponse:
    """
    Sign a PDF document asynchronously.

    Accepts a PDF file and signing parameters (template, position, QR code,
    field, dimensions, LTV/archive timestamps, optional TSA override), creates
    a background job, and returns a job ID for tracking. Identical to CLI
    options, QR codes require a visible stamp: ``qr_code=true`` with
    ``visible_signature=false`` is rejected with 422 ``qr_requires_visible``.
    The signing credential is configured server-side; token PINs are only
    accepted per request when ``allow_request_pin`` is enabled.
    """
    api_settings = get_api_settings()
    backend = getattr(api_settings, "signing_backend", "pkcs11")
    uploaded_p12 = p12_file is not None

    if uploaded_p12:
        if pin is not None:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "conflicting_credentials",
                "Uploaded PKCS#12 cannot be combined with a token PIN",
            )
        if backend == "pkcs11":
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "conflicting_credentials",
                "Uploaded PKCS#12 cannot be combined with the token backend",
            )
        if p12_password is None:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "p12_password_required",
                "A password is required for the uploaded PKCS#12 file",
            )
        if len(p12_password.get_secret_value()) > 1024:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "invalid_password",
                "PKCS#12 password exceeds the maximum allowed length",
            )
    else:
        if p12_password is not None:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "p12_file_required",
                "p12_password requires an uploaded p12_file",
            )
        if not signing_status(api_settings)["configured"]:
            raise _signing_not_configured_error()

    if pin is not None:
        if not getattr(api_settings, "allow_request_pin", False):
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "request_pin_not_allowed",
                "Per-request token PIN is disabled on this server",
            )
        if not pin.get_secret_value():
            pin = None
        elif len(pin.get_secret_value()) > 512:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "invalid_pin",
                "Token PIN exceeds the maximum allowed length",
            )

    if pdf_password is not None and len(pdf_password.get_secret_value()) > 1024:
        raise _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_password",
            "PDF password exceeds the maximum allowed length",
        )

    parsed_width = _parse_dimension(width_mm, "width_mm")
    parsed_height = _parse_dimension(height_mm, "height_mm")

    try:
        sign_request = SignRequest(
            reason=reason,
            location=location,
            contact_info=contact_info,
            visible_signature=visible_signature,
            signature_page=signature_page,
            signature_template=signature_template,
            signature_position=signature_position,
            qr_code=qr_code,
            field_name=field_name,
            width_mm=parsed_width,
            height_mm=parsed_height,
            tsa_url=tsa_url,
            embed_ltv=embed_ltv,
            add_archive_ts=add_archive_ts,
            receipt=receipt,
            pdf_password=pdf_password,
            pin=pin,
            p12_password=p12_password if uploaded_p12 else None,
        )
    except ValidationError as exc:
        code, message = _map_validation_error(exc)
        raise _http_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            code,
            message,
        ) from None

    try:
        validate_template_name(sign_request.signature_template)
    except ValueError:
        raise _http_error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_template",
            "Signature template does not exist",
        ) from None

    # Validate and save uploaded file
    safe_filename, temp_path = await validate_and_save_upload(file, current_user.username)

    pdf_password_value = (
        sign_request.pdf_password.get_secret_value()
        if sign_request.pdf_password is not None
        else None
    )
    scheduled = False
    p12_temp_path: Path | None = None
    p12_owned_by_job = False
    try:
        probe = await asyncio.to_thread(
            probe_pdf_access,
            temp_path,
            pdf_password_value,
            create_new_field=sign_request.field_name is None,
        )
        if probe.state != "ok":
            raise _map_probe_failure(probe)

        if sign_request.field_name == "auto":
            try:
                resolved_field = await asyncio.to_thread(
                    resolve_auto_field_name,
                    temp_path,
                    sign_request,
                    pdf_password_value,
                )
            except AutoFieldResolutionError as exc:
                raise _http_error(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    exc.code,
                    exc.message,
                    extra={
                        "available_fields": list(exc.available_fields),
                        "available_names": list(exc.available_fields),
                        "reasons": list(exc.reasons),
                        "blockers": list(exc.reasons),
                    },
                ) from None
            sign_request = sign_request.model_copy(update={"field_name": resolved_field})

        if sign_request.signature_page is not None and sign_request.signature_page.isdigit():
            page_count = await asyncio.to_thread(
                _get_pdf_page_count,
                temp_path,
                pdf_password_value,
            )
            if page_count is None or page_count <= 0:
                raise _http_error(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "invalid_pdf",
                    "PDF could not be read",
                )
            requested_page = int(sign_request.signature_page)
            if requested_page > page_count:
                raise _http_error(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "page_out_of_range",
                    f"Requested signature page {requested_page} exceeds "
                    f"the document page count ({page_count})",
                )

        if uploaded_p12:
            if p12_file is None or p12_password is None:
                raise _http_error(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "p12_password_required",
                    "A password is required for the uploaded PKCS#12 file",
                )
            p12_temp_path = await _save_pkcs12_upload(p12_file, current_user.username)
            try:
                await asyncio.to_thread(
                    create_pkcs12_signer,
                    p12_temp_path,
                    p12_password.get_secret_value(),
                )
            except CertificateError:
                raise _http_error(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "signing_credentials_invalid",
                    "PKCS#12 password is incorrect or the bundle is invalid",
                ) from None
            except Exception:
                raise _http_error(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "signing_credentials_invalid",
                    "PKCS#12 credentials could not be loaded",
                ) from None

        # Create job and schedule background signing
        job_id = signing_service.create_job(
            filename=safe_filename,
            input_path=temp_path,
            user_id=current_user.username,
        )

        background_tasks.add_task(
            signing_service.sign_pdf_background,
            job_id=job_id,
            request=sign_request,
            uploaded_p12_path=p12_temp_path,
        )
        scheduled = True
        p12_owned_by_job = p12_temp_path is not None

        logger.info(f"Created signing job {job_id} for user {current_user.username}")

        return SignResponse(
            job_id=job_id,
            status="pending",
            message="Signing job created successfully",
            download_url=None,
        )

    except HTTPException:
        if not scheduled:
            _cleanup_temp_input(temp_path)
            if p12_temp_path is not None and not p12_owned_by_job:
                _cleanup_temp_input(p12_temp_path)
            sign_request.p12_password = None
        raise
    except Exception:
        if not scheduled:
            _cleanup_temp_input(temp_path)
            if p12_temp_path is not None and not p12_owned_by_job:
                _cleanup_temp_input(p12_temp_path)
            sign_request.p12_password = None
        logger.error("Failed to create signing job")
        raise _http_error(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "signing_job_failed",
            "Failed to create signing job",
        ) from None
    finally:
        pdf_password_value = None


def _get_job_or_404(signing_service: SigningService, job_id: str, username: str) -> SigningJob:
    """Retrieve job and verify ownership, raising HTTP errors."""

    job = signing_service.get_job(job_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} not found",
        )

    if not signing_service.verify_job_ownership(job_id, username):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to access this job",
        )

    return job


@router.get("/{job_id}/status", response_model=SignJobStatus)
async def get_sign_status(
    job_id: str,
    current_user: User = Depends(get_current_user_or_api_key),
    _perm: None = Depends(check_permission(Permission.VIEW)),
    signing_service: SigningService = Depends(get_signing_service),
) -> SignJobStatus:
    """Get status of a signing job."""
    job = _get_job_or_404(signing_service, job_id, current_user.username)

    download_url = None
    if job.status == "completed" and job.output_path:
        download_url = f"/api/v1/sign/{job_id}/download"
    receipt_available = bool(
        job.status == "completed"
        and job.receipt_path is not None
        and Path(job.receipt_path).exists()
    )
    receipt_url = f"/api/v1/sign/{job_id}/receipt" if receipt_available else None

    return SignJobStatus(
        job_id=job.job_id,
        status=job.status,
        filename=job.filename,
        created_at=job.created_at.isoformat(),
        completed_at=job.completed_at.isoformat() if job.completed_at else None,
        error=job.error,
        error_code=job.error_code,
        download_url=download_url,
        pades_level=job.pades_level,
        verified=job.verified,
        trusted=job.trusted,
        warnings=list(job.warnings),
        receipt_available=receipt_available,
        receipt_url=receipt_url,
    )


@router.get("/{job_id}/download")
async def download_signed_pdf(
    job_id: str,
    current_user: User = Depends(get_current_user_or_api_key),
    _perm: None = Depends(check_permission(Permission.VIEW)),
    signing_service: SigningService = Depends(get_signing_service),
) -> FileResponse:
    """Download signed PDF for a completed signing job."""
    job = _get_job_or_404(signing_service, job_id, current_user.username)

    if job.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Job is not completed (status: {job.status})",
        )

    if not job.output_path or not job.output_path.exists():
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Signed file is no longer available (may have expired)",
        )

    logger.info(f"User {current_user.username} downloading signed PDF for job {job_id}")

    return FileResponse(
        path=str(job.output_path),
        media_type="application/pdf",
        filename=job.output_path.name,
    )


@router.get("/{job_id}/receipt")
async def download_verification_receipt(
    job_id: str,
    current_user: User = Depends(get_current_user_or_api_key),
    _perm: None = Depends(check_permission(Permission.VIEW)),
    signing_service: SigningService = Depends(get_signing_service),
) -> FileResponse:
    """Download the separate verification receipt for a completed signing job."""
    job = _get_job_or_404(signing_service, job_id, current_user.username)

    if job.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Job is not completed (status: {job.status})",
        )

    if not job.receipt_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Verification receipt is not available for this job",
        )
    if not job.receipt_path.exists():
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Verification receipt is no longer available (may have expired)",
        )

    logger.info(f"User {current_user.username} downloading verification receipt for job {job_id}")

    return FileResponse(
        path=str(job.receipt_path),
        media_type="application/pdf",
        filename=job.receipt_path.name,
    )


@router.get("/health", include_in_schema=False)
async def signing_health() -> dict[str, Any]:
    """Health check for signing service (no secrets exposed)."""
    api_settings = get_api_settings()
    backend_info = signing_status(api_settings)
    return {
        "status": "healthy",
        "service": "signing",
        "backend": backend_info["backend"],
        "signing_backend": backend_info["backend"],
        "configured": backend_info["configured"],
    }
