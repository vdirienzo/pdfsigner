"""Thin adapters between the PySide6 GUI and the existing PDFSigner core.

No signing, PKCS#11 or validation logic is reimplemented here: these
functions only normalize the real and dry-run core APIs into the small
dataclasses consumed by Qt workers and widgets.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from loguru import logger

from pdfsigner.config.settings import get_settings
from pdfsigner.core.certificate.pkcs12_certificate import (
    Pkcs12CertificateInfo,
    create_pkcs12_signer,
    inspect_pkcs12,
)
from pdfsigner.core.mock import MockBatchManager, MockNSSHandler
from pdfsigner.core.pdf_security import probe_pdf_access
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.output_paths import resolve_output_path
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signing_plan import (
    SigningDefaults,
    SigningPlan,
    SigningPlanOverride,
    build_signing_plan,
)
from pdfsigner.core.token.cert_selector import CertificateSelector
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.core.validator.pdf_validator import PDFValidator, ValidationResult
from pdfsigner.core.validator.post_sign import (
    VERIFICATION_SKIP_REASONS,
    format_verification_skip_reason,
)
from pdfsigner.exceptions import (
    CertificateExpiredError,
    CertificateLoadError,
    CertificateNotFoundError,
    CertificateNotYetValidError,
    CertificatePasswordError,
    NSSConfigError,
    TokenAuthenticationError,
    TokenNotFoundError,
)
from pdfsigner.gui.models import (
    CertificateChoice,
    PdfInspection,
    ProgressInfo,
    SignFileResult,
    SignOutcome,
    SignRequest,
    normalize_pdf_passwords,
    normalize_pdf_path,
)
from pdfsigner.i18n import _


class SigningCancelledError(Exception):
    """Internal signal used to stop a simulated batch immediately."""


def friendly_error_message(exc: BaseException) -> str:
    """Translate core exceptions into actionable, user-facing messages."""
    if isinstance(exc, TokenNotFoundError):
        detail = str(exc).strip() or "USB token not detected."
        return f"{detail}\n\nCheck that the token is connected and its PKCS#11 driver is installed."
    if isinstance(exc, NSSConfigError):
        return (
            f"{exc}\n\nSet a valid NSS database path in Preferences (Ctrl+,) or run the NSS setup."
        )
    if isinstance(exc, TokenAuthenticationError):
        return str(exc).strip() or "Incorrect PIN or authentication failed."
    if isinstance(exc, CertificateNotFoundError):
        return (
            f"{exc}\n\n"
            "Make sure the token contains a valid signing certificate that has not expired."
        )
    if isinstance(exc, CertificatePasswordError):
        detail = (
            str(exc).strip() or "Incorrect password or unable to decrypt the PKCS#12 certificate."
        )
        return f"{detail}\n\nCheck the PKCS#12 password and try again."
    if isinstance(exc, CertificateLoadError):
        detail = str(exc).strip() or "Unable to load the PKCS#12 certificate."
        return (
            f"{detail}\n\n"
            "Choose a valid PKCS#12 (.p12/.pfx) certificate bundle with a supported "
            "private key and signing certificate."
        )
    if isinstance(exc, CertificateExpiredError):
        detail = str(exc).strip() or "The certificate has expired."
        return f"{detail}\n\nChoose a certificate that is still valid."
    if isinstance(exc, CertificateNotYetValidError):
        detail = str(exc).strip() or "The certificate is not yet valid."
        return f"{detail}\n\nChoose a certificate whose validity period has started."
    message = str(exc).strip()
    return message or exc.__class__.__name__


def _display_name_from_subject(subject: str, fallback: str) -> str:
    """Extract the common name from an RFC4514 subject, falling back to label."""
    for part in subject.split(","):
        stripped = part.strip()
        if stripped.upper().startswith("CN="):
            value = stripped[3:].strip()
            if value:
                return value
    return fallback


def _normalize_mock_certificate(cert: Any) -> CertificateChoice:
    info = cert.info
    not_before = info.not_before if isinstance(info.not_before, datetime) else None
    not_after = info.not_after if isinstance(info.not_after, datetime) else None
    display_name = str(getattr(cert, "display_name", "") or info.subject)
    cert_chain_complete: bool | None = None
    if str(info.subject) == str(info.issuer):
        cert_chain_complete = False
    return CertificateChoice(
        label=display_name,
        display_name=display_name,
        subject=str(info.subject),
        issuer=str(info.issuer),
        serial_number=str(info.serial_number),
        not_before=(not_before.isoformat() if not_before else str(info.not_before)),
        not_after=(not_after.isoformat() if not_after else str(info.not_after)),
        pkcs11_id=bytes(info.pkcs11_id),
        days_until_expiry=int(getattr(cert, "days_until_expiry", 0)),
        is_expiring_soon=bool(getattr(cert, "is_expiring_soon", False)),
        can_sign=True,
        cert_chain_complete=cert_chain_complete,
    )


def _normalize_valid_certificate(cert: Any) -> CertificateChoice:
    info = cert.info
    cert_chain_complete: bool | None = None
    if str(info.subject) == str(info.issuer):
        cert_chain_complete = False
    return CertificateChoice(
        label=str(info.label),
        display_name=str(cert.display_name),
        subject=str(info.subject),
        issuer=str(info.issuer),
        serial_number=str(info.serial_number),
        not_before=str(info.not_before),
        not_after=str(info.not_after),
        pkcs11_id=bytes(info.pkcs11_id),
        days_until_expiry=int(cert.days_until_expiry),
        is_expiring_soon=bool(cert.is_expiring_soon),
        can_sign=bool(info.can_sign),
        cert_chain_complete=cert_chain_complete,
    )


def certificate_choice_from_pkcs12(
    pkcs12_info: Pkcs12CertificateInfo,
    path: Path,
) -> CertificateChoice:
    """Convert validated PKCS#12 metadata into a normalized certificate choice."""
    info = pkcs12_info.info
    p12_path = Path(path)
    if pkcs12_info.cert_chain_complete is not None:
        cert_chain_complete: bool | None = pkcs12_info.cert_chain_complete
    elif pkcs12_info.has_chain:
        cert_chain_complete = None
    else:
        cert_chain_complete = False
    return CertificateChoice(
        label=str(info.label),
        display_name=str(info.label),
        subject=str(info.subject),
        issuer=str(info.issuer),
        serial_number=str(info.serial_number),
        not_before=str(info.not_before),
        not_after=str(info.not_after),
        pkcs11_id=b"",
        days_until_expiry=int(pkcs12_info.days_until_expiry),
        is_expiring_soon=bool(pkcs12_info.is_expiring_soon),
        can_sign=bool(info.can_sign),
        source="pkcs12",
        p12_path=p12_path,
        cert_chain_complete=cert_chain_complete,
    )


def load_certificates(
    *,
    dry_run: bool,
    pin: str | None = None,
    nss_db_path: Path | None = None,
    p12_path: Path | None = None,
    p12_password: str | None = None,
) -> list[CertificateChoice]:
    """Read signing certificates from a token, PKCS#12 file or dry-run mock.

    This function performs blocking PKCS#11/file I/O and must run in a worker
    thread, never on the GUI thread. In dry-run mode ``p12_path`` and
    ``p12_password`` are ignored and the simulated token certificates are
    returned.

    Raises:
        TokenAuthenticationError: In token mode when no PIN / wrong PIN.
        CertificateNotFoundError: When the token has no valid signing certs.
        TokenNotFoundError: When the token or PKCS#11 driver is unavailable.
        CertificatePasswordError: When a PKCS#12 password cannot decrypt the file.
        CertificateLoadError: When a PKCS#12 file is invalid or unsupported.
        CertificateExpiredError: When a PKCS#12 certificate has expired.
        CertificateNotYetValidError: When a PKCS#12 certificate is not yet valid.
    """
    if dry_run:
        mock = MockNSSHandler()
        try:
            mock.initialize()
            mock.connect_token()
            # The mock requires at least four characters; listing does not
            # depend on the real PIN, so use a neutral placeholder if unsaved.
            mock.authenticate(pin if pin and len(pin) >= 4 else "0000")
            certs = [_normalize_mock_certificate(cert) for cert in mock.get_certificates()]
            if not certs:
                raise CertificateNotFoundError("No simulated certificates available")
            return certs
        finally:
            mock.close()

    if p12_path is not None:
        source_path = Path(p12_path)
        pkcs12_info = inspect_pkcs12(source_path, p12_password or "")
        return [certificate_choice_from_pkcs12(pkcs12_info, source_path)]

    if not pin:
        raise TokenAuthenticationError(
            "A PIN is required to unlock the token and read its certificates."
        )

    handler = NSSHandler(nss_db_path=nss_db_path) if nss_db_path is not None else NSSHandler()
    try:
        handler.initialize()
        handler.connect_token()
        handler.authenticate(pin)
        valid_certs = CertificateSelector(handler).get_valid_certificates()
        return [_normalize_valid_certificate(cert) for cert in valid_certs]
    finally:
        try:
            handler.close()
        except Exception as exc:  # pragma: no cover - defensive cleanup
            logger.debug(f"Could not close token session after listing certs: {exc}")


def _normalize_progress(progress: Any, files: list[Path]) -> ProgressInfo:
    """Normalize BatchProgress / MockBatchProgress into ProgressInfo."""
    total = int(getattr(progress, "total", len(files)) or len(files))
    completed = int(getattr(progress, "completed", 0) or 0)
    failed = int(getattr(progress, "failed", 0) or 0)
    raw_current = getattr(progress, "current_file", None)
    current_path: Path | None = None
    current_file: str | None = None
    if raw_current:
        if isinstance(raw_current, Path):
            current_path = raw_current
            current_file = raw_current.name
        else:
            text = str(raw_current)
            current_path = Path(text)
            current_file = current_path.name
            if current_path not in files:
                # Real BatchManager reports only the basename.
                match = next((p for p in files if p.name == current_file), None)
                if match is not None:
                    current_path = match
    status = str(getattr(progress, "status", "") or "")
    message = str(getattr(progress, "message", "") or "")
    if not status:
        status = "processing" if current_file else "completed"
    percentage = float(getattr(progress, "percentage", 0.0) or 0.0)
    if percentage <= 0.0 and total:
        percentage = (completed + failed) / total * 100.0
    return ProgressInfo(
        total=total,
        completed=completed,
        failed=failed,
        current_file=current_file,
        current_path=current_path,
        percentage=percentage,
        status=status,
        message=message,
    )


def find_output_conflicts(files: list[Path], *, suffix: str = "_signed") -> list[Path]:
    """Return existing base output paths that would collide for a batch.

    Paths are resolved without touching the filesystem; only the base target
    (for example ``doc_signed.pdf``) is reported, never its numbered copies.
    """
    conflicts: list[Path] = []
    seen: set[str] = set()
    for raw_path in files:
        source = Path(raw_path)
        try:
            base = resolve_output_path(source, suffix, overwrite=True)
            free = resolve_output_path(source, suffix, overwrite=False)
        except (OSError, ValueError):
            continue
        if free == base:
            continue
        key = str(base)
        if key not in seen:
            seen.add(key)
            conflicts.append(base)
    return conflicts


def _pades_level_text(value: Any) -> str | None:
    """Normalize a PAdES level enum/value into a compact display string."""
    if value is None:
        return None
    text = getattr(value, "value", value)
    if not isinstance(text, str):
        text = str(text)
    text = text.strip()
    if not text or text.lower() == "unknown":
        return None
    return text


def _normalize_verification(
    raw: Any,
    _warnings: list[str] | None = None,
) -> tuple[bool | None, str | None, str | None, bool | None, str | None]:
    """Map a raw SignedOutputVerification-like object to GUI fields.

    Skip state is taken from the structured ``verification_skipped_reason``
    (or the verification error code), never by matching localized warning
    text.
    """
    verification = getattr(raw, "verification", None)
    raw_skip_reason = getattr(raw, "verification_skipped_reason", None)
    skip_reason = (raw_skip_reason.strip() or None) if isinstance(raw_skip_reason, str) else None
    if skip_reason is not None and skip_reason not in VERIFICATION_SKIP_REASONS:
        skip_reason = None
    if verification is None:
        if skip_reason is not None:
            return (
                None,
                None,
                format_verification_skip_reason(skip_reason),
                None,
                skip_reason,
            )
        return None, None, None, None, None

    checked = bool(getattr(verification, "checked", False))
    valid = bool(getattr(verification, "valid", False))
    trusted = bool(getattr(verification, "trusted", False))
    pades_level = _pades_level_text(getattr(verification, "pades_level", None)) if checked else None
    raw_reasons = getattr(verification, "reasons", None)
    reasons = (
        [str(reason).strip() for reason in raw_reasons if str(reason).strip()]
        if isinstance(raw_reasons, (list, tuple))
        else []
    )
    error = getattr(verification, "error", None)
    error_text = str(error).strip() if error else ""
    detail = (reasons[0] if reasons else "") or error_text

    if not checked:
        if skip_reason is None and error_text in VERIFICATION_SKIP_REASONS:
            skip_reason = error_text
        if skip_reason is not None:
            message = format_verification_skip_reason(skip_reason)
        else:
            message = format_verification_skip_reason(None, detail)
        return None, pades_level, message, None, skip_reason
    if valid and trusted:
        return True, pades_level, None, True, None
    if valid and not trusted:
        return True, pades_level, _("Signature intact, certificate untrusted"), False, None
    if detail:
        message = _("Verification failed: {}").format(detail)
    else:
        message = _("Verification failed")
    return False, pades_level, message, False, None


def _normalize_results(raw_results: list[Any]) -> list[SignFileResult]:
    results: list[SignFileResult] = []
    for raw in raw_results:
        output_path = getattr(raw, "output_path", None)
        raw_warnings = getattr(raw, "warnings", None)
        warnings = (
            [str(item) for item in raw_warnings if str(item).strip()]
            if isinstance(raw_warnings, (list, tuple))
            else []
        )
        success = bool(getattr(raw, "success", False))
        if success:
            (
                verified,
                pades_level,
                verification_message,
                trusted,
                verification_skipped_reason,
            ) = _normalize_verification(raw, warnings)
        else:
            (
                verified,
                pades_level,
                verification_message,
                trusted,
                verification_skipped_reason,
            ) = (None, None, None, None, None)
        results.append(
            SignFileResult(
                success=success,
                input_path=Path(getattr(raw, "input_path")),
                output_path=Path(output_path) if output_path else None,
                error=getattr(raw, "error", None),
                signed_at=getattr(raw, "signed_at", None),
                warnings=warnings,
                verified=verified,
                pades_level=pades_level,
                verification_message=verification_message,
                trusted=trusted,
                verification_skipped_reason=verification_skipped_reason,
                field_name=getattr(raw, "field_name", None),
            )
        )
    return results


def inspect_pdf(
    path: Path,
    password: str | None = None,
    *,
    create_new_field: bool = True,
) -> PdfInspection:
    """Probe one PDF's encryption, authentication and signing permissions.

    Blocking file I/O: always call from a worker thread, never the GUI thread.
    The returned inspection never contains the password.
    """
    info = probe_pdf_access(Path(path), password, create_new_field=create_new_field)
    return PdfInspection(
        path=Path(path),
        state=info.state,
        encrypted=info.encrypted,
        error=info.detail or None,
        can_fill_existing_field=bool(info.can_fill_existing_field),
        can_create_new_field=bool(info.can_create_new_field),
    )


def inspect_pdfs(
    files: list[Path],
    passwords: dict[Path, str] | None = None,
    *,
    create_new_field: bool = True,
) -> list[PdfInspection]:
    """Probe all selected PDFs with per-file passwords (blocking, worker-only)."""
    normalized = normalize_pdf_passwords(passwords)
    inspections: list[PdfInspection] = []
    for raw_path in files:
        path = Path(raw_path)
        try:
            key = path.resolve()
        except OSError:
            key = path
        inspections.append(
            inspect_pdf(path, normalized.get(key), create_new_field=create_new_field)
        )
    return inspections


def build_signing_plan_for_files(
    files: list[Path],
    passwords: Mapping[Path, str] | None,
    defaults: SigningDefaults,
    overrides: Mapping[Path, SigningPlanOverride] | None = None,
) -> SigningPlan:
    """Build a per-file signing plan off the GUI thread (worker-only).

    Blocking PDF inspection happens here; temporary password copies are
    discarded in ``finally`` and never stored in the returned plan.
    """
    normalized = normalize_pdf_passwords(passwords)
    try:
        return build_signing_plan(
            [Path(path) for path in files],
            normalized,
            defaults,
            overrides,
        )
    finally:
        normalized.clear()


def _effective_appearance(request: SignRequest) -> SignatureAppearance | None:
    """Return the request appearance with the replace-field flag applied."""
    appearance = request.appearance
    replace_flag = bool(
        request.replace_field_appearance or getattr(appearance, "replace_field_appearance", False)
    )
    if appearance is None:
        return SignatureAppearance(replace_field_appearance=True) if replace_flag else None
    if bool(getattr(appearance, "replace_field_appearance", False)) == replace_flag:
        return appearance
    try:
        return replace(appearance, replace_field_appearance=replace_flag)
    except (TypeError, ValueError):
        return appearance


def _sign_batch_kwargs(
    request: SignRequest,
    files: list[Path],
    progress_callback: Callable[[ProgressInfo], None],
) -> dict[str, Any]:
    """Shared BatchManager.sign_batch keyword arguments for both sources."""
    return {
        "pdf_files": files,
        "appearance": _effective_appearance(request),
        "cert_id": request.cert_id,
        "progress_callback": progress_callback,
        "template_override": request.template,
        "reason": request.reason,
        "location": request.location,
        "contact_info": request.contact_info,
        "field_name": request.field_name,
        "passwords": normalize_pdf_passwords(request.pdf_passwords),
        "overwrite": request.overwrite,
    }


def sign_files(
    request: SignRequest,
    *,
    progress_callback: Callable[[ProgressInfo], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> SignOutcome:
    """Sign files using BatchManager (real) or MockBatchManager (dry-run).

    PKCS#12 requests never validate a token PIN and never instantiate an
    ``NSSHandler``. All secrets held by the request are cleared in ``finally``.

    Blocking: always call from a worker thread.
    """
    plan = request.plan
    try:
        files = [Path(path) for path in request.files]
        if plan is not None and not files:
            files = [Path(entry.input_path) for entry in plan.entries]
        if not files:
            return SignOutcome(total=0, successful=0, failed=0, dry_run=request.dry_run)

        settings = get_settings()
        dry_run = request.dry_run

        def _on_progress(raw_progress: Any) -> None:
            info = _normalize_progress(raw_progress, files)
            if progress_callback is not None:
                progress_callback(info)
            if cancel_event is not None and cancel_event.is_set():
                manager = active_manager[0]
                if manager is not None and hasattr(manager, "cancel"):
                    manager.cancel()
                if dry_run:
                    raise SigningCancelledError()

        active_manager: list[Any] = [None]
        cancelled = False
        result: Any = None

        def _run_batch(batch_manager: Any) -> Any:
            if plan is not None:
                return batch_manager.sign_plan(
                    plan,
                    normalize_pdf_passwords(request.pdf_passwords),
                    _on_progress,
                    overwrite=request.overwrite,
                )
            return batch_manager.sign_batch(
                **_sign_batch_kwargs(request, files, _on_progress),
            )

        if dry_run:
            delay = request.simulation_delay
            if delay is None:
                delay = 0.5
            mock_manager = MockBatchManager(delay=delay)
            active_manager[0] = mock_manager
            try:
                if plan is not None:
                    result = mock_manager.sign_plan(
                        plan,
                        None,
                        _on_progress,
                        overwrite=request.overwrite,
                    )
                else:
                    result = mock_manager.sign_batch(
                        files=files,
                        pin=request.pin,
                        appearance=_effective_appearance(request),
                        cert_id=request.cert_id,
                        progress_callback=_on_progress,
                        template_override=request.template,
                        reason=request.reason,
                        location=request.location,
                        contact_info=request.contact_info,
                        field_name=request.field_name,
                        passwords=normalize_pdf_passwords(request.pdf_passwords),
                        overwrite=request.overwrite,
                    )
            except SigningCancelledError:
                cancelled = True
        else:
            # Build the LTA handler once in this worker thread. Connection
            # validation is deferred to signing so no network I/O happens
            # before the actual timestamp request.
            lta_handler = LTAHandler.from_settings(settings, validate_connection=False)
            if request.certificate_source == "pkcs12":
                if request.p12_path is None:
                    raise CertificateLoadError("No PKCS#12 certificate file selected.")
                signer = create_pkcs12_signer(Path(request.p12_path), request.p12_password)
                batch_manager = BatchManager(signer=signer, lta_handler=lta_handler)
                active_manager[0] = batch_manager
                result = _run_batch(batch_manager)
            else:
                if not request.pin:
                    raise TokenAuthenticationError("A PIN is required to sign PDFs.")
                nss_path = (
                    request.nss_db_path if request.nss_db_path is not None else settings.nss_db_path
                )
                handler = NSSHandler(nss_db_path=nss_path)
                try:
                    handler.initialize()
                    handler.connect_token()
                    handler.authenticate(request.pin)
                    batch_manager = BatchManager(handler, lta_handler=lta_handler)
                    active_manager[0] = batch_manager
                    result = _run_batch(batch_manager)
                finally:
                    try:
                        handler.close()
                    except Exception as exc:  # pragma: no cover - defensive cleanup
                        logger.debug(f"Could not close token session after signing: {exc}")
    finally:
        request.pin = ""
        request.p12_password = ""
        request.pdf_passwords.clear()

    raw_results = list(getattr(result, "results", []) or []) if result is not None else []
    normalized_results = _normalize_results(raw_results)
    successful = int(
        getattr(
            result,
            "successful",
            sum(1 for item in normalized_results if item.success),
        )
        or 0
    )
    failed = int(
        getattr(
            result,
            "failed",
            sum(1 for item in normalized_results if not item.success),
        )
        or 0
    )
    skipped = int(getattr(result, "skipped", 0) or 0)
    raw_skipped_files = getattr(result, "skipped_files", None)
    skipped_files: list[tuple[Path, str]] = []
    if isinstance(raw_skipped_files, (list, tuple)):
        for item in raw_skipped_files:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                skipped_files.append((Path(item[0]), str(item[1])))
    total_count = len(plan.entries) if plan is not None else len(files)
    # A cancel requested after every file was processed is not a cancelled batch.
    cancelled = bool(
        cancel_event is not None
        and cancel_event.is_set()
        and (result is None or len(normalized_results) + skipped < total_count)
    )
    if result is None and cancelled:
        successful = 0
        failed = 0
    return SignOutcome(
        total=total_count,
        successful=successful,
        failed=failed,
        results=normalized_results,
        dry_run=dry_run,
        cancelled=cancelled,
        skipped=skipped,
        skipped_files=skipped_files,
    )


def validate_files(
    files: list[Path],
    *,
    passwords: Mapping[Path, str] | None = None,
    result_callback: Callable[[ValidationResult], None] | None = None,
) -> list[ValidationResult]:
    """Validate PDF signatures using the existing PDFValidator.

    ``passwords`` maps resolved PDF paths to in-memory passwords for encrypted
    files; values are never logged or stored. Blocking: always call from a
    worker thread.
    """
    validator = PDFValidator()
    normalized_passwords = normalize_pdf_passwords(passwords)
    results: list[ValidationResult] = []
    try:
        for file_path in files:
            path = Path(file_path)
            password = normalized_passwords.get(normalize_pdf_path(path))
            try:
                result = validator.validate(path, password=password)
            except Exception as exc:  # defensive: core normally catches all
                logger.warning(f"Validation failed for {path}: {exc}")
                result = ValidationResult(
                    file_path=path,
                    is_signed=False,
                    signature_count=0,
                    all_valid=False,
                    signatures=[],
                    error=str(exc),
                    error_code="validation_error",
                )
            results.append(result)
            if result_callback is not None:
                result_callback(result)
    finally:
        normalized_passwords.clear()
    return results


def now_utc() -> datetime:
    """Current UTC time (kept here so tests can monkeypatch if needed)."""
    return datetime.now(UTC)
