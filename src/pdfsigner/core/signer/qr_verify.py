"""Offline verification of a PDF against a verifiable QR payload.

A QR payload is only a locator: this module separately checks that the
payload's document hash matches the file bytes, that the referenced field
exists and is signed, that the signer certificate fingerprint matches, and
that the embedded signature is cryptographically valid. ``qr_matches_signature``
and ``signature_valid`` are deliberately reported as separate dimensions; a QR
code is never proof by itself.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    PDFProtectedError,
    probe_pdf_access,
)
from pdfsigner.core.signer.signature_fields import list_signature_fields
from pdfsigner.core.stamp.qr_payload import (
    SCOPE_PREFIX,
    LegacyQR,
    QRPayload,
    QRPayloadError,
    certificate_fingerprint,
    hash_file_prefix,
    hash_full_file,
    parse_qr_payload,
)
from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import (
    PAdESLevel,
    SignatureStatus,
)
from pdfsigner.i18n import _

_ENCRYPTED_CODES = frozenset(
    {
        "password_required",
        "password_incorrect",
        "unsupported_encryption",
    }
)
_INTACT_STATUSES = frozenset(
    {
        SignatureStatus.VALID,
        SignatureStatus.INTACT_UNTRUSTED,
    }
)
_FAILED_STATUSES = frozenset(
    {
        SignatureStatus.INVALID,
        SignatureStatus.REVOKED,
        SignatureStatus.EXPIRED,
        SignatureStatus.UNKNOWN,
        SignatureStatus.INDETERMINATE,
    }
)


@dataclass(frozen=True)
class QRVerificationReport:
    """Structured result of offline QR payload verification."""

    pdf_path: Path
    payload: QRPayload | None = None
    legacy: bool = False
    field_name: str | None = None
    scope: str | None = None
    payload_valid: bool = False
    hash_matches: bool = False
    prefix_matches: bool | None = None
    file_hash_matches: bool | None = None
    field_found: bool = False
    field_signed: bool = False
    certificate_fingerprint: str | None = None
    certificate_matches: bool = False
    qr_matches_signature: bool = False
    signature_valid: bool = False
    signature_intact: bool = False
    signature_trusted: bool = False
    status: SignatureStatus | None = None
    status_message: str | None = None
    revocation_status: str | None = None
    revocation_message: str | None = None
    revocation_source: str | None = None
    trust_problem: str | None = None
    trust_anchor: str | None = None
    pades_level: PAdESLevel | None = None
    encrypted: bool = False
    error_code: str | None = None
    error: str | None = None
    reasons: tuple[str, ...] = ()

    @property
    def verified(self) -> bool:
        """True only when the QR matches the signature and the signature is valid."""
        return bool(self.qr_matches_signature and self.signature_valid)

    @property
    def valid(self) -> bool:
        """Alias for :attr:`verified` (never true from QR data alone)."""
        return self.verified

    @property
    def is_verified(self) -> bool:
        """Alias for :attr:`verified`."""
        return self.verified

    @property
    def unverifiable(self) -> bool:
        """True for legacy/invalid payloads that cannot be verified."""
        return bool(self.legacy or not self.payload_valid)

    @property
    def signature_status(self) -> SignatureStatus | None:
        """Alias for :attr:`status`."""
        return self.status

    @property
    def path(self) -> Path:
        """Alias for :attr:`pdf_path`."""
        return self.pdf_path

    @property
    def qr_payload(self) -> QRPayload | None:
        """Alias for :attr:`payload`."""
        return self.payload


def _offline_policy(policy: ValidationPolicy | None) -> ValidationPolicy:
    if policy is None:
        return ValidationPolicy(allow_network=False)
    if policy.allow_network:
        return replace(policy, allow_network=False)
    return policy


def _dedupe(reasons: list[str]) -> tuple[str, ...]:
    result: list[str] = []
    for reason in reasons:
        text = str(reason).strip()
        if text and text not in result:
            result.append(text)
    return tuple(result)


def _base_report(
    pdf_path: Path,
    *,
    payload: QRPayload | None = None,
    legacy: bool = False,
    error_code: str | None = None,
    reasons: list[str] | None = None,
    encrypted: bool = False,
    **overrides: Any,
) -> QRVerificationReport:
    reason_tuple = _dedupe(list(reasons or []))
    error = reason_tuple[0] if (error_code and reason_tuple) else None
    values: dict[str, Any] = {
        "pdf_path": pdf_path,
        "payload": payload,
        "legacy": legacy,
        "field_name": payload.field_name if payload is not None else None,
        "scope": payload.scope if payload is not None else None,
        "payload_valid": payload is not None and not legacy,
        "encrypted": encrypted,
        "error_code": error_code,
        "error": error,
        "reasons": reason_tuple,
    }
    values.update(overrides)
    return QRVerificationReport(**values)


def _normalize_status(value: Any) -> SignatureStatus:
    if isinstance(value, SignatureStatus):
        return value
    try:
        return SignatureStatus(value)
    except (TypeError, ValueError):
        return SignatureStatus.UNKNOWN


def _normalize_pades(value: Any) -> PAdESLevel | None:
    if isinstance(value, PAdESLevel):
        return value
    try:
        return PAdESLevel(value)
    except (TypeError, ValueError):
        return None


def _signature_is_intact(signature: Any, status: SignatureStatus) -> bool:
    if status in _INTACT_STATUSES:
        return True
    if status in _FAILED_STATUSES:
        return False
    return bool(getattr(signature, "integrity_ok", False))


def _status_failure_reason(status: SignatureStatus) -> str:
    if status == SignatureStatus.REVOKED:
        return _("Signature certificate is revoked")
    if status == SignatureStatus.EXPIRED:
        return _("Signer certificate is expired or not yet valid")
    if status == SignatureStatus.INTACT_UNTRUSTED:
        return _("Signature is intact but signer certificate is not trusted")
    if status == SignatureStatus.INVALID:
        return _("Signature is invalid or document was modified")
    if status == SignatureStatus.INDETERMINATE:
        return _("Signature status could not be determined")
    if status == SignatureStatus.UNKNOWN:
        return _("Signature validity is unknown")
    return _("Embedded signature is not valid")


def _status_failure_code(status: SignatureStatus) -> str:
    return {
        SignatureStatus.REVOKED: "signature_revoked",
        SignatureStatus.EXPIRED: "signature_expired",
        SignatureStatus.INTACT_UNTRUSTED: "signature_untrusted",
        SignatureStatus.INVALID: "signature_invalid",
        SignatureStatus.INDETERMINATE: "signature_indeterminate",
        SignatureStatus.UNKNOWN: "signature_unknown",
    }.get(status, "signature_invalid")


def verify_qr_payload(
    pdf_path: Path | str,
    payload: str | QRPayload | LegacyQR,
    password: str | None = None,
    *,
    policy: ValidationPolicy | None = None,
) -> QRVerificationReport:
    """Verify a signed PDF offline against a verifiable QR payload.

    Args:
        pdf_path: Path to the signed PDF.
        payload: Payload URI text, :class:`QRPayload`, or :class:`LegacyQR`.
        password: Optional user or owner password for encrypted PDFs.
        policy: Optional validation policy; network access is always disabled.

    Returns:
        :class:`QRVerificationReport` separating ``qr_matches_signature`` from
        ``signature_valid``. Errors and mismatches are reported, never raised.
    """
    path = Path(pdf_path)
    if isinstance(payload, LegacyQR):
        return _legacy_report(path, payload)
    parsed: QRPayload
    if isinstance(payload, QRPayload):
        parsed = payload
    else:
        try:
            parsed_result = parse_qr_payload(payload)
        except QRPayloadError as exc:
            return _base_report(
                path,
                error_code="invalid_qr_payload",
                reasons=[_("Invalid QR payload: {}").format(exc)],
            )
        except Exception as exc:  # pragma: no cover - defensive
            return _base_report(
                path,
                error_code="invalid_qr_payload",
                reasons=[_("Invalid QR payload: {}").format(exc)],
            )
        if isinstance(parsed_result, LegacyQR):
            return _legacy_report(path, parsed_result)
        parsed = parsed_result

    reasons: list[str] = []
    error_code: str | None = None
    prefix_matches: bool | None = None
    file_hash_matches: bool | None = None
    expected_digest = parsed.digest_bytes

    try:
        if parsed.scope == SCOPE_PREFIX:
            prefix_len = parsed.prefix_len
            if prefix_len is None:  # pragma: no cover - guarded by parser
                return _base_report(
                    path,
                    payload=parsed,
                    error_code="invalid_qr_payload",
                    reasons=[_("Prefix-scoped QR payload is missing the prefix length")],
                )
            size = path.stat().st_size
            if size < prefix_len:
                prefix_matches = False
                reasons.append(
                    _("File length {} is shorter than the QR prefix length {}").format(
                        size, prefix_len
                    )
                )
                error_code = "prefix_length_mismatch"
            else:
                digest = hash_file_prefix(path, prefix_len)
                prefix_matches = hmac.compare_digest(digest, expected_digest)
                if not prefix_matches:
                    reasons.append(_("File prefix SHA-256 does not match the QR payload"))
                    error_code = "prefix_hash_mismatch"
        else:
            _size, digest = hash_full_file(path)
            file_hash_matches = hmac.compare_digest(digest, expected_digest)
            if not file_hash_matches:
                reasons.append(_("File SHA-256 does not match the QR payload"))
                error_code = "file_hash_mismatch"
    except QRPayloadError as exc:
        reasons.append(_("File hash could not be computed: {}").format(exc))
        error_code = error_code or "file_hash_mismatch"
        prefix_matches = False if parsed.scope == SCOPE_PREFIX else None
        file_hash_matches = False if parsed.scope != SCOPE_PREFIX else None
    except OSError:
        return _base_report(
            path,
            payload=parsed,
            error_code="file_unreadable",
            reasons=[_("PDF file could not be read")],
        )
    hash_matches = bool(prefix_matches if parsed.scope == SCOPE_PREFIX else file_hash_matches)

    access = probe_pdf_access(path, password, read_only=True)
    if access.state != "ok":
        if access.state == "unreadable":
            code = "file_unreadable"
            reason = _("PDF file could not be read")
        elif access.state in ("password_required", "password_incorrect"):
            code = access.state
            reason = (
                _("PDF password is incorrect")
                if code == "password_incorrect"
                else _("PDF is encrypted and requires a password")
            )
        elif access.state == "unsupported":
            code = "unsupported_encryption"
            reason = _("Unsupported PDF encryption")
        else:
            code = "file_unreadable"
            reason = _("PDF file could not be read")
        return _base_report(
            path,
            payload=parsed,
            error_code=code,
            reasons=reasons + [reason],
            encrypted=bool(access.encrypted),
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
        )

    try:
        fields = list_signature_fields(path, password=password)
    except PDFPasswordRequiredError:
        code = "password_incorrect" if password else "password_required"
        return _base_report(
            path,
            payload=parsed,
            error_code=code,
            reasons=[
                _("PDF password is incorrect")
                if code == "password_incorrect"
                else _("PDF is encrypted and requires a password")
            ],
            encrypted=True,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
        )
    except PDFProtectedError:
        return _base_report(
            path,
            payload=parsed,
            error_code="unsupported_encryption",
            reasons=[_("Unsupported PDF encryption")],
            encrypted=True,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
        )
    except Exception as exc:
        reasons.append(_("Signature fields could not be inspected: {}").format(exc))
        return _base_report(
            path,
            payload=parsed,
            error_code=error_code or "signature_validation_error",
            reasons=reasons,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
        )

    matching_field = next((info for info in fields if info.name == parsed.field_name), None)
    if matching_field is None:
        available = ", ".join(info.name for info in fields) or "none"
        reasons.append(
            _("Signature field '{}' not found in PDF (available: {})").format(
                parsed.field_name, available
            )
        )
        return _base_report(
            path,
            payload=parsed,
            error_code=error_code or "signature_field_not_found",
            reasons=reasons,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
            field_found=False,
            field_signed=False,
        )
    if not matching_field.is_signed:
        reasons.append(_("Signature field '{}' is not signed").format(parsed.field_name))
        return _base_report(
            path,
            payload=parsed,
            error_code=error_code or "signature_field_unsigned",
            reasons=reasons,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
            field_found=True,
            field_signed=False,
        )

    try:
        validator = PDFValidator(policy=_offline_policy(policy))
        result = validator.validate(
            path,
            password=password,
            field_names={parsed.field_name},
        )
    except Exception as exc:
        reasons.append(_("Signature validation failed: {}").format(exc))
        return _base_report(
            path,
            payload=parsed,
            error_code=error_code or "signature_validation_error",
            reasons=reasons,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
            field_found=True,
            field_signed=True,
            encrypted=bool(getattr(access, "encrypted", False)),
        )

    result_error_code = getattr(result, "error_code", None)
    if result_error_code in _ENCRYPTED_CODES:
        encrypted_reason = {
            "password_incorrect": _("PDF password is incorrect"),
            "password_required": _("PDF is encrypted and requires a password"),
            "unsupported_encryption": _("Unsupported PDF encryption"),
        }.get(str(result_error_code), _("PDF is encrypted and requires a password"))
        reasons.append(encrypted_reason)
        return _base_report(
            path,
            payload=parsed,
            error_code=str(result_error_code),
            reasons=reasons,
            encrypted=True,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
            field_found=True,
            field_signed=True,
        )
    if getattr(result, "error", None):
        reasons.append(_("Signature validation failed: {}").format(result.error))
        return _base_report(
            path,
            payload=parsed,
            error_code=error_code or result_error_code or "signature_validation_error",
            reasons=reasons,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
            field_found=True,
            field_signed=True,
            encrypted=bool(getattr(result, "encrypted", False)),
        )

    signatures = list(getattr(result, "signatures", None) or [])
    signature = next(
        (sig for sig in signatures if getattr(sig, "field_name", None) == parsed.field_name),
        None,
    )
    if signature is None:
        reasons.append(
            _("Signed signature field '{}' could not be read from the PDF").format(
                parsed.field_name
            )
        )
        return _base_report(
            path,
            payload=parsed,
            error_code=error_code or "signature_not_found",
            reasons=reasons,
            prefix_matches=prefix_matches,
            file_hash_matches=file_hash_matches,
            hash_matches=hash_matches,
            field_found=True,
            field_signed=True,
            encrypted=bool(getattr(result, "encrypted", False)),
        )

    status = _normalize_status(getattr(signature, "status", None))
    signature_trusted = bool(getattr(signature, "trusted", False))
    if status == SignatureStatus.VALID and not signature_trusted:
        status = SignatureStatus.INTACT_UNTRUSTED
    signature_intact = _signature_is_intact(signature, status)
    # Project validator semantics: only SignatureStatus.VALID counts as valid;
    # intact-but-untrusted, revoked, expired and invalid signatures are failures.
    signature_valid = status == SignatureStatus.VALID
    status_message = str(getattr(signature, "status_message", "") or "").strip() or None
    revocation_status = getattr(signature, "revocation_status", None)
    revocation_message = getattr(signature, "revocation_message", None)
    revocation_source = getattr(signature, "revocation_source", None)
    trust_problem = getattr(signature, "trust_problem", None)
    trust_anchor = getattr(signature, "trust_anchor", None)
    ltv_info = getattr(signature, "ltv_info", None)
    pades_level = _normalize_pades(getattr(ltv_info, "pades_level", None))
    cert_bytes = getattr(signature, "certificate_bytes", None)
    actual_fingerprint: str | None = None
    certificate_matches = False
    if isinstance(cert_bytes, (bytes, bytearray)) and cert_bytes:
        try:
            actual_fingerprint = certificate_fingerprint(bytes(cert_bytes))
            certificate_matches = hmac.compare_digest(
                actual_fingerprint,
                parsed.cert_fingerprint,
            )
        except QRPayloadError:
            certificate_matches = False
    if not certificate_matches:
        reasons.append(_("Signer certificate fingerprint does not match the QR payload"))
        if error_code is None:
            error_code = "certificate_fingerprint_mismatch"

    if not signature_valid:
        reasons.append(_status_failure_reason(status))
        if status == SignatureStatus.REVOKED and revocation_message:
            detail = _("Revocation details: {}").format(revocation_message)
            if detail not in reasons:
                reasons.append(detail)
        if error_code is None:
            error_code = _status_failure_code(status)
    elif not signature_trusted:
        reasons.append(_("Signer certificate is not trusted"))

    # field_found and field_signed are already guaranteed by reaching here, so
    # QR-to-signature matching depends on the document hash and certificate.
    qr_matches_signature = bool(hash_matches and certificate_matches)
    if not qr_matches_signature and error_code is None:
        error_code = "qr_signature_mismatch"

    return _base_report(
        path,
        payload=parsed,
        error_code=error_code,
        reasons=reasons,
        encrypted=bool(getattr(result, "encrypted", False)),
        prefix_matches=prefix_matches,
        file_hash_matches=file_hash_matches,
        hash_matches=hash_matches,
        field_found=True,
        field_signed=True,
        certificate_fingerprint=actual_fingerprint,
        certificate_matches=certificate_matches,
        qr_matches_signature=qr_matches_signature,
        signature_valid=signature_valid,
        signature_intact=signature_intact,
        signature_trusted=signature_trusted,
        status=status,
        status_message=status_message,
        revocation_status=revocation_status,
        revocation_message=revocation_message,
        revocation_source=revocation_source,
        trust_problem=trust_problem,
        trust_anchor=trust_anchor,
        pades_level=pades_level,
    )


def _legacy_report(pdf_path: Path, legacy: LegacyQR) -> QRVerificationReport:
    detail = (
        _("Legacy QR payload is truncated JSON") if legacy.truncated else _("Legacy QR payload")
    )
    return _base_report(
        pdf_path,
        legacy=True,
        error_code="legacy_qr_unverifiable",
        reasons=[
            _(
                "{}; legacy QR codes are unverifiable offline. "
                "Re-sign the document to generate a version 1 payload."
            ).format(detail)
        ],
    )


__all__ = ["QRVerificationReport", "verify_qr_payload"]
