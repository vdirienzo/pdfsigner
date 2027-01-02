"""Post-sign verification of newly written signed PDFs.

Runs the regular :class:`PDFValidator` implementation offline and condenses
the result for the signature that was just added to a signed output file.

Cryptographic integrity (``valid``) and certificate chain trust (``trusted``)
are deliberately separate dimensions: a self-signed but intact signature is
``valid=True, trusted=False`` with an ``INTACT_UNTRUSTED`` status. The PAdES
format level is taken from the per-signature ``ltv_info`` assessment.
"""

from __future__ import annotations

import hashlib
import inspect
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.i18n import _

VERIFICATION_SKIP_ENCRYPTED = "encrypted_pdf"
VERIFICATION_SKIP_DISABLED = "verification_disabled"
VERIFICATION_SKIP_DRY_RUN = "dry_run"
VERIFICATION_SKIP_REASONS = frozenset(
    {
        VERIFICATION_SKIP_ENCRYPTED,
        VERIFICATION_SKIP_DISABLED,
        VERIFICATION_SKIP_DRY_RUN,
    }
)

__all__ = [
    "SignedOutputVerification",
    "VERIFICATION_SKIP_DISABLED",
    "VERIFICATION_SKIP_DRY_RUN",
    "VERIFICATION_SKIP_ENCRYPTED",
    "VERIFICATION_SKIP_REASONS",
    "format_verification_skip_reason",
    "verify_signed_output",
]


def format_verification_skip_reason(reason: str | None, detail: str = "") -> str:
    """Return the localized explanation for a structured verification skip."""
    if reason == VERIFICATION_SKIP_ENCRYPTED:
        return _("Verification skipped: encrypted PDF")
    if reason == VERIFICATION_SKIP_DISABLED:
        return _("Verification skipped: automatic post-sign verification is disabled")
    if reason == VERIFICATION_SKIP_DRY_RUN:
        return _("Verification skipped: dry-run mode")
    cleaned = str(detail).strip()
    if cleaned:
        return _("Verification skipped: {}").format(cleaned)
    return _("Verification skipped")


_ENCRYPTED_ERROR_CODES = frozenset(
    {
        "encrypted_requires_password",
        "password_required",
        "password_incorrect",
        "unsupported_encryption",
    }
)

_INTACT_STATUSES = frozenset(
    {
        SignatureStatus.VALID,
        SignatureStatus.INTACT_UNTRUSTED,
        SignatureStatus.EXPIRED,
        SignatureStatus.REVOKED,
    }
)

_FAILED_STATUSES = frozenset(
    {
        SignatureStatus.INVALID,
        SignatureStatus.UNKNOWN,
        SignatureStatus.INDETERMINATE,
    }
)


@dataclass(frozen=True)
class SignedOutputVerification:
    """Condensed verification result for a freshly signed PDF output.

    The optional trust metadata fields are populated when the underlying
    validator result exposes them (trust anchor name/fingerprint and trusted
    signature timestamp). They remain ``None`` when unavailable; callers must
    never invent them.
    """

    checked: bool
    signature_field: str | None
    valid: bool
    trusted: bool
    pades_level: PAdESLevel
    status: SignatureStatus
    reasons: tuple[str, ...]
    error: str | None
    trust_anchor: str | None = None
    trust_anchor_fingerprint: str | None = None
    timestamp_trusted: bool | None = None


def _offline_policy(policy: ValidationPolicy | None) -> ValidationPolicy:
    """Return a policy that can never perform network fetches."""
    if policy is None:
        return ValidationPolicy(allow_network=False)
    if policy.allow_network:
        return replace(policy, allow_network=False)
    return policy


def _accepts_password_keyword(validator: PDFValidator) -> bool:
    """Detect forward-compatible ``validate(..., password=...)`` support."""
    try:
        parameters = inspect.signature(validator.validate).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        parameter.name == "password" or parameter.kind == inspect.Parameter.VAR_KEYWORD
        for parameter in parameters
    )


def _validate_with_password(
    validator: PDFValidator,
    pdf_path: Path,
    password: str | None,
) -> ValidationResult:
    if _accepts_password_keyword(validator):
        # Task 5 adds the optional ``password`` parameter to PDFValidator.
        validate_with_password: Any = validator.validate
        return validate_with_password(pdf_path, password=password)
    # Older validators do not support encrypted PDFs yet. Passing the password
    # is harmless for unencrypted files; encrypted files return an explicit
    # encrypted error which is mapped to ``checked=False`` below.
    return validator.validate(pdf_path)


def _encrypted_error_code(error_code: Any, error_text: str) -> str | None:
    code = error_code if isinstance(error_code, str) and error_code else None
    low_code = code.lower() if code else ""
    if code and (code in _ENCRYPTED_ERROR_CODES or "password" in low_code or "encrypt" in low_code):
        return code
    low_text = error_text.lower()
    if "encrypt" in low_text:
        return code or "encrypted_requires_password"
    password_problem_tokens = (
        "incorrect",
        "wrong",
        "require",
        "needed",
        "missing",
        "provide",
        "supplied",
        "invalid password",
    )
    if "password" in low_text and any(token in low_text for token in password_problem_tokens):
        return code or "encrypted_requires_password"
    return None


def _failure(
    *,
    checked: bool,
    signature_field: str | None,
    reasons: tuple[str, ...],
    error: str,
    status: SignatureStatus = SignatureStatus.UNKNOWN,
) -> SignedOutputVerification:
    return SignedOutputVerification(
        checked=checked,
        signature_field=signature_field,
        valid=False,
        trusted=False,
        pades_level=PAdESLevel.UNKNOWN,
        status=status,
        reasons=reasons,
        error=error,
    )


def _exception_failure(
    exc: Exception,
    signature_field: str | None,
) -> SignedOutputVerification:
    message = str(exc).strip() or type(exc).__name__
    return _failure(
        checked=False,
        signature_field=signature_field,
        reasons=(message,),
        error=message,
    )


def _result_failure(
    result: ValidationResult,
    requested_field: str | None,
) -> SignedOutputVerification | None:
    error_code = getattr(result, "error_code", None)
    raw_error = getattr(result, "error", None)
    error_text = str(raw_error).strip() if raw_error else ""
    if not error_text and not error_code:
        return None

    encrypted_code = _encrypted_error_code(error_code, error_text)
    if encrypted_code is not None:
        reason = error_text or encrypted_code
        return _failure(
            checked=False,
            signature_field=requested_field,
            reasons=(reason,),
            error=encrypted_code,
        )

    code = error_code if isinstance(error_code, str) and error_code else None
    error = code or error_text or "validation_error"
    reason = error_text or code or "validation_error"
    reasons = (reason,) if reason == error else tuple(dict.fromkeys((reason, error)))
    return _failure(
        checked=False,
        signature_field=requested_field,
        reasons=reasons,
        error=error,
    )


def _select_signature(
    result: ValidationResult,
    requested_field: str | None,
) -> tuple[SignatureInfo | None, SignedOutputVerification | None]:
    signatures = list(getattr(result, "signatures", None) or [])
    if requested_field is not None:
        matches = [
            signature
            for signature in signatures
            if getattr(signature, "field_name", None) == requested_field
        ]
        if matches:
            return matches[0], None
        available = [
            str(name)
            for name in (getattr(signature, "field_name", None) for signature in signatures)
            if name
        ]
        available_text = ", ".join(available) if available else "none"
        return None, _failure(
            checked=True,
            signature_field=requested_field,
            reasons=(
                f"Signature field '{requested_field}' not found in signed output "
                f"(available: {available_text})",
            ),
            error="signature_field_not_found",
        )

    if not signatures:
        return None, _failure(
            checked=True,
            signature_field=None,
            reasons=("No regular signatures found in signed output",),
            error="no_signatures",
        )
    if len(signatures) > 1:
        names = [
            str(name)
            for name in (getattr(signature, "field_name", None) for signature in signatures)
            if name
        ]
        available_text = ", ".join(names) if names else "unknown"
        return None, _failure(
            checked=True,
            signature_field=None,
            reasons=(
                "Multiple signatures found in signed output "
                f"({available_text}); specify signature_field",
            ),
            error="multiple_signatures",
        )
    return signatures[0], None


def _normalise_status(status: Any) -> SignatureStatus:
    if isinstance(status, SignatureStatus):
        return status
    try:
        return SignatureStatus(status)
    except (TypeError, ValueError):
        return SignatureStatus.UNKNOWN


def _normalise_pades_level(ltv_info: LTVInfo | None) -> PAdESLevel:
    if ltv_info is None:
        return PAdESLevel.UNKNOWN
    level = getattr(ltv_info, "pades_level", None)
    return level if isinstance(level, PAdESLevel) else PAdESLevel.UNKNOWN


def _integrity_valid(signature: SignatureInfo, status: SignatureStatus) -> bool:
    integrity_ok = bool(getattr(signature, "integrity_ok", False))
    if status in _INTACT_STATUSES:
        return True
    if status in _FAILED_STATUSES:
        return False
    return integrity_ok


def _build_reasons(
    signature: SignatureInfo,
    *,
    trusted: bool,
    pades_level: PAdESLevel,
) -> tuple[str, ...]:
    reasons: list[str] = []

    def add(reason: str | None) -> None:
        if reason and reason not in reasons:
            reasons.append(reason)

    add(getattr(signature, "status_message", None))

    trust_mentioned = any("trust" in reason.lower() for reason in reasons)
    if not trust_mentioned:
        add("Signer certificate is trusted" if trusted else "Signer certificate is not trusted")
    trust_problem = getattr(signature, "trust_problem", None)
    if trust_problem:
        add(f"Trust problem: {trust_problem}")

    ltv_info = getattr(signature, "ltv_info", None)
    ltv_reasons = list(getattr(ltv_info, "reasons", None) or [])
    for reason in ltv_reasons:
        if isinstance(reason, str):
            add(reason)
    if not any("pades" in reason.lower() for reason in reasons):
        add(f"PAdES level: {pades_level.value}")

    if not reasons:
        add(_normalise_status(getattr(signature, "status", None)).value)
    return tuple(reasons)


def _trust_metadata(
    signature: SignatureInfo,
) -> tuple[str | None, str | None, bool | None]:
    """Extract optional trust anchor and timestamp metadata without inventing it."""
    trust_anchor_raw = getattr(signature, "trust_anchor", None)
    trust_anchor: str | None = None
    if isinstance(trust_anchor_raw, str) and trust_anchor_raw.strip():
        trust_anchor = trust_anchor_raw.strip()

    anchor_fingerprint: str | None = None
    chain = getattr(signature, "chain_validation_result", None)
    anchor_cert = getattr(chain, "trust_anchor", None) if chain is not None else None
    if anchor_cert is not None:
        der: bytes | None = None
        try:
            from cryptography.hazmat.primitives import serialization

            der = anchor_cert.public_bytes(serialization.Encoding.DER)
        except Exception:
            dump = getattr(anchor_cert, "dump", None)
            if callable(dump):
                try:
                    raw = dump()
                except Exception:
                    raw = None
                if isinstance(raw, (bytes, bytearray)):
                    der = bytes(raw)
        if der:
            anchor_fingerprint = hashlib.sha256(der).hexdigest()
        if trust_anchor is None:
            subject = getattr(anchor_cert, "subject", None)
            human = getattr(subject, "human_friendly", None)
            if isinstance(human, str) and human.strip():
                trust_anchor = human.strip()

    raw_timestamp = getattr(signature, "timestamp_trusted", None)
    if not isinstance(raw_timestamp, bool):
        raw_timestamp = getattr(signature, "is_timestamp_valid", None)
    timestamp_trusted = raw_timestamp if isinstance(raw_timestamp, bool) else None
    return trust_anchor, anchor_fingerprint, timestamp_trusted


def _verify_result(
    result: ValidationResult,
    requested_field: str | None,
) -> SignedOutputVerification:
    failure = _result_failure(result, requested_field)
    if failure is not None:
        return failure

    signature, selection_failure = _select_signature(result, requested_field)
    if selection_failure is not None:
        return selection_failure
    if signature is None:
        return _failure(
            checked=False,
            signature_field=requested_field,
            reasons=("No signature selected for verification",),
            error="signature_selection_failed",
        )

    status = _normalise_status(getattr(signature, "status", None))
    ltv_info = getattr(signature, "ltv_info", None)
    pades_level = _normalise_pades_level(ltv_info)
    trusted = bool(getattr(signature, "trusted", False))
    valid = _integrity_valid(signature, status)
    reasons = _build_reasons(signature, trusted=trusted, pades_level=pades_level)
    trust_anchor, anchor_fingerprint, timestamp_trusted = _trust_metadata(signature)

    return SignedOutputVerification(
        checked=True,
        signature_field=getattr(signature, "field_name", None) or requested_field,
        valid=valid,
        trusted=trusted,
        pades_level=pades_level,
        status=status,
        reasons=reasons,
        error=None,
        trust_anchor=trust_anchor,
        trust_anchor_fingerprint=anchor_fingerprint,
        timestamp_trusted=timestamp_trusted,
    )


def verify_signed_output(
    pdf_path: Path,
    *,
    signature_field: str | None = None,
    policy: ValidationPolicy | None = None,
    password: str | None = None,
) -> SignedOutputVerification:
    """Verify the newly written signature of a signed PDF offline.

    Args:
        pdf_path: Path of the signed output PDF.
        signature_field: Field name of the signature to verify. When omitted,
            the output must contain exactly one regular signature.
        policy: Optional validation policy. Network fetching is always
            disabled because post-sign verification must stay offline.
        password: Optional password for encrypted PDFs. It is forwarded to
            validators that support it; older validators report encrypted
            documents as ``checked=False`` without raising.

    Returns:
        Frozen :class:`SignedOutputVerification`. Validator failures and
        exceptions never propagate; they are reported as ``checked=False``.
    """
    signature_field = str(signature_field) if signature_field is not None else None
    try:
        validator = PDFValidator(policy=_offline_policy(policy))
        result = _validate_with_password(validator, Path(pdf_path), password)
    except Exception as exc:
        return _exception_failure(exc, signature_field)

    try:
        return _verify_result(result, signature_field)
    except Exception as exc:
        return _exception_failure(exc, signature_field)
