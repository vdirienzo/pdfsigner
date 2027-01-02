"""Generate separate, verifiable receipts for signed PDF documents.

The receipt is a one-page PDF (“verification certificate”) generated locally
with ReportLab and the existing QR code helpers. It never modifies the signed
PDF and uses a version 1 ``scope=file`` QR payload that identifies the
signature field, the signer certificate fingerprint and the SHA-256 of the
complete signed file. A QR code is only a locator, not proof by itself:
signature validity and trust must always be checked against the signed PDF.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import (
    Image as ReportLabImage,
)
from reportlab.platypus import (
    Paragraph,
    Table,
    TableStyle,
)

from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    PDFProtectedError,
    authenticate_reader,
)
from pdfsigner.core.stamp.qr_generator import generate_qr_image
from pdfsigner.core.stamp.qr_payload import (
    SCOPE_FILE,
    QRPayload,
    QRPayloadError,
    decode_b64url_digest,
    encode_b64url_digest,
    encode_qr_payload,
    hash_full_file,
    parse_qr_payload,
)
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

__all__ = [
    "ReceiptDetails",
    "VerificationReceiptError",
    "build_receipt_qr_payload",
    "build_verification_receipt",
    "collect_receipt_details",
    "extract_receipt_qr_payload",
    "get_receipt_qr_payload",
]

_PAGE_WIDTH, _PAGE_HEIGHT = A4
_MARGIN = 34.0
_CONTENT_WIDTH = _PAGE_WIDTH - 2 * _MARGIN
_CONTENT_HEIGHT = _PAGE_HEIGHT - 2 * _MARGIN
_PAYLOAD_URI_RE = re.compile(
    r"pdfsigner://verify/1\?f=[^&]+&fp=[A-Za-z0-9_-]{43}"
    r"&h=[A-Za-z0-9_-]{43}&scope=file"
)


class VerificationReceiptError(ValueError):
    """Raised when a verification receipt cannot be generated safely."""


@dataclass(frozen=True)
class ReceiptDetails:
    """Normalized verification and signer details shown on a receipt."""

    field_name: str
    signer_name: str | None
    document_sha256: str
    document_size: int
    certificate_fingerprint_hex: str
    certificate_fingerprint_b64url: str
    certificate_issuer: str | None
    certificate_serial: str | None
    trust_anchor: str | None
    trust_anchor_fingerprint: str | None
    signing_time: Any
    timestamp_trusted: bool | None
    pades_level: PAdESLevel
    status: SignatureStatus
    valid: bool
    trusted: bool
    checked: bool
    reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    error: str | None
    encrypted: bool
    generated_at: datetime
    qr_payload: QRPayload


@dataclass(frozen=True)
class _ExtractedMetadata:
    field_name: str | None = None
    signer_name: str | None = None
    signing_time: datetime | None = None
    certificate_bytes: bytes | None = None
    certificate_issuer: str | None = None
    certificate_serial: str | None = None
    encrypted: bool = False


class _ExtractionError(Exception):
    """Internal extraction failure with a user-safe, password-free message."""


def _lookup(source: Any, *names: str) -> Any:
    """Return the first non-None mapping key or attribute from ``source``."""
    if source is None:
        return None
    if isinstance(source, Mapping):
        for name in names:
            if name in source and source[name] is not None:
                return source[name]
        return None
    for name in names:
        try:
            value = getattr(source, name, None)
        except Exception:
            value = None
        if value is not None:
            return value
    return None


def _first_present(*sources: Any, names: tuple[str, ...]) -> Any:
    for source in sources:
        value = _lookup(source, *names)
        if value is not None:
            return value
    return None


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8", errors="replace")
        except Exception:
            return None
    else:
        text = str(value)
    cleaned = text.strip()
    return cleaned or None


def _as_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else []
    try:
        items = list(value)
    except TypeError:
        fallback = _as_text(value)
        return [fallback] if fallback else []
    result: list[str] = []
    for item in items:
        item_text = _as_text(item)
        if item_text:
            result.append(item_text)
    return result


def _dedupe(values: list[str]) -> tuple[str, ...]:
    result: list[str] = []
    for value in values:
        if value and value not in result:
            result.append(value)
    return tuple(result)


def _normalize_status(value: Any) -> SignatureStatus:
    if isinstance(value, SignatureStatus):
        return value
    if isinstance(value, str):
        for status in SignatureStatus:
            if value == status.value or value.lower() == status.value:
                return status
    return SignatureStatus.UNKNOWN


def _normalize_pades(value: Any) -> PAdESLevel:
    if isinstance(value, PAdESLevel):
        return value
    if isinstance(value, str):
        upper = value.strip().upper()
        for level in PAdESLevel:
            if upper == level.value.upper():
                return level
    return PAdESLevel.UNKNOWN


def _select_source(verification: Any) -> Any:
    """Select the concrete signature payload from a validation/result object."""
    signatures = _lookup(verification, "signatures")
    if not isinstance(signatures, (list, tuple)) or not signatures:
        return verification
    selector = _as_text(_lookup(verification, "signature_field", "field_name", "field"))
    if selector:
        for signature in signatures:
            field = _as_text(_lookup(signature, "field_name", "signature_field"))
            if field == selector:
                return signature
        raise VerificationReceiptError(
            f"Signature field '{selector}' was not found in the verification result"
        )
    if len(signatures) == 1:
        return signatures[0]
    raise VerificationReceiptError(
        "Verification result contains multiple signatures; provide a single signature "
        "result (SignedOutputVerification or SignatureInfo) for the receipt"
    )


def _certificate_der(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if b"-----BEGIN CERTIFICATE-----" in raw:
            try:
                from cryptography import x509
                from cryptography.hazmat.primitives import serialization

                cert = x509.load_pem_x509_certificate(raw)
                return cert.public_bytes(serialization.Encoding.DER)
            except Exception:
                return None
        return raw or None
    dump = getattr(value, "dump", None)
    if callable(dump):
        try:
            data = dump()
        except Exception:
            data = None
        if isinstance(data, (bytes, bytearray)) and data:
            return bytes(data)
    public_bytes = getattr(value, "public_bytes", None)
    if callable(public_bytes):
        try:
            from cryptography.hazmat.primitives.serialization import Encoding

            data = public_bytes(Encoding.DER)
        except Exception:
            data = None
        if isinstance(data, (bytes, bytearray)) and data:
            return bytes(data)
    return None


def _fingerprint_bytes(value: Any) -> bytes | None:
    """Normalize an explicit certificate SHA-256 fingerprint to 32 bytes."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) == 32:
            return raw
        der = _certificate_der(raw)
        return hashlib.sha256(der).digest() if der else None
    if isinstance(value, str):
        cleaned = value.strip().replace(":", "").replace(" ", "")
        if not cleaned:
            return None
        if re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
            return bytes.fromhex(cleaned)
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", cleaned):
            try:
                return decode_b64url_digest(cleaned, "certificate fingerprint")
            except QRPayloadError:
                return None
    return None


def _cert_subject_text(cert: Any) -> str | None:
    if isinstance(cert, str):
        return cert.strip() or None
    if isinstance(cert, (bytes, bytearray)):
        return None
    subject = getattr(cert, "subject", None)
    target = subject if subject is not None else cert
    native = getattr(target, "native", None)
    if isinstance(native, Mapping):
        for key in ("common_name", "organization_name", "organizational_unit_name"):
            value = native.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        for value in native.values():
            if isinstance(value, str) and value.strip():
                return value.strip()
    human = getattr(target, "human_friendly", None)
    if isinstance(human, str) and human.strip():
        return human.strip()
    rfc = getattr(target, "rfc4514_string", None)
    if callable(rfc):
        try:
            rendered = rfc()
        except Exception:
            rendered = None
        if isinstance(rendered, str) and rendered.strip():
            return rendered.strip()
    if isinstance(target, str):
        return target.strip() or None
    return None


def _cert_common_name(cert: Any) -> str | None:
    subject = getattr(cert, "subject", None)
    if subject is not None:
        native = getattr(subject, "native", None)
        if isinstance(native, Mapping):
            common_name = native.get("common_name")
            if isinstance(common_name, str) and common_name.strip():
                return common_name.strip()
        human = getattr(subject, "human_friendly", None)
        if isinstance(human, str) and human.strip():
            return human.strip()
        text = _as_text(subject)
        if text:
            return text
    return _as_text(getattr(cert, "signer_name", None))


def _extract_signature_metadata(
    pdf_path: Path,
    field_name: str | None,
    password: str | None,
) -> _ExtractedMetadata:
    from pyhanko.pdf_utils.reader import PdfFileReader

    try:
        stream = pdf_path.open("rb")
    except OSError as exc:
        raise _ExtractionError(f"Signed PDF could not be read: {pdf_path.name}") from exc

    with stream:
        try:
            reader = PdfFileReader(stream, strict=False)
        except Exception as exc:
            raise _ExtractionError(f"Signed PDF could not be parsed: {pdf_path.name}") from exc

        encrypted = bool(getattr(reader, "encrypted", False))
        try:
            authenticate_reader(reader, password)
        except PDFPasswordRequiredError:
            message = (
                "Signed PDF is encrypted and requires a password to read signer details"
                " for the receipt"
                if not password
                else "Signed PDF password is incorrect; signer details could not be read"
            )
            raise _ExtractionError(message) from None
        except PDFProtectedError:
            raise _ExtractionError(
                "Unsupported PDF encryption; signer details could not be read for the receipt"
            ) from None
        except Exception:
            raise _ExtractionError(
                "Signed PDF could not be opened for receipt generation"
            ) from None

        try:
            signatures = list(reader.embedded_regular_signatures)
        except Exception as exc:
            raise _ExtractionError(
                f"Signature fields could not be read from {pdf_path.name}"
            ) from exc

        signature = None
        available: list[str] = []
        for candidate in signatures:
            candidate_field = _as_text(getattr(candidate, "field_name", None))
            if candidate_field:
                available.append(candidate_field)
            if field_name is not None:
                if candidate_field == field_name:
                    signature = candidate
                    break
            elif len(signatures) == 1:
                signature = candidate
                break

        if signature is None:
            if field_name is None and len(signatures) > 1:
                names = ", ".join(available) or "unknown"
                raise _ExtractionError(
                    "Multiple signatures found in the signed PDF "
                    f"({names}); specify a signature field for the receipt"
                )
            if field_name is not None:
                raise _ExtractionError(
                    f"Signature field '{field_name}' was not found as a signed signature "
                    "in the signed PDF"
                )
            raise _ExtractionError("No signed signature was found in the signed PDF")

        cert = getattr(signature, "signer_cert", None)
        cert_der = _certificate_der(cert)
        if cert_der is None:
            raise _ExtractionError(
                "Embedded signer certificate could not be read from the signed PDF"
            )
        signing_time = getattr(signature, "self_reported_timestamp", None)
        if not isinstance(signing_time, datetime):
            signing_time = None

        signer_name = _cert_common_name(cert) if cert is not None else None
        issuer = _cert_subject_text(getattr(cert, "issuer", None)) if cert is not None else None
        serial: str | None = None
        serial_number = getattr(cert, "serial_number", None)
        if isinstance(serial_number, int):
            serial = format(serial_number, "x")
        elif serial_number is not None:
            serial = _as_text(serial_number)

        return _ExtractedMetadata(
            field_name=_as_text(getattr(signature, "field_name", None)),
            signer_name=signer_name,
            signing_time=signing_time,
            certificate_bytes=cert_der,
            certificate_issuer=issuer,
            certificate_serial=serial,
            encrypted=encrypted,
        )


def _format_datetime(value: Any) -> str | None:
    if isinstance(value, datetime):
        current = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return current.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    return _as_text(value)


def _anchor_details(value: Any) -> tuple[str | None, str | None]:
    """Return human-readable trust anchor text and optional cert fingerprint."""
    if value is None:
        return None, None
    if isinstance(value, str):
        return value.strip() or None, None
    der = _certificate_der(value)
    parsed_cert = None
    if der:
        try:
            from cryptography import x509

            parsed_cert = x509.load_der_x509_certificate(der)
        except Exception:
            parsed_cert = None
    text = _cert_subject_text(parsed_cert if parsed_cert is not None else value)
    fingerprint = hashlib.sha256(der).hexdigest() if der else None
    return text, fingerprint


def _resolve_signing_time(
    source: Any,
    verification: Any,
    extracted: _ExtractedMetadata,
) -> Any:
    value = _first_present(
        source,
        verification,
        names=("signing_time", "signing_timestamp", "signed_at", "self_reported_timestamp"),
    )
    if value is not None:
        return value
    if extracted.signing_time is not None:
        return extracted.signing_time
    return _first_present(source, verification, names=("timestamp",))


def collect_receipt_details(
    verification: Any,
    pdf_path: Path | str,
    *,
    password: str | None = None,
    generated_at: datetime | None = None,
    warnings: Iterable[str] | None = None,
) -> ReceiptDetails:
    """Collect and normalize all details needed to render a receipt.

    Args:
        verification: A :class:`SignedOutputVerification`, a
            :class:`ValidationResult`, a :class:`SignatureInfo`, or a compatible
            object/mapping exposing validation and optional trust details
            (signer name, signing time, certificate fingerprint/bytes, trust
            anchor, warnings).
        pdf_path: Path to the signed PDF. It is only read, never modified.
        password: Optional password for encrypted signed PDFs used to read
            signer details. It is never stored or written to the receipt.
        generated_at: Optional generation timestamp override (UTC default).
        warnings: Optional extra non-fatal warnings (for example signing
            warnings) to include on the receipt in addition to the warnings
            exposed by ``verification``.
    """
    path = Path(pdf_path)
    if not path.is_file():
        raise FileNotFoundError(f"Signed PDF not found: {path}")

    source = _select_source(verification)
    status = _normalize_status(
        _first_present(source, verification, names=("status", "signature_status"))
    )
    pades_value = _first_present(source, verification, names=("pades_level",))
    if pades_value is None:
        ltv = _first_present(source, verification, names=("ltv_info",))
        if ltv is not None:
            pades_value = _lookup(ltv, "pades_level")
    pades_level = _normalize_pades(pades_value)

    trusted_raw = _first_present(source, verification, names=("trusted", "all_trusted"))
    trusted = bool(trusted_raw) if isinstance(trusted_raw, bool) else bool(trusted_raw)
    checked_raw = _first_present(source, verification, names=("checked",))
    checked = checked_raw if isinstance(checked_raw, bool) else True

    # Match qr_verify semantics: only a VALID signature status counts as verified.
    # An intact signature without a trusted certificate is projected to
    # INTACT_UNTRUSTED, and unchecked verifications are never treated as valid.
    if checked and status == SignatureStatus.VALID and not trusted:
        status = SignatureStatus.INTACT_UNTRUSTED
    valid_raw = _first_present(source, verification, names=("valid", "verified"))
    if not checked:
        valid = False
    elif status != SignatureStatus.VALID:
        valid = False
    else:
        valid = valid_raw is not False

    field_name = _as_text(
        _first_present(source, verification, names=("signature_field", "field_name", "field"))
    )

    reasons: list[str] = []
    reasons.extend(_as_string_list(_lookup(source, "reasons")))
    if source is not verification:
        reasons.extend(_as_string_list(_lookup(verification, "reasons")))
    warning_list = _as_string_list(_lookup(source, "warnings"))
    warning_list.extend(_as_string_list(_lookup(verification, "warnings")))
    warning_list.extend(_as_string_list(warnings))

    status_message = _as_text(_first_present(source, verification, names=("status_message",)))
    if status_message:
        reasons.append(status_message)
    trust_problem = _as_text(_first_present(source, verification, names=("trust_problem",)))
    if trust_problem and not any(trust_problem in reason for reason in reasons):
        reasons.append(f"Trust problem: {trust_problem}")
    ltv_info = _first_present(source, verification, names=("ltv_info",))
    if ltv_info is not None:
        reasons.extend(_as_string_list(_lookup(ltv_info, "reasons")))
    if pades_level != PAdESLevel.UNKNOWN and not any(
        "pades" in reason.lower() for reason in reasons
    ):
        reasons.append(f"PAdES level: {pades_level.value}")
    if checked and not trusted and not any("trust" in reason.lower() for reason in reasons):
        reasons.append("Signer certificate is not trusted")
    reasons = list(_dedupe(reasons))
    warnings = list(_dedupe(warning_list))

    error = _as_text(_first_present(source, verification, names=("error",)))

    try:
        extracted = _extract_signature_metadata(path, field_name, password)
    except _ExtractionError as exc:
        raise VerificationReceiptError(str(exc)) from None

    extracted_field = extracted.field_name
    if extracted_field is None:
        raise VerificationReceiptError(
            "Signed signature field name could not be read from the signed PDF"
        )
    if field_name is not None and field_name != extracted_field:
        raise VerificationReceiptError(
            f"Signature field '{field_name}' does not match the signed signature field "
            f"'{extracted_field}' in the signed PDF"
        )
    field_name = extracted_field

    embedded_cert_der = extracted.certificate_bytes
    if not embedded_cert_der:
        raise VerificationReceiptError(
            "Embedded signer certificate could not be read from the signed PDF"
        )
    embedded_fingerprint = hashlib.sha256(embedded_cert_der).digest()

    explicit_der = _certificate_der(
        _first_present(
            source,
            verification,
            names=("certificate_bytes", "certificate_der", "cert_der", "certificate"),
        )
    )
    explicit_fp_raw = _first_present(
        source,
        verification,
        names=("certificate_fingerprint", "cert_fingerprint", "signer_fingerprint"),
    )
    explicit_fp = _fingerprint_bytes(explicit_fp_raw) if explicit_fp_raw is not None else None

    if explicit_der is not None and explicit_der != embedded_cert_der:
        raise VerificationReceiptError(
            "Explicit signer certificate does not match the certificate embedded in the signed PDF"
        )
    if explicit_fp_raw is not None and explicit_fp is None:
        raise VerificationReceiptError(
            "Explicit signer certificate fingerprint is not a valid SHA-256 fingerprint"
        )
    if explicit_fp is not None and explicit_fp != embedded_fingerprint:
        raise VerificationReceiptError(
            "Explicit signer certificate fingerprint does not match the embedded signature "
            "certificate in the signed PDF"
        )

    fingerprint_bytes = embedded_fingerprint

    signer_name = (
        _as_text(_first_present(source, verification, names=("signer_name", "signer")))
        or extracted.signer_name
    )
    signing_time = _resolve_signing_time(source, verification, extracted)
    timestamp_raw = _first_present(
        source,
        verification,
        names=("timestamp_trusted", "is_timestamp_valid", "trusted_timestamp"),
    )
    timestamp_trusted = timestamp_raw if isinstance(timestamp_raw, bool) else None

    certificate_issuer = (
        _as_text(
            _first_present(
                source,
                verification,
                names=("certificate_issuer", "issuer"),
            )
        )
        or extracted.certificate_issuer
    )
    certificate_serial = (
        _as_text(
            _first_present(
                source,
                verification,
                names=("certificate_serial", "serial"),
            )
        )
        or extracted.certificate_serial
    )

    anchor_value = _first_present(
        source,
        verification,
        names=("trust_anchor", "trust_anchor_name"),
    )
    anchor_fingerprint = _as_text(
        _first_present(source, verification, names=("trust_anchor_fingerprint",))
    )
    chain = _first_present(
        source,
        verification,
        names=("chain_validation_result",),
    )
    if anchor_value is None and chain is not None:
        anchor_value = _lookup(chain, "trust_anchor")
    trust_anchor, derived_anchor_fp = _anchor_details(anchor_value)
    if anchor_fingerprint is None and derived_anchor_fp is None and chain is not None:
        _chain_anchor_text, derived_anchor_fp = _anchor_details(_lookup(chain, "trust_anchor"))
    if anchor_fingerprint is None and derived_anchor_fp:
        anchor_fingerprint = derived_anchor_fp

    encrypted_raw = _first_present(source, verification, names=("encrypted",))
    encrypted = encrypted_raw if isinstance(encrypted_raw, bool) else extracted.encrypted

    try:
        document_size, document_digest = hash_full_file(path)
    except OSError as exc:
        raise VerificationReceiptError(
            f"Signed PDF could not be hashed for the receipt: {path.name}"
        ) from exc

    fingerprint_b64url = encode_b64url_digest(fingerprint_bytes)
    try:
        payload_uri = encode_qr_payload(
            field_name=field_name,
            cert_fingerprint=fingerprint_b64url,
            scope=SCOPE_FILE,
            file_hash=document_digest,
        )
        parsed_payload = parse_qr_payload(payload_uri)
    except QRPayloadError as exc:
        raise VerificationReceiptError(f"Receipt QR payload could not be created: {exc}") from None
    if not isinstance(parsed_payload, QRPayload):  # pragma: no cover - defensive
        raise VerificationReceiptError("Receipt QR payload is not a version 1 payload")

    current_time = generated_at or datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)

    return ReceiptDetails(
        field_name=field_name,
        signer_name=signer_name,
        document_sha256=document_digest.hex(),
        document_size=document_size,
        certificate_fingerprint_hex=fingerprint_bytes.hex(),
        certificate_fingerprint_b64url=fingerprint_b64url,
        certificate_issuer=certificate_issuer,
        certificate_serial=certificate_serial,
        trust_anchor=trust_anchor,
        trust_anchor_fingerprint=anchor_fingerprint,
        signing_time=signing_time,
        timestamp_trusted=timestamp_trusted,
        pades_level=pades_level,
        status=status,
        valid=valid,
        trusted=trusted,
        checked=checked,
        reasons=tuple(reasons),
        warnings=tuple(warnings),
        error=error,
        encrypted=encrypted,
        generated_at=current_time,
        qr_payload=parsed_payload,
    )


def build_receipt_qr_payload(
    verification: Any,
    pdf_path: Path | str,
    *,
    password: str | None = None,
) -> QRPayload:
    """Return the scope=file version 1 QR payload for a receipt."""
    return collect_receipt_details(verification, pdf_path, password=password).qr_payload


get_receipt_qr_payload = build_receipt_qr_payload


def extract_receipt_qr_payload(receipt_path: Path | str) -> str | None:
    """Extract the embedded QR payload URI text from a generated receipt PDF."""
    try:
        import fitz
    except ImportError:  # pragma: no cover - PyMuPDF is a core dependency
        return None
    path = Path(receipt_path)
    try:
        with fitz.open(path) as document:
            text = "\n".join(page.get_text() for page in document)
    except Exception:
        return None
    compact = "".join(text.split())
    match = _PAYLOAD_URI_RE.search(compact)
    return match.group(0) if match else None


def _status_labels(
    details: ReceiptDetails,
) -> tuple[str, colors.HexColor, colors.HexColor, str, colors.HexColor, colors.HexColor]:
    if not details.checked:
        verification_label = "NOT CHECKED"
        verification_color = colors.HexColor("#8a5a00")
        verification_background = colors.HexColor("#fff8e1")
        trust_label = "NOT CHECKED"
        trust_color = colors.HexColor("#8a5a00")
        trust_background = colors.HexColor("#fff8e1")
    else:
        if details.valid:
            verification_label = "VERIFIED"
            verification_color = colors.HexColor("#1b5e20")
            verification_background = colors.HexColor("#e8f5e9")
        else:
            verification_label = "NOT VERIFIED"
            verification_color = colors.HexColor("#b71c1c")
            verification_background = colors.HexColor("#ffebee")
        if details.trusted:
            trust_label = "TRUSTED"
            trust_color = colors.HexColor("#1b5e20")
            trust_background = colors.HexColor("#e8f5e9")
        else:
            trust_label = "NOT TRUSTED"
            trust_color = colors.HexColor("#b71c1c")
            trust_background = colors.HexColor("#ffebee")
    return (
        verification_label,
        verification_color,
        verification_background,
        trust_label,
        trust_color,
        trust_background,
    )


def _styles(scale: float) -> dict[str, ParagraphStyle]:
    return {
        "title": ParagraphStyle(
            "ReceiptTitle",
            fontName="Helvetica-Bold",
            fontSize=17 * scale,
            leading=20 * scale,
            textColor=colors.HexColor("#17365d"),
            alignment=1,
            spaceAfter=1,
        ),
        "subtitle": ParagraphStyle(
            "ReceiptSubtitle",
            fontName="Helvetica",
            fontSize=8.8 * scale,
            leading=11 * scale,
            textColor=colors.HexColor("#4a5568"),
            alignment=1,
        ),
        "section": ParagraphStyle(
            "ReceiptSection",
            fontName="Helvetica-Bold",
            fontSize=10 * scale,
            leading=12 * scale,
            textColor=colors.HexColor("#17365d"),
            spaceBefore=2 * scale,
            spaceAfter=2 * scale,
        ),
        "label": ParagraphStyle(
            "ReceiptLabel",
            fontName="Helvetica-Bold",
            fontSize=8 * scale,
            leading=9.5 * scale,
            textColor=colors.HexColor("#2d3748"),
        ),
        "value": ParagraphStyle(
            "ReceiptValue",
            fontName="Helvetica",
            fontSize=8 * scale,
            leading=9.5 * scale,
            textColor=colors.HexColor("#1a202c"),
        ),
        "mono": ParagraphStyle(
            "ReceiptMono",
            fontName="Courier",
            fontSize=7.4 * scale,
            leading=9 * scale,
            textColor=colors.HexColor("#1a202c"),
            splitLongWords=1,
        ),
        "mono_small": ParagraphStyle(
            "ReceiptMonoSmall",
            fontName="Courier",
            fontSize=5.9 * scale,
            leading=7.2 * scale,
            textColor=colors.HexColor("#1a202c"),
            splitLongWords=1,
        ),
        "body": ParagraphStyle(
            "ReceiptBody",
            fontName="Helvetica",
            fontSize=8 * scale,
            leading=10 * scale,
            textColor=colors.HexColor("#1a202c"),
            splitLongWords=1,
        ),
        "body_small": ParagraphStyle(
            "ReceiptBodySmall",
            fontName="Helvetica",
            fontSize=7.2 * scale,
            leading=9 * scale,
            textColor=colors.HexColor("#2d3748"),
            splitLongWords=1,
        ),
        "disclaimer": ParagraphStyle(
            "ReceiptDisclaimer",
            fontName="Helvetica",
            fontSize=6.8 * scale,
            leading=8.4 * scale,
            textColor=colors.HexColor("#4a5568"),
            splitLongWords=1,
        ),
        "status_value": ParagraphStyle(
            "ReceiptStatusValue",
            fontName="Helvetica-Bold",
            fontSize=9 * scale,
            leading=11 * scale,
            textColor=colors.HexColor("#1a202c"),
        ),
    }


def _paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    escaped = escape(text).replace("\n", "<br/>")
    return Paragraph(escaped, style)


def _warnings_entries(
    details: ReceiptDetails,
    *,
    max_items: int | None = None,
    max_chars: int | None = None,
) -> list[str]:
    entries: list[str] = []
    for reason in details.reasons:
        entries.append(reason)
    for warning in details.warnings:
        if warning.lower().startswith("warning"):
            entries.append(warning)
        else:
            entries.append(f"Warning: {warning}")
    if details.error:
        entries.append(f"Error: {details.error}")
    entries = list(_dedupe(entries))
    if not entries:
        return ["None reported."]
    if max_chars is not None:
        if max_chars <= 0:
            return [
                f"({len(entries)} warning/reason entries omitted to keep the receipt on one page.)"
            ]
        budget = max_chars
        limited: list[str] = []
        trimmed = 0
        for index, entry in enumerate(entries):
            if budget <= 0:
                trimmed = len(entries) - index
                break
            if len(entry) > budget:
                limited.append(entry[: max(0, budget - 1)].rstrip() + "…")
                trimmed = len(entries) - index - 1
                budget = 0
                break
            limited.append(entry)
            budget -= len(entry)
        entries = limited
        if trimmed:
            entries.append(
                f"({trimmed} additional entry/entries omitted to keep the receipt on one page.)"
            )
    if max_items is not None and len(entries) > max_items:
        omitted = len(entries) - max_items
        entries = entries[:max_items]
        entries.append(
            f"({omitted} additional entry/entries omitted to keep the receipt on one page.)"
        )
    return entries


def _build_story(
    details: ReceiptDetails,
    *,
    scale: float,
    warnings_entries: list[str],
) -> list[tuple[Any, float]]:
    styles = _styles(scale)
    (
        verification_label,
        verification_color,
        verification_bg,
        trust_label,
        trust_color,
        trust_bg,
    ) = _status_labels(details)
    generated = _format_datetime(details.generated_at) or ""
    signing_time = _format_datetime(details.signing_time) or "not available"
    signer_name = details.signer_name or "not available"
    trust_anchor = details.trust_anchor or "not available"
    pades_level = details.pades_level.value

    story: list[tuple[Any, float]] = []

    story.append((_paragraph("VERIFICATION CERTIFICATE", styles["title"]), 1 * scale))
    story.append(
        (
            _paragraph(
                "PDFSigner — separate Verification Receipt for a signed PDF "
                "(does not modify the signed document)",
                styles["subtitle"],
            ),
            7 * scale,
        )
    )

    status_rows = [
        [
            _paragraph("Verification status", styles["label"]),
            _paragraph(f"{verification_label}", styles["status_value"]),
            _paragraph("Trust status", styles["label"]),
            _paragraph(f"{trust_label}", styles["status_value"]),
        ],
        [
            _paragraph("Signature status", styles["label"]),
            _paragraph(details.status.value, styles["value"]),
            _paragraph("Verified PAdES level", styles["label"]),
            _paragraph(pades_level, styles["status_value"]),
        ],
    ]
    status_table = Table(
        status_rows,
        colWidths=[
            _CONTENT_WIDTH * 0.19,
            _CONTENT_WIDTH * 0.27,
            _CONTENT_WIDTH * 0.21,
            _CONTENT_WIDTH * 0.33,
        ],
    )
    status_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f7fafc")),
                ("BACKGROUND", (1, 0), (1, 0), verification_bg),
                ("BACKGROUND", (3, 0), (3, 0), trust_bg),
                ("TEXTCOLOR", (1, 0), (1, 0), verification_color),
                ("TEXTCOLOR", (3, 0), (3, 0), trust_color),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e0")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5 * scale),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5 * scale),
                ("TOPPADDING", (0, 0), (-1, -1), 4 * scale),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4 * scale),
            ]
        )
    )
    story.append((status_table, 8 * scale))

    metadata_rows: list[list[Any]] = []

    def row(label: str, value: str, *, mono: bool = False) -> None:
        value_style = styles["mono"] if mono else styles["value"]
        metadata_rows.append(
            [
                _paragraph(label, styles["label"]),
                _paragraph(value, value_style),
            ]
        )

    row("Signature field", details.field_name)
    row("Signer", signer_name)
    row("Signing time (observed)", signing_time)
    if details.timestamp_trusted is not None:
        row("Timestamp trusted", "yes" if details.timestamp_trusted else "no")
    if details.certificate_issuer:
        row("Certificate issuer", details.certificate_issuer)
    if details.certificate_serial:
        row("Certificate serial", details.certificate_serial)
    row("Trust anchor", trust_anchor)
    if details.trust_anchor_fingerprint:
        row("Trust anchor fingerprint (SHA-256)", details.trust_anchor_fingerprint, mono=True)
    row("Signer certificate fingerprint (SHA-256)", details.certificate_fingerprint_hex, mono=True)
    row("Document SHA-256 (full signed PDF)", details.document_sha256, mono=True)
    row("Document size", f"{details.document_size} bytes")
    row("Encrypted PDF", "yes" if details.encrypted else "no")
    row("Generated", generated)

    metadata_table = Table(
        metadata_rows,
        colWidths=[_CONTENT_WIDTH * 0.29, _CONTENT_WIDTH * 0.71],
    )
    metadata_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f7fafc")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e0")),
                ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5 * scale),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5 * scale),
                ("TOPPADDING", (0, 0), (-1, -1), 2.7 * scale),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.7 * scale),
            ]
        )
    )
    story.append((metadata_table, 7 * scale))

    story.append((_paragraph("Warnings and reasons", styles["section"]), 1 * scale))
    warnings_text = "\n".join(f"• {entry}" for entry in warnings_entries or ["None reported."])
    story.append((_paragraph(warnings_text, styles["body"]), 6 * scale))

    qr_size = 104 * scale
    qr_image_bytes = _make_qr_png(details.qr_payload.to_uri())
    qr_image = ReportLabImage(
        io.BytesIO(qr_image_bytes),
        width=qr_size,
        height=qr_size,
    )
    qr_text = (
        "Offline QR verification (payload v1, scope=file)\n"
        "Scan with PDFSigner or verify locally against the signed PDF. The QR "
        "payload locates the signature field, signer certificate fingerprint and "
        "SHA-256 of the complete signed PDF; it is a locator, not proof by itself."
    )
    qr_table = Table(
        [[qr_image, _paragraph(qr_text, styles["body_small"])]],
        colWidths=[qr_size + 7 * scale, _CONTENT_WIDTH - qr_size - 7 * scale],
    )
    qr_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    story.append((qr_table, 3 * scale))
    story.append((_paragraph("QR payload v1 URI (scope=file):", styles["body_small"]), 1 * scale))
    story.append((_paragraph(details.qr_payload.to_uri(), styles["mono_small"]), 5 * scale))

    disclaimer = (
        "LOCAL / OFFLINE VERIFICATION ONLY — NOT A CLOUD SERVICE. This receipt is a "
        "separate informational document; it does not modify or become part of the "
        "signed PDF and is not itself signed. Verify the signed PDF with PDFSigner or "
        "a PAdES validator: a matching QR code or hash alone does not prove that the "
        "signature is valid or that the signer certificate is trusted."
    )
    disclaimer_table = Table(
        [[_paragraph(disclaimer, styles["disclaimer"])]],
        colWidths=[_CONTENT_WIDTH],
    )
    disclaimer_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f7fafc")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e0")),
                ("LEFTPADDING", (0, 0), (-1, -1), 6 * scale),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6 * scale),
                ("TOPPADDING", (0, 0), (-1, -1), 4 * scale),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4 * scale),
            ]
        )
    )
    story.append((disclaimer_table, 0))
    return story


def _make_qr_png(payload_uri: str) -> bytes:
    image = generate_qr_image(payload_uri, size_px=360, border=4)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _story_height(story: list[tuple[Any, float]]) -> float:
    total = 0.0
    for flowable, gap in story:
        _width, height = flowable.wrap(_CONTENT_WIDTH, _CONTENT_HEIGHT)
        total += height + gap
    return total


def _render_receipt_pdf(details: ReceiptDetails) -> bytes:
    buffer = io.BytesIO()
    canvas = pdf_canvas.Canvas(buffer, pagesize=A4)
    canvas.setTitle("Verification Receipt")
    canvas.setAuthor("PDFSigner")
    canvas.setSubject("Local verification certificate (scope=file QR payload v1)")
    canvas.setCreator("PDFSigner")

    story: list[tuple[Any, float]] = []
    chosen_scale = 0.65
    fitted = False
    warnings_entries = _warnings_entries(details)
    for scale in (1.0, 0.96, 0.92, 0.88, 0.84, 0.8, 0.75, 0.7, 0.65):
        candidate = _build_story(details, scale=scale, warnings_entries=warnings_entries)
        if _story_height(candidate) <= _CONTENT_HEIGHT:
            story = candidate
            chosen_scale = scale
            fitted = True
            break
    if not fitted:
        chosen_scale = 0.65
        # Last resort: shorten the warning list so the receipt always stays one page.
        for max_chars in (2400, 1600, 1000, 600, 300, 120, 0):
            warnings_entries = _warnings_entries(details, max_chars=max_chars)
            candidate = _build_story(details, scale=chosen_scale, warnings_entries=warnings_entries)
            if _story_height(candidate) <= _CONTENT_HEIGHT:
                story = candidate
                fitted = True
                break
    if not fitted:
        raise VerificationReceiptError(
            "Receipt content does not fit on a single page; shorten the verification details "
            "or warnings and try again"
        )

    y = _PAGE_HEIGHT - _MARGIN
    for flowable, gap in story:
        _width, height = flowable.wrap(_CONTENT_WIDTH, _CONTENT_HEIGHT)
        y -= height
        flowable.drawOn(canvas, _MARGIN, y)
        y -= gap

    canvas.showPage()
    canvas.save()
    return buffer.getvalue()


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temp_path, path)
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def build_verification_receipt(
    verification: Any,
    pdf_path: Path | str,
    output_path: Path | str | None = None,
    *,
    password: str | None = None,
    warnings: Iterable[str] | None = None,
) -> Path:
    """Generate a separate one-page verification receipt PDF.

    Args:
        verification: A :class:`SignedOutputVerification` or compatible
            validation/trust details object (see :func:`collect_receipt_details`).
        pdf_path: Path to the signed PDF; its bytes are never modified.
        output_path: Optional receipt path. Defaults to the sibling
            ``<pdf.stem>_receipt.pdf``.
        password: Optional password for reading signer details from an encrypted
            signed PDF. Never written to the receipt or error messages.
        warnings: Optional extra non-fatal warnings (for example signing
            warnings) to include on the receipt.

    Returns:
        Path of the written receipt PDF.

    Raises:
        VerificationReceiptError: If the receipt cannot be generated or the
            output path collides with the signed PDF.
    """
    input_path = Path(pdf_path)
    if not input_path.is_file():
        raise FileNotFoundError(f"Signed PDF not found: {input_path}")

    if output_path is None:
        output = input_path.with_name(f"{input_path.stem}_receipt.pdf")
    else:
        output = Path(output_path)

    try:
        same_target = os.path.samefile(input_path, output)
    except OSError:
        same_target = False
    if same_target or input_path.resolve() == output.resolve():
        raise VerificationReceiptError(
            "Receipt output path must differ from the signed PDF path "
            f"(would overwrite signed input): {output}"
        )

    details = collect_receipt_details(
        verification,
        input_path,
        password=password,
        warnings=warnings,
    )
    receipt_bytes = _render_receipt_pdf(details)
    _atomic_write(output, receipt_bytes)
    return output
