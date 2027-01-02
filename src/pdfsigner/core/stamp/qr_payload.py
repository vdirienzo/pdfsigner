"""Offline-verifiable QR payload encoding and parsing.

Version 1 payloads use a compact URI so a QR code can point to a signature
field, the signer certificate fingerprint and the exact document bytes covered
by the signature:

- ``scope=prefix`` is embedded in the visible signature stamp. It hashes the
  input PDF bytes *before* signing (``n`` bytes, ``h`` = SHA-256 of that
  prefix). The signed revision starts with those bytes, so the payload is not
  circular.
- ``scope=file`` is intended for separate receipts and hashes the complete
  signed PDF (``h`` = SHA-256 of the full file). It has no ``n`` requirement.

Legacy JSON payloads produced by older releases are recognised as
:class:`LegacyQR` and must be treated as unverifiable.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, unquote_plus

PAYLOAD_SCHEME = "pdfsigner://verify"
PAYLOAD_VERSION = 1
PAYLOAD_PREFIX = f"{PAYLOAD_SCHEME}/{PAYLOAD_VERSION}?"

SCOPE_PREFIX = "prefix"
SCOPE_FILE = "file"
VALID_SCOPES = frozenset({SCOPE_PREFIX, SCOPE_FILE})

_B64URL_32_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_HEX_32_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_NON_NEGATIVE_INT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_BAD_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_ALLOWED_PARAMS = frozenset({"f", "fp", "n", "h", "scope"})


class QRPayloadError(ValueError):
    """Raised when a QR payload is malformed or cannot be encoded."""


@dataclass(frozen=True)
class LegacyQR:
    """Legacy JSON QR payload detected but explicitly unverifiable."""

    raw: str
    truncated: bool = True
    data: dict[str, Any] | None = None
    reason: str = "legacy_json_payload_unverifiable"

    @property
    def is_legacy(self) -> bool:
        """Return True for legacy payloads."""
        return True

    @property
    def legacy(self) -> bool:
        """Alias for :attr:`is_legacy`."""
        return True

    @property
    def unverifiable(self) -> bool:
        """Legacy payloads can never be used for offline verification."""
        return True

    @property
    def field_name(self) -> None:
        """Legacy payloads did not carry a signature field reference."""
        return None

    def to_uri(self) -> str:
        """Return the raw legacy content (encoding is not supported)."""
        raise QRPayloadError("Legacy QR payloads cannot be encoded as a verifiable payload")


@dataclass(frozen=True)
class QRPayload:
    """Strict version 1 QR payload."""

    field_name: str
    cert_fingerprint: str
    hash_value: str
    scope: str = SCOPE_PREFIX
    prefix_len: int | None = None
    version: int = PAYLOAD_VERSION

    def __post_init__(self) -> None:
        if self.version != PAYLOAD_VERSION:
            raise QRPayloadError(f"Unsupported QR payload version: {self.version!r}")
        _validate_field_name(self.field_name)
        _validate_b64url_digest(self.cert_fingerprint, "certificate fingerprint")
        _validate_b64url_digest(self.hash_value, "document hash")
        if self.scope not in VALID_SCOPES:
            raise QRPayloadError(f"Unsupported QR payload scope: {self.scope!r}")
        if self.prefix_len is not None:
            if isinstance(self.prefix_len, bool) or not isinstance(self.prefix_len, int):
                raise QRPayloadError("QR prefix length must be an integer")
            if self.prefix_len < 0:
                raise QRPayloadError("QR prefix length cannot be negative")
        if self.scope == SCOPE_PREFIX and self.prefix_len is None:
            raise QRPayloadError("Prefix-scoped QR payload requires a prefix length")

    @property
    def is_legacy(self) -> bool:
        """Return False for structured payloads."""
        return False

    @property
    def legacy(self) -> bool:
        """Alias for :attr:`is_legacy`."""
        return False

    @property
    def is_prefix(self) -> bool:
        """Return True when the payload hashes a document prefix."""
        return self.scope == SCOPE_PREFIX

    @property
    def is_file(self) -> bool:
        """Return True when the payload hashes the complete file."""
        return self.scope == SCOPE_FILE

    @property
    def field(self) -> str:
        """Alias for the query parameter ``f``."""
        return self.field_name

    @property
    def f(self) -> str:
        """Alias for the query parameter ``f``."""
        return self.field_name

    @property
    def fp(self) -> str:
        """Alias for the query parameter ``fp``."""
        return self.cert_fingerprint

    @property
    def h(self) -> str:
        """Alias for the query parameter ``h``."""
        return self.hash_value

    @property
    def n(self) -> int | None:
        """Alias for the query parameter ``n``."""
        return self.prefix_len

    @property
    def digest(self) -> str:
        """Alias for the encoded document hash."""
        return self.hash_value

    @property
    def digest_bytes(self) -> bytes:
        """Decoded SHA-256 document digest."""
        return decode_b64url_digest(self.hash_value)

    @property
    def cert_fingerprint_bytes(self) -> bytes:
        """Decoded SHA-256 certificate DER fingerprint."""
        return decode_b64url_digest(self.cert_fingerprint)

    def to_uri(self) -> str:
        """Serialize the payload to its canonical version 1 URI."""
        params = [
            f"f={quote(self.field_name, safe='')}",
            f"fp={self.cert_fingerprint}",
        ]
        if self.scope == SCOPE_PREFIX:
            if self.prefix_len is None:  # pragma: no cover - guarded by __post_init__
                raise QRPayloadError("Prefix-scoped QR payload requires a prefix length")
            params.append(f"n={self.prefix_len}")
        elif self.prefix_len is not None:
            params.append(f"n={self.prefix_len}")
        params.extend((f"h={self.hash_value}", f"scope={self.scope}"))
        return PAYLOAD_PREFIX + "&".join(params)

    def encode(self) -> str:
        """Return the canonical URI representation."""
        return self.to_uri()

    def __str__(self) -> str:
        return self.to_uri()


def _validate_field_name(field_name: str) -> None:
    if not isinstance(field_name, str) or not field_name:
        raise QRPayloadError("QR signature field name must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in field_name):
        raise QRPayloadError("QR signature field name contains control characters")


def _validate_b64url_digest(value: str, label: str) -> None:
    if not isinstance(value, str) or not _B64URL_32_RE.fullmatch(value):
        raise QRPayloadError(f"QR {label} must be unpadded base64url SHA-256 (43 characters)")
    try:
        decoded = base64.urlsafe_b64decode(value + "=")
    except Exception as exc:  # pragma: no cover - regex already constrains input
        raise QRPayloadError(f"QR {label} is not valid base64url") from exc
    if len(decoded) != 32 or encode_b64url_digest(decoded) != value:
        raise QRPayloadError(f"QR {label} is not canonical base64url SHA-256")


def encode_b64url_digest(digest: bytes | bytearray) -> str:
    """Encode 32 raw digest bytes as unpadded base64url."""
    raw = bytes(digest)
    if len(raw) != 32:
        raise QRPayloadError("SHA-256 digests must be 32 bytes")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_b64url_digest(value: str, label: str = "digest") -> bytes:
    """Decode an unpadded base64url SHA-256 digest strictly."""
    _validate_b64url_digest(value, label)
    return base64.urlsafe_b64decode(value + "=")


def _coerce_digest_b64url(value: bytes | bytearray | str, label: str) -> str:
    if isinstance(value, (bytes, bytearray)):
        try:
            return encode_b64url_digest(value)
        except QRPayloadError as exc:
            raise QRPayloadError(f"QR {label}: {exc}") from exc
    if isinstance(value, str):
        if _B64URL_32_RE.fullmatch(value):
            _validate_b64url_digest(value, label)
            return value
        if _HEX_32_RE.fullmatch(value):
            return encode_b64url_digest(bytes.fromhex(value))
    raise QRPayloadError(f"QR {label} must be 32 bytes, base64url or SHA-256 hex")


def _cert_der_bytes(cert_der: Any) -> bytes:
    if isinstance(cert_der, (bytes, bytearray)):
        if not cert_der:
            raise QRPayloadError("Certificate DER cannot be empty")
        return bytes(cert_der)
    for method_name in ("dump", "public_bytes"):
        method = getattr(cert_der, method_name, None)
        if callable(method):
            try:
                if method_name == "public_bytes":
                    from cryptography.hazmat.primitives.serialization import Encoding

                    data = method(Encoding.DER)
                else:
                    data = method()
            except Exception:
                data = None
            if isinstance(data, (bytes, bytearray)) and data:
                return bytes(data)
    raise QRPayloadError("Certificate DER must be bytes or a certificate object")


def certificate_fingerprint(cert_der: Any) -> str:
    """Return the base64url SHA-256 fingerprint of a DER certificate."""
    return encode_b64url_digest(hashlib.sha256(_cert_der_bytes(cert_der)).digest())


def _resolve_fingerprint(cert_der: Any, cert_fingerprint: bytes | str | None) -> str:
    derived = certificate_fingerprint(cert_der) if cert_der is not None else None
    if cert_fingerprint is not None:
        explicit = _coerce_digest_b64url(cert_fingerprint, "certificate fingerprint")
        if derived is not None and explicit != derived:
            raise QRPayloadError("certificate fingerprint does not match certificate DER")
        return explicit
    if derived is None:
        raise QRPayloadError("Certificate DER or fingerprint is required")
    return derived


def _resolve_prefix_len(prefix_len: int | None, n: int | None) -> int | None:
    if prefix_len is not None and n is not None and prefix_len != n:
        raise QRPayloadError("conflicting QR prefix lengths")
    value = prefix_len if prefix_len is not None else n
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise QRPayloadError("QR prefix length must be an integer")
    if value < 0:
        raise QRPayloadError("QR prefix length cannot be negative")
    return value


def _first_not_none(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None


def encode_qr_payload(
    field_name: str | None = None,
    cert_der: bytes | None = None,
    data_or_hash: bytes | bytearray | str | None = None,
    *,
    field: str | None = None,
    cert_fingerprint: bytes | str | None = None,
    scope: str = SCOPE_PREFIX,
    prefix_len: int | None = None,
    n: int | None = None,
    prefix: bytes | bytearray | None = None,
    prefix_data: bytes | bytearray | None = None,
    prefix_bytes: bytes | bytearray | None = None,
    prefix_hash: bytes | str | None = None,
    h: bytes | str | None = None,
    digest: bytes | str | None = None,
    file_hash: bytes | str | None = None,
    full_pdf: bytes | bytearray | None = None,
    pdf_bytes: bytes | bytearray | None = None,
    full_pdf_bytes: bytes | bytearray | None = None,
) -> str:
    """Encode a strict version 1 QR payload URI.

    Prefix scope accepts raw prefix bytes (``prefix``/``prefix_data``/
    ``prefix_bytes`` or positional ``data_or_hash`` bytes) or a precomputed
    digest plus ``prefix_len``. File scope accepts full PDF bytes
    (``full_pdf``/``pdf_bytes`` or positional bytes) or ``file_hash``.
    """
    resolved_field = field_name if field_name is not None else field
    if resolved_field is None:
        raise QRPayloadError("QR signature field name is required")
    _validate_field_name(resolved_field)
    if scope == "":
        scope = SCOPE_PREFIX
    if scope not in VALID_SCOPES:
        raise QRPayloadError(f"Unsupported QR payload scope: {scope!r}")

    fingerprint = _resolve_fingerprint(cert_der, cert_fingerprint)
    resolved_prefix_len = _resolve_prefix_len(prefix_len, n)

    positional_bytes = data_or_hash if isinstance(data_or_hash, (bytes, bytearray)) else None
    positional_hash = data_or_hash if isinstance(data_or_hash, str) else None

    if scope == SCOPE_PREFIX:
        raw_prefix = _first_not_none(prefix, prefix_data, prefix_bytes)
        if raw_prefix is None:
            raw_prefix = positional_bytes
        if raw_prefix is None:
            raw_prefix = _first_not_none(full_pdf, pdf_bytes, full_pdf_bytes)
        if raw_prefix is not None:
            if not isinstance(raw_prefix, (bytes, bytearray)):
                raise QRPayloadError("QR prefix must be bytes")
            prefix_bytes_value = bytes(raw_prefix)
            computed_len = len(prefix_bytes_value)
            if resolved_prefix_len is not None and resolved_prefix_len != computed_len:
                raise QRPayloadError("prefix_len does not match supplied prefix bytes")
            resolved_prefix_len = computed_len
            computed_digest = hashlib.sha256(prefix_bytes_value).digest()
            supplied_hash = _first_not_none(prefix_hash, h, digest, positional_hash)
            if supplied_hash is not None:
                supplied = _coerce_digest_b64url(supplied_hash, "document hash")
                if supplied != encode_b64url_digest(computed_digest):
                    raise QRPayloadError("prefix hash does not match supplied prefix bytes")
            hash_value = encode_b64url_digest(computed_digest)
        else:
            supplied_hash = _first_not_none(prefix_hash, h, digest, positional_hash)
            if supplied_hash is None:
                raise QRPayloadError("Prefix scope requires prefix bytes or a prefix hash")
            hash_value = _coerce_digest_b64url(supplied_hash, "document hash")
        if resolved_prefix_len is None:
            raise QRPayloadError("Prefix scope requires a prefix length")
        return QRPayload(
            field_name=resolved_field,
            cert_fingerprint=fingerprint,
            hash_value=hash_value,
            scope=SCOPE_PREFIX,
            prefix_len=resolved_prefix_len,
        ).to_uri()

    raw_full = _first_not_none(full_pdf, pdf_bytes, full_pdf_bytes)
    if raw_full is None:
        raw_full = positional_bytes
    raw_full = _first_not_none(raw_full)
    if raw_full is not None:
        if not isinstance(raw_full, (bytes, bytearray)):
            raise QRPayloadError("QR file content must be bytes")
        computed_digest = hashlib.sha256(bytes(raw_full)).digest()
        supplied_hash = _first_not_none(file_hash, h, digest, positional_hash)
        if supplied_hash is not None:
            supplied = _coerce_digest_b64url(supplied_hash, "document hash")
            if supplied != encode_b64url_digest(computed_digest):
                raise QRPayloadError("file hash does not match supplied file bytes")
        hash_value = encode_b64url_digest(computed_digest)
    else:
        supplied_hash = _first_not_none(file_hash, h, digest, positional_hash)
        if supplied_hash is None:
            raise QRPayloadError("File scope requires file bytes or a file hash")
        hash_value = _coerce_digest_b64url(supplied_hash, "document hash")
    return QRPayload(
        field_name=resolved_field,
        cert_fingerprint=fingerprint,
        hash_value=hash_value,
        scope=SCOPE_FILE,
        prefix_len=resolved_prefix_len,
    ).to_uri()


def build_prefix_payload(field_name: str, cert_der: Any, pdf_bytes: bytes) -> str:
    """Encode an in-document prefix-scoped payload from input PDF bytes."""
    return encode_qr_payload(
        field_name=field_name,
        cert_der=cert_der,
        scope=SCOPE_PREFIX,
        prefix=pdf_bytes,
    )


def build_file_payload(field_name: str, cert_der: Any, pdf_bytes: bytes) -> str:
    """Encode a receipt file-scoped payload from signed PDF bytes."""
    return encode_qr_payload(
        field_name=field_name,
        cert_der=cert_der,
        scope=SCOPE_FILE,
        full_pdf=pdf_bytes,
    )


def encode_prefix_payload(field_name: str, cert_der: Any, pdf_bytes: bytes) -> str:
    """Alias for :func:`build_prefix_payload`."""
    return build_prefix_payload(field_name, cert_der, pdf_bytes)


def encode_file_payload(field_name: str, cert_der: Any, pdf_bytes: bytes) -> str:
    """Alias for :func:`build_file_payload`."""
    return build_file_payload(field_name, cert_der, pdf_bytes)


def hash_file_prefix(path: Path | str, prefix_len: int) -> bytes:
    """Return the SHA-256 digest of the first ``prefix_len`` file bytes."""
    if isinstance(prefix_len, bool) or not isinstance(prefix_len, int) or prefix_len < 0:
        raise QRPayloadError("prefix_len must be a non-negative integer")
    remaining = prefix_len
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while remaining > 0:
            chunk = stream.read(min(1024 * 1024, remaining))
            if not chunk:
                raise QRPayloadError(
                    f"File is shorter than requested prefix length ({prefix_len} bytes)"
                )
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.digest()


def hash_full_file(path: Path | str) -> tuple[int, bytes]:
    """Return ``(size, sha256)`` for the complete file."""
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return size, digest.digest()


def build_prefix_payload_from_file(field_name: str, cert_der: Any, pdf_path: Path | str) -> str:
    """Build a prefix payload hashing the complete input file before signing."""
    size, digest = hash_full_file(pdf_path)
    return encode_qr_payload(
        field_name=field_name,
        cert_der=cert_der,
        scope=SCOPE_PREFIX,
        prefix_len=size,
        prefix_hash=digest,
    )


def build_file_payload_from_file(field_name: str, cert_der: Any, pdf_path: Path | str) -> str:
    """Build a file-scoped payload hashing the complete signed PDF."""
    _size, digest = hash_full_file(pdf_path)
    return encode_qr_payload(
        field_name=field_name,
        cert_der=cert_der,
        scope=SCOPE_FILE,
        file_hash=digest,
    )


def _looks_like_legacy_json(raw: str) -> bool:
    stripped = raw.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return True
    return '"hash"' in raw and ('"signer"' in raw or '"ts"' in raw)


def _strict_unquote(raw: str) -> str:
    if _BAD_PERCENT_RE.search(raw):
        raise QRPayloadError("QR payload contains a malformed percent escape")
    try:
        return unquote(raw, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise QRPayloadError("QR payload contains invalid UTF-8") from exc


def _strict_unquote_field(raw: str) -> str:
    if _BAD_PERCENT_RE.search(raw):
        raise QRPayloadError("QR payload contains a malformed percent escape")
    try:
        return unquote_plus(raw, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise QRPayloadError("QR payload contains invalid UTF-8") from exc


def parse_qr_payload(raw: str) -> QRPayload | LegacyQR:
    """Parse and strictly validate a version 1 payload or detect legacy JSON.

    Legacy JSON payloads (including truncated JSON) are returned as
    :class:`LegacyQR` so callers can reject them as unverifiable. Malformed
    non-legacy strings raise :class:`QRPayloadError`.
    """
    if not isinstance(raw, str):
        raise QRPayloadError("QR payload must be a string")
    if not raw:
        raise QRPayloadError("QR payload is empty")
    if _looks_like_legacy_json(raw):
        parsed: dict[str, Any] | None = None
        truncated = True
        try:
            candidate = json.loads(raw)
        except (ValueError, TypeError):
            candidate = None
        else:
            truncated = False
        if isinstance(candidate, dict):
            parsed = candidate
        return LegacyQR(raw=raw, truncated=truncated, data=parsed)

    if not raw.startswith(PAYLOAD_PREFIX):
        if raw.startswith(f"{PAYLOAD_SCHEME}/"):
            raise QRPayloadError("Unsupported QR payload version or scheme")
        raise QRPayloadError("Unrecognized QR payload scheme")

    query = raw[len(PAYLOAD_PREFIX) :]
    if not query or "#" in query or "?" in query:
        raise QRPayloadError("QR payload has an empty or malformed query string")
    values: dict[str, str] = {}
    for part in query.split("&"):
        if not part or "=" not in part:
            raise QRPayloadError("QR payload query contains a malformed parameter")
        key, raw_value = part.split("=", 1)
        if key not in _ALLOWED_PARAMS:
            raise QRPayloadError(f"Unknown QR payload parameter: {key!r}")
        if key in values:
            raise QRPayloadError(f"Duplicate QR payload parameter: {key!r}")
        if not raw_value:
            raise QRPayloadError(f"Empty value for QR payload parameter: {key!r}")
        values[key] = raw_value

    required = {"f", "fp", "h", "scope"}
    missing = sorted(required - values.keys())
    if missing:
        raise QRPayloadError(f"Missing QR payload parameter(s): {', '.join(missing)}")

    field_name = _strict_unquote_field(values["f"])
    _validate_field_name(field_name)

    cert_fp = _strict_unquote(values["fp"])
    _validate_b64url_digest(cert_fp, "certificate fingerprint")
    hash_value = _strict_unquote(values["h"])
    _validate_b64url_digest(hash_value, "document hash")

    scope = _strict_unquote(values["scope"])
    if scope not in VALID_SCOPES:
        raise QRPayloadError(f"Unsupported QR payload scope: {scope!r}")

    prefix_len: int | None = None
    if "n" in values:
        raw_n = _strict_unquote(values["n"])
        if not _NON_NEGATIVE_INT_RE.fullmatch(raw_n):
            raise QRPayloadError("QR prefix length must be a canonical non-negative integer")
        prefix_len = int(raw_n)
    if scope == SCOPE_PREFIX and prefix_len is None:
        raise QRPayloadError("Prefix-scoped QR payload requires the n parameter")

    return QRPayload(
        field_name=field_name,
        cert_fingerprint=cert_fp,
        hash_value=hash_value,
        scope=scope,
        prefix_len=prefix_len,
    )


__all__ = [
    "LegacyQR",
    "PAYLOAD_PREFIX",
    "PAYLOAD_SCHEME",
    "PAYLOAD_VERSION",
    "QRPayload",
    "QRPayloadError",
    "SCOPE_FILE",
    "SCOPE_PREFIX",
    "VALID_SCOPES",
    "build_file_payload",
    "build_file_payload_from_file",
    "build_prefix_payload",
    "build_prefix_payload_from_file",
    "certificate_fingerprint",
    "decode_b64url_digest",
    "encode_b64url_digest",
    "encode_file_payload",
    "encode_prefix_payload",
    "encode_qr_payload",
    "hash_file_prefix",
    "hash_full_file",
    "parse_qr_payload",
]
