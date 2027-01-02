"""
pkcs12_certificate.py - PKCS#12 (.p12/.pfx) certificate inspection and signing

Loads and validates PKCS#12 certificate bundles without PKCS#11/NSS.
Passwords are only kept in local variables during the call and are never
persisted or included in returned metadata or error messages.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from asn1crypto import pkcs12 as asn1_pkcs12
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from cryptography.hazmat.primitives.serialization import pkcs12 as crypto_pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.sign import signers

from pdfsigner.core.token.nss_handler import CertificateInfo
from pdfsigner.exceptions import (
    CertificateExpiredError,
    CertificateLoadError,
    CertificateNotYetValidError,
    CertificatePasswordError,
)

MAX_PKCS12_BYTES = 5 * 1024 * 1024
EXPIRING_SOON_DAYS = 30

# asn1crypto >= 1.5 exposes ``Pfx``; some releases/docs use ``PFX``.
PFX = asn1_pkcs12.PFX if hasattr(asn1_pkcs12, "PFX") else asn1_pkcs12.Pfx

# Kept as a module-level symbol for dependency injection in tests.
load_key_and_certificates = crypto_pkcs12.load_key_and_certificates
_ORIGINAL_LOAD_KEY_AND_CERTIFICATES = load_key_and_certificates

_RSA_MIN_KEY_SIZE = 2048
_DOCUMENT_SIGNING_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36")
_LEGACY_DOCUMENT_SIGNING_OID = x509.ObjectIdentifier("1.3.6.1.4.1.311.10.3.12")
_ALLOWED_SIGNING_EKU_OIDS = {
    ExtendedKeyUsageOID.CODE_SIGNING,
    ExtendedKeyUsageOID.EMAIL_PROTECTION,
    ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,
    _DOCUMENT_SIGNING_OID,
    _LEGACY_DOCUMENT_SIGNING_OID,
}


def _load_key_and_certificates(data: bytes, passphrase: bytes | None):
    """Call the PKCS#12 loader, honoring patches on either module."""
    loader = load_key_and_certificates
    if loader is _ORIGINAL_LOAD_KEY_AND_CERTIFICATES:
        loader = crypto_pkcs12.load_key_and_certificates
    return loader(data, passphrase)


@dataclass(frozen=True)
class Pkcs12FileFingerprint:
    """Stable fingerprint for a PKCS#12 file without decrypting it."""

    sha256: str
    size: int
    mtime_ns: int


@dataclass(frozen=True)
class Pkcs12CertificateInfo:
    """Validated metadata for the signing certificate in a PKCS#12 bundle."""

    info: CertificateInfo
    days_until_expiry: int
    is_expiring_soon: bool
    fingerprint_sha256: str
    chain_length: int
    has_chain: bool
    cert_chain_complete: bool | None = None


def _read_bounded(path: Path) -> bytes:
    """Read a PKCS#12 file with a strict maximum size."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_PKCS12_BYTES + 1)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise CertificateLoadError(f"Unable to read PKCS#12 file '{path}': {reason}") from exc

    if len(data) > MAX_PKCS12_BYTES:
        raise CertificateLoadError(
            f"PKCS#12 file '{path}' exceeds the maximum size of {MAX_PKCS12_BYTES} bytes"
        )
    if not data:
        raise CertificateLoadError(f"PKCS#12 file '{path}' is empty")
    return data


def pkcs12_file_fingerprint(path: Path) -> Pkcs12FileFingerprint:
    """Return a bounded SHA-256 fingerprint plus size and mtime for a bundle.

    Used to key in-memory credentials and recent profiles so a changed or
    replaced PKCS#12 file can never reuse an old password or metadata.
    """
    path = Path(path)
    try:
        stat_result = path.stat()
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise CertificateLoadError(f"Unable to read PKCS#12 file '{path}': {reason}") from exc
    if not path.is_file():
        raise CertificateLoadError(f"PKCS#12 path '{path}' is not a regular file")
    data = _read_bounded(path)
    return Pkcs12FileFingerprint(
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        mtime_ns=int(stat_result.st_mtime_ns),
    )


def _validate_pfx_structure(data: bytes, path: Path) -> None:
    """Validate the outer ASN.1 structure before attempting decryption."""
    try:
        PFX.load(data)
    except Exception as exc:
        raise CertificateLoadError(
            f"Invalid PKCS#12 file '{path}': malformed ASN.1 structure"
        ) from exc


def _passphrase_candidates(password: str) -> list[bytes | None]:
    """Return UTF-8 passphrases to try, including empty-password fallbacks."""
    try:
        encoded_password = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CertificatePasswordError("PKCS#12 password is not valid UTF-8") from exc

    if password == "":
        # Empty-password bundles are usually encrypted with b"", but some
        # tools omit encryption entirely, which cryptography expects as None.
        return [b"", None]
    return [encoded_password]


def _decrypt_pkcs12(
    data: bytes, password: str, path: Path
) -> tuple[object, x509.Certificate | None, list[x509.Certificate]]:
    """Decrypt and decode a PKCS#12 bundle, mapping crypto errors."""
    last_error: ValueError | None = None
    for passphrase in _passphrase_candidates(password):
        try:
            private_key, certificate, additional_certs = _load_key_and_certificates(
                data, passphrase
            )
        except UnsupportedAlgorithm as exc:
            raise CertificateLoadError(
                f"Unsupported cryptographic algorithm in PKCS#12 file '{path}'"
            ) from exc
        except ValueError as exc:
            last_error = exc
            continue
        return private_key, certificate, list(additional_certs or [])

    raise CertificatePasswordError(
        f"Incorrect password or unable to decrypt PKCS#12 file '{path}'"
    ) from last_error


def _certificate_label(certificate: x509.Certificate, path: Path) -> str:
    """Pick a display label: certificate CN when present, else filename."""
    try:
        cn_attributes = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except Exception:
        cn_attributes = []
    for attribute in cn_attributes:
        value = str(attribute.value).strip()
        if value:
            return value
    return path.name


def _validate_key_algorithm(private_key: object, certificate: x509.Certificate) -> None:
    """Allow RSA >= 2048 and EC P-256/P-384 only."""
    label = certificate.subject.rfc4514_string()
    if isinstance(private_key, rsa.RSAPrivateKey):
        if private_key.key_size < _RSA_MIN_KEY_SIZE:
            raise CertificateLoadError(
                f"Certificate '{label}' uses RSA {private_key.key_size} bits; "
                f"minimum supported size is {_RSA_MIN_KEY_SIZE} bits"
            )
        return

    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        curve = private_key.curve
        if not isinstance(curve, (ec.SECP256R1, ec.SECP384R1)):
            raw_name = getattr(curve, "name", type(curve).__name__)
            if isinstance(curve, ec.SECP521R1):
                curve_name = f"P-521 ({raw_name})"
            else:
                curve_name = raw_name
            raise CertificateLoadError(
                f"Certificate '{label}' uses unsupported EC curve '{curve_name}'; "
                "only P-256 and P-384 are supported"
            )
        return

    if isinstance(private_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        raise CertificateLoadError(
            f"Certificate '{label}' uses EdDSA; only RSA >= 2048 or EC P-256/P-384 are supported"
        )

    algorithm = type(private_key).__name__
    raise CertificateLoadError(
        f"Certificate '{label}' uses unsupported key algorithm '{algorithm}'; "
        "only RSA >= 2048 or EC P-256/P-384 are supported"
    )


def _validate_key_matches_certificate(private_key: object, certificate: x509.Certificate) -> None:
    """Ensure the private key corresponds to the certificate public key."""
    try:
        private_public = private_key.public_key().public_bytes(  # type: ignore[attr-defined]
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
        certificate_public = certificate.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
    except Exception as exc:
        raise CertificateLoadError(
            "Unable to compare private key and certificate public key"
        ) from exc

    if private_public != certificate_public:
        raise CertificateLoadError("Private key does not match certificate public key")


def _validate_key_usage(certificate: x509.Certificate) -> bool:
    """Require signing-capable KeyUsage and ExtendedKeyUsage when present."""
    label = certificate.subject.rfc4514_string()
    try:
        key_usage_extension = certificate.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        key_usage_extension = None
    except Exception as exc:
        raise CertificateLoadError("Unable to read certificate KeyUsage extension") from exc

    if key_usage_extension is not None:
        key_usage = key_usage_extension.value
        if not (key_usage.digital_signature or key_usage.content_commitment):
            raise CertificateLoadError(
                f"Certificate '{label}' KeyUsage does not permit digital signatures"
            )

    try:
        eku_extension = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        eku_extension = None
    except Exception as exc:
        raise CertificateLoadError("Unable to read certificate ExtendedKeyUsage extension") from exc

    if eku_extension is not None:
        eku_oids = set(eku_extension.value)
        if not (eku_oids & _ALLOWED_SIGNING_EKU_OIDS):
            raise CertificateLoadError(
                f"Certificate '{label}' ExtendedKeyUsage does not permit digital signatures"
            )
    return True


def _extract_unique_cert_chain(
    certificate: x509.Certificate, additional_certs: list[x509.Certificate]
) -> list[x509.Certificate]:
    """Deduplicate leaf and extra certificates by DER bytes."""
    seen: set[bytes] = {certificate.public_bytes(Encoding.DER)}
    chain = [certificate]
    for extra_cert in additional_certs:
        der = extra_cert.public_bytes(Encoding.DER)
        if der in seen:
            continue
        seen.add(der)
        chain.append(extra_cert)
    return chain


def _is_certificate_chain_complete(chain: list[x509.Certificate]) -> bool:
    """Return True when the bundle links the leaf up to a self-signed root."""
    if len(chain) < 2:
        return False
    current = chain[0]
    remaining = list(chain[1:])
    seen: set[bytes] = {current.public_bytes(Encoding.DER)}
    for _ in range(len(chain) + 1):
        if current is not chain[0] and current.subject == current.issuer:
            return True
        match = next((cert for cert in remaining if cert.subject == current.issuer), None)
        if match is None:
            return False
        der = match.public_bytes(Encoding.DER)
        if der in seen:
            return False
        seen.add(der)
        remaining.remove(match)
        current = match
    return False


def _inspect_loaded_pkcs12(data: bytes, path: Path, password: str) -> Pkcs12CertificateInfo:
    """Validate already-loaded PKCS#12 bytes and extract metadata."""
    _validate_pfx_structure(data, path)
    private_key, certificate, additional_certs = _decrypt_pkcs12(data, password, path)

    if private_key is None and certificate is None:
        raise CertificateLoadError(
            f"PKCS#12 file '{path}' does not contain a private key or certificate"
        )
    if private_key is None:
        raise CertificateLoadError(f"PKCS#12 file '{path}' does not contain a private key")
    if certificate is None:
        raise CertificateLoadError(f"PKCS#12 file '{path}' does not contain a certificate")

    _validate_key_algorithm(private_key, certificate)
    _validate_key_matches_certificate(private_key, certificate)
    can_sign = _validate_key_usage(certificate)

    label = _certificate_label(certificate, path)
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    now = datetime.now(UTC)

    if now > not_after:
        raise CertificateExpiredError(label, not_after.isoformat())
    if now < not_before:
        raise CertificateNotYetValidError(
            f"Certificate '{label}' is not yet valid (valid from {not_before.isoformat()})"
        )

    days_until_expiry = (not_after - now).days
    is_expiring_soon = days_until_expiry <= EXPIRING_SOON_DAYS

    chain = _extract_unique_cert_chain(certificate, additional_certs)
    chain_length = len(chain)
    has_chain = chain_length > 1
    cert_chain_complete = _is_certificate_chain_complete(chain)

    certificate_info = CertificateInfo(
        label=label,
        subject=certificate.subject.rfc4514_string(),
        issuer=certificate.issuer.rfc4514_string(),
        serial_number=format(certificate.serial_number, "x"),
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        can_sign=can_sign,
        pkcs11_id=b"",
    )
    return Pkcs12CertificateInfo(
        info=certificate_info,
        days_until_expiry=days_until_expiry,
        is_expiring_soon=is_expiring_soon,
        fingerprint_sha256=certificate.fingerprint(hashes.SHA256()).hex(),
        chain_length=chain_length,
        has_chain=has_chain,
        cert_chain_complete=cert_chain_complete,
    )


def _inspect_bytes(path: Path, password: str) -> tuple[bytes, Pkcs12CertificateInfo]:
    """Read once and validate the same bytes returned to the caller."""
    data = _read_bounded(path)
    return data, _inspect_loaded_pkcs12(data, path, password)


def inspect_pkcs12(path: Path, password: str) -> Pkcs12CertificateInfo:
    """Validate and inspect a PKCS#12 file.

    Args:
        path: Path to the .p12/.pfx file.
        password: Password to decrypt the bundle (UTF-8 encoded internally).

    Returns:
        Metadata for the signing certificate and its bundled chain.

    Raises:
        CertificateLoadError: File is unreadable, too large, malformed,
            missing a private key/certificate, has a mismatched key/certificate,
            or uses an unsupported key algorithm/curve/key usage.
        CertificatePasswordError: The password cannot decrypt the bundle.
        CertificateExpiredError: The certificate has expired.
        CertificateNotYetValidError: The certificate validity starts in the future.
    """
    path = Path(path)
    _, result = _inspect_bytes(path, password)
    return result


def create_pkcs12_signer(path: Path, password: str) -> signers.SimpleSigner:
    """Create a pyHanko SimpleSigner from a validated PKCS#12 file.

    The exact bytes that are validated are also passed to pyHanko so the file
    cannot change between inspection and signer creation.

    Raises:
        CertificateLoadError: The PKCS#12 content or certificate is invalid.
        CertificatePasswordError: The password cannot decrypt the bundle.
        CertificateExpiredError: The certificate has expired.
        CertificateNotYetValidError: The certificate validity starts in the future.
    """
    path = Path(path)
    # Read and validate the exact bytes then handed to pyHanko.
    data, _ = _inspect_bytes(path, password)

    last_error: ValueError | None = None
    for passphrase in _passphrase_candidates(password):
        try:
            return signers.SimpleSigner.load_pkcs12_data(
                data,
                other_certs=(),
                passphrase=passphrase,
            )
        except ValueError as exc:
            last_error = exc
            continue
    raise CertificatePasswordError(
        f"Incorrect password or unable to decrypt PKCS#12 file '{path}'"
    ) from last_error
