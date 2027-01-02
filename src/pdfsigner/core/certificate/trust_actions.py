"""Trust issuer helpers for validation results.

Resolves a trust-anchor candidate from an unverified signature chain (or a
self-signed signer certificate) and persists the user's explicit trust
decision in PDFSigner's own trust store using byte-level APIs.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from loguru import logger

from pdfsigner.core.certificate.trust_store import MAX_CERTIFICATE_BYTES, TrustStore
from pdfsigner.core.platform.trust_sources import parse_certificates

__all__ = [
    "default_trust_store",
    "format_certificate_fingerprint",
    "issuer_candidate_for_signature",
    "trust_issuer",
]


def format_certificate_fingerprint(certificate: x509.Certificate | bytes) -> str:
    """Return an uppercase colon-separated SHA-256 fingerprint."""
    data = (
        certificate
        if isinstance(certificate, (bytes, bytearray))
        else certificate.public_bytes(serialization.Encoding.DER)
    )
    digest = hashlib.sha256(bytes(data)).hexdigest().upper()
    return ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


def _as_certificate(value: Any) -> list[x509.Certificate]:
    if value is None:
        return []
    if isinstance(value, x509.Certificate):
        return [value]
    if isinstance(value, (bytes, bytearray)):
        return parse_certificates(bytes(value))
    if isinstance(value, (list, tuple, set)):
        result: list[x509.Certificate] = []
        for item in value:
            result.extend(_as_certificate(item))
        return result
    dump = getattr(value, "dump", None)
    if callable(dump):
        try:
            return [x509.load_der_x509_certificate(dump())]
        except Exception:
            return []
    public_bytes = getattr(value, "public_bytes", None)
    if callable(public_bytes):
        try:
            return [x509.load_der_x509_certificate(public_bytes(serialization.Encoding.DER))]
        except Exception:
            return []
    return []


def _fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def is_self_signed_certificate(cert: x509.Certificate) -> bool:
    """Return True when the certificate is self-issued and self-signature verifies."""
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except Exception:
        return False
    return True


def is_ca_certificate(cert: x509.Certificate) -> bool:
    """Return True when BasicConstraints is present and marks a CA."""
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    except Exception:
        return False
    return bool(constraints.ca)


def _extract_pdf_signature_certificates(
    pdf_path: Path,
    field_name: str | None,
    password: str | None,
) -> list[x509.Certificate]:
    """Best-effort extraction of CMS/DSS certificates for a PDF signature."""
    if not pdf_path.is_file():
        return []
    certs: list[x509.Certificate] = []
    try:
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.sign.validation.dss import DocumentSecurityStore

        from pdfsigner.core.pdf_security import authenticate_reader

        with open(pdf_path, "rb") as stream:
            try:
                reader = PdfFileReader(stream, strict=False)
            except Exception as exc:
                logger.debug(f"Could not read PDF for trust candidate: {exc}")
                return []
            try:
                authenticate_reader(reader, password)
            except Exception:
                return []
            try:
                signatures = list(reader.embedded_regular_signatures)
            except Exception:
                signatures = []
            for signature in signatures:
                if field_name is not None and getattr(signature, "field_name", None) != field_name:
                    continue
                try:
                    certs.extend(_as_certificate(signature.signer_cert))
                except Exception as exc:
                    logger.debug(f"Could not read signer certificate: {exc}")
                try:
                    certs.extend(_as_certificate(list(signature.other_embedded_certs)))
                except Exception as exc:
                    logger.debug(f"Could not read embedded signature certificates: {exc}")
            try:
                root = getattr(reader, "root", None)
                if root is not None and "/DSS" in root:
                    dss = DocumentSecurityStore.read_dss(reader)
                    certs.extend(_as_certificate(list(dss.load_certs())))
            except Exception as exc:
                logger.debug(f"Could not read embedded DSS certificates: {exc}")
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug(f"Could not extract embedded signature certificates: {exc}")
    return certs


def _dedupe(certs: Iterable[x509.Certificate]) -> list[x509.Certificate]:
    result: list[x509.Certificate] = []
    seen: set[str] = set()
    for cert in certs:
        try:
            fingerprint = _fingerprint(cert)
        except Exception as exc:
            logger.debug(f"Skipping certificate without fingerprint: {exc}")
            continue
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        result.append(cert)
    return result


def _select_candidate(
    certificates: list[x509.Certificate],
    leaf: x509.Certificate | None,
) -> x509.Certificate | None:
    certs = _dedupe(certificates)
    if leaf is None:
        if len(certs) == 1 and is_self_signed_certificate(certs[0]):
            return certs[0]
        return None
    if is_self_signed_certificate(leaf):
        return leaf

    current = leaf
    seen = {_fingerprint(leaf)}
    for _ in range(10):
        issuer: x509.Certificate | None = None
        for candidate in certs:
            try:
                fingerprint = _fingerprint(candidate)
            except Exception as exc:
                logger.debug(f"Skipping certificate without fingerprint: {exc}")
                continue
            if fingerprint in seen:
                continue
            if candidate.subject != current.issuer:
                continue
            try:
                current.verify_directly_issued_by(candidate)
            except Exception as exc:
                logger.debug(f"Issuer signature check failed for candidate: {exc}")
                continue
            issuer = candidate
            break
        if issuer is None:
            break
        if is_self_signed_certificate(issuer):
            return issuer
        seen.add(_fingerprint(issuer))
        current = issuer
    return None


def issuer_candidate_for_signature(
    signature: Any,
    *,
    pdf_path: Path | str | None = None,
    password: str | None = None,
    extra_certificates: Iterable[Any] | None = None,
) -> x509.Certificate | None:
    """Resolve the self-signed issuer/root candidate for a signature.

    The candidate may come from the signature's validated chain, embedded
    certificates in the PDF, or the signer certificate itself when it is
    self-signed. Non-self-signed leaf certificates without a complete
    self-signed root in the available certificates yield ``None``.
    """
    signatures = getattr(signature, "signatures", None)
    if isinstance(signatures, (list, tuple)) and not hasattr(signature, "certificate_bytes"):

        def _is_untrusted(item: Any) -> bool:
            status = getattr(item, "status", None)
            value = getattr(status, "value", status)
            return value == "intact_untrusted"

        ordered = sorted(signatures, key=lambda item: not _is_untrusted(item))
        for item in ordered:
            candidate = issuer_candidate_for_signature(
                item,
                pdf_path=pdf_path,
                password=password,
                extra_certificates=extra_certificates,
            )
            if candidate is not None:
                return candidate
        return None

    certs: list[x509.Certificate] = []
    leaf: x509.Certificate | None = None

    chain_result = getattr(signature, "chain_validation_result", None)
    if (
        chain_result is None
        and hasattr(signature, "chain")
        and not hasattr(signature, "certificate_bytes")
    ):
        chain_result = signature
    chain = getattr(chain_result, "chain", None)
    if chain:
        chain_certs = _as_certificate(list(chain))
        if chain_certs:
            leaf = chain_certs[0]
            certs.extend(chain_certs)
    anchor = getattr(chain_result, "trust_anchor", None)
    if anchor is not None:
        certs.extend(_as_certificate(anchor))

    cert_bytes = getattr(signature, "certificate_bytes", None)
    if cert_bytes:
        parsed = _as_certificate(cert_bytes)
        if parsed:
            if leaf is None:
                leaf = parsed[0]
            certs.extend(parsed)

    if extra_certificates is not None:
        certs.extend(_as_certificate(list(extra_certificates)))

    if pdf_path is not None:
        certs.extend(
            _extract_pdf_signature_certificates(
                Path(pdf_path),
                getattr(signature, "field_name", None),
                password,
            )
        )

    if not certs:
        return None
    return _select_candidate(certs, leaf)


def default_trust_store() -> TrustStore:
    """Create a TrustStore honoring the configured custom CA directory."""
    try:
        from pdfsigner.config.settings import get_settings

        settings = get_settings()
        custom_dir = str(getattr(settings, "validation_custom_ca_dir", "") or "").strip()
        return TrustStore(custom_ca_dir=Path(custom_dir).expanduser() if custom_dir else None)
    except Exception:
        return TrustStore()


def trust_issuer(
    certificate: Any,
    trust_store: TrustStore | None = None,
    *,
    pdf_path: Path | str | None = None,
    password: str | None = None,
) -> x509.Certificate:
    """Validate a self-signed issuer candidate and persist it in the trust store.

    CA certificates (``BasicConstraints.ca=True``) are stored through
    :meth:`TrustStore.add_custom_ca_bytes`; self-signed end-entity
    certificates use :meth:`TrustStore.add_trusted_certificate_bytes`.
    Regardless of kind, the certificate must be self-signed with a valid
    self-signature before it can become a trust anchor.
    """
    if isinstance(certificate, TrustStore) and not isinstance(trust_store, TrustStore):
        store: TrustStore | None = certificate
        certificate = trust_store
        trust_store = store
    store = trust_store if trust_store is not None else default_trust_store()

    if isinstance(certificate, (str, Path)):
        path = Path(certificate)
        if not path.exists():
            raise FileNotFoundError(f"Certificate file not found: {path}")
        try:
            if path.stat().st_size > MAX_CERTIFICATE_BYTES:
                raise ValueError(
                    f"Certificate file exceeds maximum size of {MAX_CERTIFICATE_BYTES} bytes: "
                    f"{path}"
                )
            data = path.read_bytes()
        except ValueError:
            raise
        except OSError as exc:
            raise ValueError(f"Failed to read certificate from {path}: {exc}") from exc
        parsed = _as_certificate(data)
        if len(parsed) != 1:
            raise ValueError(f"Certificate file must contain exactly one certificate: {path}")
        cert = parsed[0]
    elif isinstance(certificate, x509.Certificate):
        cert = certificate
    elif isinstance(certificate, (bytes, bytearray)):
        raw = bytes(certificate)
        if len(raw) > MAX_CERTIFICATE_BYTES:
            raise ValueError(
                f"Certificate file exceeds maximum size of {MAX_CERTIFICATE_BYTES} bytes"
            )
        parsed = _as_certificate(raw)
        if len(parsed) != 1:
            raise ValueError("Certificate data must contain exactly one certificate")
        cert = parsed[0]
    elif any(
        hasattr(certificate, attribute)
        for attribute in ("certificate_bytes", "chain_validation_result", "signatures")
    ):
        candidate = issuer_candidate_for_signature(
            certificate, pdf_path=pdf_path, password=password
        )
        if candidate is None:
            raise ValueError("No trustable self-signed issuer certificate was found")
        cert = candidate
    else:
        parsed = _as_certificate(certificate)
        if len(parsed) != 1:
            raise ValueError("Unsupported certificate input")
        cert = parsed[0]

    if not is_self_signed_certificate(cert):
        raise ValueError(
            "Issuer certificate is not self-signed; only self-signed root or "
            "signer certificates can be trusted"
        )

    der = cert.public_bytes(serialization.Encoding.DER)
    if is_ca_certificate(cert):
        return store.add_custom_ca_bytes(der)
    return store.add_trusted_certificate_bytes(der)
