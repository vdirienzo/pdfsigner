"""Per-signature PAdES format level assessment.

Evaluates PAdES-B-B/B-T/B-LT/B-LTA evidence for an individual signature
using the /DSS /VRI entry that matches the signature /Contents hash,
complete certificate/revocation information, and document timestamps that
cover the DSS revision. Trust is deliberately not part of the format level.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from asn1crypto import keys as asn1_keys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID
from loguru import logger

from pdfsigner.core.validator.validator_types import (
    DocumentTimestampValidation,
    LTVInfo,
    PAdESLevel,
    SignatureStatus,
)

_DSS_KEY = "/DSS"
_VRI_KEY = "/VRI"


@dataclass
class _VriEntry:
    key: str
    entry: dict[str, Any]
    raw_entry: Any
    revision: int | None


@dataclass
class _DocTimestampEvidence:
    field_name: str
    revision: int | None
    valid: bool
    intact: bool
    signing_time: datetime | None
    covers_dss: bool = False


def _resolve(value: Any) -> Any:
    if value is None:
        return None
    get_object = getattr(value, "get_object", None)
    if callable(get_object):
        try:
            return get_object()
        except Exception:
            return None
    return value


def _is_dict(value: Any) -> bool:
    return isinstance(value, dict)


def _raw_get(container: Any, key: str) -> Any:
    if not _is_dict(container):
        return None
    try:
        raw_get = getattr(container, "raw_get", None)
        if callable(raw_get):
            return raw_get(key)
        return container.get(key)
    except Exception:
        return None


def _get_dss(reader: Any) -> tuple[dict[str, Any] | None, Any]:
    try:
        root = getattr(reader, "root", None)
        if root is None:
            return None, None
        raw = _raw_get(root, _DSS_KEY)
        if raw is None:
            return None, None
        dss = _resolve(raw)
        if not _is_dict(dss):
            return None, None
        return dss, raw
    except Exception as exc:
        logger.debug(f"Could not read DSS dictionary: {exc}")
        return None, None


def _array_items(container: Any, key: str) -> list[Any]:
    raw = _raw_get(container, key)
    if raw is None:
        return []
    arr = _resolve(raw)
    if arr is None or _is_dict(arr) or isinstance(arr, (str, bytes, bytearray)):
        return []
    try:
        return list(arr)
    except Exception:
        return []


def _stream_bytes(item: Any) -> bytes | None:
    if isinstance(item, (bytes, bytearray)):
        return bytes(item)
    obj = _resolve(item)
    if obj is None:
        return None
    data = getattr(obj, "data", None)
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    original = getattr(obj, "original_bytes", None)
    if isinstance(original, (bytes, bytearray)):
        return bytes(original)
    return None


def _ref_revision(reader: Any, raw: Any) -> int | None:
    ref = getattr(raw, "reference", None)
    if ref is None:
        return None
    xrefs = getattr(reader, "xrefs", None)
    if xrefs is None:
        return None
    for method_name in ("get_last_change", "get_introducing_revision"):
        method = getattr(xrefs, method_name, None)
        if not callable(method):
            continue
        try:
            rev = method(ref)
        except Exception as exc:
            logger.debug(f"Could not resolve revision for reference: {exc}")
            continue
        if isinstance(rev, int):
            return rev
    return None


def _signature_content_ids(sig: Any) -> set[str]:
    contents = getattr(sig, "pkcs7_content", None)
    if not isinstance(contents, (bytes, bytearray)):
        return set()
    data = bytes(contents)
    try:
        from pyhanko.sign.validation.dss import DocumentSecurityStore
    except Exception:
        return set()
    hex_ascii = data.hex().encode("ascii")
    candidates = [data, hex_ascii, hex_ascii.upper()]
    identifiers: set[str] = set()
    for candidate in candidates:
        try:
            identifier = DocumentSecurityStore.sig_content_identifier(candidate)
        except Exception as exc:
            logger.debug(f"Could not derive VRI identifier: {exc}")
            continue
        identifiers.add(str(identifier).lstrip("/").upper())
    if not identifiers:
        # Direct fallback matches pyHanko's VRI key derivation when importing
        # the helper above fails for any reason.
        identifiers.add(hashlib.sha1(data).hexdigest().upper())  # noqa: S324
    return identifiers


def _find_vri_entry(
    reader: Any,
    dss: dict[str, Any] | None,
    dss_raw: Any,
    sig: Any,
) -> _VriEntry | None:
    if dss is None:
        return None
    identifiers = _signature_content_ids(sig)
    if not identifiers:
        return None
    raw_vri = _raw_get(dss, _VRI_KEY)
    vri = _resolve(raw_vri)
    if not _is_dict(vri):
        return None
    for key in list(vri.keys()):
        normalized = str(key).lstrip("/").upper()
        if normalized not in identifiers:
            continue
        raw_entry = _raw_get(vri, str(key))
        entry = _resolve(raw_entry)
        revision = _ref_revision(reader, raw_entry)
        if revision is None:
            revision = _ref_revision(reader, raw_vri)
        if revision is None:
            revision = _ref_revision(reader, dss_raw)
        return _VriEntry(
            key=str(key),
            entry=entry if _is_dict(entry) else {},
            raw_entry=raw_entry,
            revision=revision,
        )
    return None


def _signature_status_integrity_ok(status: Any) -> tuple[bool, str | None]:
    if status is None:
        return False, "signature validation status is unavailable"
    if isinstance(status, SignatureStatus):
        if status in (SignatureStatus.INVALID, SignatureStatus.UNKNOWN):
            return False, f"signature status is {status.value}"
        return True, None
    intact = getattr(status, "intact", None)
    valid = getattr(status, "valid", None)
    if intact is False or valid is False:
        return False, "signature is invalid or tampered"
    docmdp_ok = getattr(status, "docmdp_ok", None)
    if docmdp_ok is False:
        return False, "document modification policy violated"
    seed_ok = getattr(status, "seed_value_ok", None)
    if seed_ok is False:
        return False, "signature field seed value constraints are not satisfied"
    return True, None


def _infer_timestamp_from_signature(reader: Any, sig: Any) -> tuple[bool, str | None]:
    if reader is None or sig is None:
        return False, "No valid signature timestamp found (B-T evidence missing)"
    try:
        if getattr(sig, "attached_timestamp_data", None) is None:
            return False, "No valid signature timestamp found (B-T evidence missing)"
    except Exception:
        return False, "No valid signature timestamp found (B-T evidence missing)"
    try:
        from pyhanko.sign.validation import validate_pdf_signature

        from pdfsigner.core.validator.validation_context import (
            ValidationPolicy,
            build_validation_context,
        )

        policy = ValidationPolicy(use_system_roots=False, allow_network=False)
        context = build_validation_context(reader, None, policy=policy)
        status = validate_pdf_signature(
            embedded_sig=sig,
            signer_validation_context=context,
            ts_validation_context=context,
            skip_diff=True,
        )
        timestamp_validity = getattr(status, "timestamp_validity", None)
        if timestamp_validity is not None and (
            getattr(timestamp_validity, "valid", False) is True
            and getattr(timestamp_validity, "intact", False) is True
        ):
            return True, None
    except Exception as exc:
        logger.debug(f"Could not independently validate signature timestamp: {exc}")
    return False, "Signature timestamp is invalid or tampered"


def _signature_timestamp_ok(
    status: Any, reader: Any = None, sig: Any = None
) -> tuple[bool, str | None]:
    if status is None or isinstance(status, SignatureStatus):
        return _infer_timestamp_from_signature(reader, sig)
    timestamp_validity = getattr(status, "timestamp_validity", None)
    if timestamp_validity is None:
        return False, "No signature timestamp found (B-T evidence missing)"
    if isinstance(timestamp_validity, bool):
        if timestamp_validity:
            return True, None
        return False, "Signature timestamp is invalid or tampered"
    valid = getattr(timestamp_validity, "valid", None)
    intact = getattr(timestamp_validity, "intact", None)
    if valid is True and intact is True:
        return True, None
    return False, "Signature timestamp is invalid or tampered"


def _cert_der(cert: Any) -> bytes | None:
    if cert is None:
        return None
    if isinstance(cert, (bytes, bytearray)):
        return bytes(cert)
    try:
        if hasattr(cert, "public_bytes"):
            return cert.public_bytes(Encoding.DER)
        if hasattr(cert, "dump"):
            return cert.dump()
    except Exception:
        return None
    return None


def _load_cert(data: bytes | None) -> x509.Certificate | None:
    if not data:
        return None
    try:
        return x509.load_der_x509_certificate(data)
    except Exception:
        return None


def _collect_certs_from_array(container: Any, key: str) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    seen: set[bytes] = set()
    for item in _array_items(container, key):
        cert = _load_cert(_stream_bytes(item))
        if cert is None:
            continue
        der = cert.public_bytes(Encoding.DER)
        if der not in seen:
            seen.add(der)
            certs.append(cert)
    return certs


def _load_crls(container: Any, key: str) -> list[x509.CertificateRevocationList]:
    crls: list[x509.CertificateRevocationList] = []
    for item in _array_items(container, key):
        data = _stream_bytes(item)
        if not data:
            continue
        try:
            crls.append(x509.load_der_x509_crl(data))
        except Exception as exc:
            logger.debug(f"Could not parse CRL stream: {exc}")
            continue
    return crls


def _load_ocsps(container: Any, key: str) -> list[ocsp.OCSPResponse]:
    responses: list[ocsp.OCSPResponse] = []
    for item in _array_items(container, key):
        data = _stream_bytes(item)
        if not data:
            continue
        try:
            response = ocsp.load_der_ocsp_response(data)
        except Exception as exc:
            logger.debug(f"Could not parse OCSP response stream: {exc}")
            continue
        try:
            if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
                continue
        except Exception as exc:
            logger.debug(f"Could not inspect OCSP response status: {exc}")
            continue
        responses.append(response)
    return responses


def _cert_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    if cert.issuer != issuer.subject:
        return False
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:
        # Any verification failure (bad signature, key/algorithm mismatch,
        # malformed extensions, ...) must fail closed.
        return False


def _build_cert_chain(
    signer_cert: x509.Certificate | None,
    pool: list[x509.Certificate],
) -> tuple[list[x509.Certificate], bool, str | None]:
    if signer_cert is None:
        return [], False, "signer certificate is unavailable"
    chain = [signer_cert]
    seen = {signer_cert.public_bytes(Encoding.DER)}
    current = signer_cert
    while current.subject != current.issuer:
        candidates = []
        for candidate in pool:
            der = candidate.public_bytes(Encoding.DER)
            if der in seen or candidate.subject != current.issuer:
                continue
            candidates.append(candidate)
        if not candidates:
            subject = current.subject.rfc4514_string()
            return chain, False, f"issuer certificate not found for {subject}"
        issuer = next((c for c in candidates if _cert_issued_by(current, c)), None)
        if issuer is None:
            subject = current.subject.rfc4514_string()
            return chain, False, f"issuer certificate could not be verified for {subject}"
        chain.append(issuer)
        seen.add(issuer.public_bytes(Encoding.DER))
        current = issuer
    return chain, True, None


def _verify_signature_bytes(
    public_key: Any,
    signature: bytes,
    data: bytes,
    hash_algorithm: Any,
) -> bool:
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, data, padding.PKCS1v15(), hash_algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(hash_algorithm))
        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(signature, data, hash_algorithm)
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(signature, data)
        else:
            return False
        return True
    except Exception:
        return False


def _hash_bytes(data: bytes, hash_algorithm: Any) -> bytes | None:
    try:
        digest = hashes.Hash(hash_algorithm)
        digest.update(data)
        return digest.finalize()
    except Exception:
        return None


def _public_key_digest(cert: x509.Certificate, hash_algorithm: Any) -> bytes | None:
    """Compute the RFC 6960 CertID/responder hash over the public key bit string."""
    try:
        spki_der = cert.public_key().public_bytes(
            Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        spki = asn1_keys.PublicKeyInfo.load(spki_der)
        bit_string = spki["public_key"]
        parsed = getattr(bit_string, "parsed", None)
        if parsed is not None and hasattr(parsed, "dump"):
            raw_key = parsed.dump()
        elif isinstance(parsed, (bytes, bytearray)):
            raw_key = bytes(parsed)
        else:
            contents = bytes(getattr(bit_string, "contents", b""))
            raw_key = contents[1:] if contents else b""
        return _hash_bytes(raw_key, hash_algorithm)
    except Exception as exc:
        logger.debug(f"Could not hash certificate public key for OCSP: {exc}")
        return None


def _ocsp_hash_algorithm_supported(algorithm: Any) -> bool:
    return isinstance(
        algorithm,
        (
            hashes.SHA1,
            hashes.SHA224,
            hashes.SHA256,
            hashes.SHA384,
            hashes.SHA512,
        ),
    )


def _ocsp_certid_matches(
    response: ocsp.OCSPResponse,
    cert: x509.Certificate,
    issuer: x509.Certificate,
) -> bool:
    try:
        if response.serial_number != cert.serial_number:
            return False
        algorithm = response.hash_algorithm
        if not _ocsp_hash_algorithm_supported(algorithm):
            return False
        expected_name_hash = _hash_bytes(issuer.subject.public_bytes(), algorithm)
        expected_key_hash = _public_key_digest(issuer, algorithm)
        if expected_name_hash is None or expected_key_hash is None:
            return False
        return (
            response.issuer_name_hash == expected_name_hash
            and response.issuer_key_hash == expected_key_hash
        )
    except Exception:
        return False


def _ocsp_response_signature_valid(
    response: ocsp.OCSPResponse,
    certificate: x509.Certificate,
) -> bool:
    try:
        return _verify_signature_bytes(
            certificate.public_key(),
            response.signature,
            response.tbs_response_bytes,
            response.signature_hash_algorithm,
        )
    except Exception:
        return False


def _ocsp_responder_id_matches(
    response: ocsp.OCSPResponse,
    certificate: x509.Certificate,
) -> bool:
    try:
        responder_name = response.responder_name
        if responder_name is not None:
            return bool(responder_name == certificate.subject)
        responder_key_hash = response.responder_key_hash
        if responder_key_hash is not None:
            expected = _public_key_digest(
                certificate,
                hashes.SHA1(),  # noqa: S303 - RFC 6960 ResponderID key hash
            )
            return expected is not None and responder_key_hash == expected
    except Exception:
        return False
    return False


def _has_ocsp_signing_eku(cert: x509.Certificate) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        return ExtendedKeyUsageOID.OCSP_SIGNING in eku
    except Exception:
        return False


def _ocsp_covers_cert(
    response: ocsp.OCSPResponse,
    cert: x509.Certificate,
    issuer: x509.Certificate | None,
    pool: list[x509.Certificate],
) -> bool:
    if issuer is None:
        return False
    try:
        if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            return False
    except Exception:
        return False
    if not _ocsp_certid_matches(response, cert, issuer):
        return False

    # Direct response from the certificate issuer.
    if _ocsp_responder_id_matches(response, issuer) and _ocsp_response_signature_valid(
        response, issuer
    ):
        return True

    # Delegated OCSP responder: certificate issued by the CA, explicitly
    # authorized for OCSP signing via id-kp-OCSPSigning, and matching the
    # response's responder ID.
    candidates: list[x509.Certificate] = []
    try:
        candidates.extend(list(response.certificates or ()))
    except Exception as exc:
        logger.debug(f"Could not read OCSP responder certificates: {exc}")
    candidates.extend(pool)
    issuer_der = issuer.public_bytes(Encoding.DER)
    seen: set[bytes] = set()
    for candidate in candidates:
        candidate_der = candidate.public_bytes(Encoding.DER)
        if candidate_der in seen or candidate_der == issuer_der:
            continue
        seen.add(candidate_der)
        if not _ocsp_responder_id_matches(response, candidate):
            continue
        if not _has_ocsp_signing_eku(candidate):
            continue
        if not _cert_issued_by(candidate, issuer):
            continue
        if _ocsp_response_signature_valid(response, candidate):
            return True
    return False


def _crl_covers_cert(
    crl: x509.CertificateRevocationList,
    issuer: x509.Certificate | None,
) -> bool:
    if issuer is None:
        return False
    try:
        if crl.issuer != issuer.subject:
            return False
        public_key = issuer.public_key()
        if not isinstance(
            public_key,
            (
                rsa.RSAPublicKey,
                ec.EllipticCurvePublicKey,
                dsa.DSAPublicKey,
                ed25519.Ed25519PublicKey,
                ed448.Ed448PublicKey,
            ),
        ):
            return False
        return bool(crl.is_signature_valid(public_key))
    except Exception:
        return False


def _assess_complete_revinfo(
    sig: Any,
    vri_entry: _VriEntry | None,
    dss: dict[str, Any] | None,
    reasons: list[str],
) -> bool:
    if vri_entry is None:
        reasons.append(
            "No VRI entry for this signature: complete signature-specific "
            "revocation evidence cannot be established"
        )
        return False
    signer_cert = _load_cert(_cert_der(getattr(sig, "signer_cert", None)))
    vri_certs = _collect_certs_from_array(vri_entry.entry, "/Cert") if vri_entry else []
    dss_certs = _collect_certs_from_array(dss, "/Certs") if dss is not None else []

    # Chain issuers must be available in the long-term validation evidence
    # (DSS / VRI), not only in the signature CMS container.
    pool: list[x509.Certificate] = []
    seen_certs: set[bytes] = set()
    for cert in [*vri_certs, *dss_certs]:
        der = cert.public_bytes(Encoding.DER)
        if der not in seen_certs:
            seen_certs.add(der)
            pool.append(cert)

    chain, chain_complete, chain_problem = _build_cert_chain(signer_cert, pool)
    if not chain_complete:
        reasons.append(
            "Incomplete certificate chain in DSS/VRI: "
            + (chain_problem or "issuer certificate missing")
        )
        return False

    crls = _load_crls(vri_entry.entry, "/CRL") + _load_crls(vri_entry.entry, "/CRLs")
    ocsps = _load_ocsps(vri_entry.entry, "/OCSP") + _load_ocsps(vri_entry.entry, "/OCSPs")

    if not crls and not ocsps:
        reasons.append(
            "Incomplete revocation information: no valid CRL or OCSP response "
            "available for this signature"
        )
        return False

    if len(chain) == 1:
        required = [chain[0]]
    else:
        required = chain[:-1]

    missing: list[str] = []
    for index, cert in enumerate(required):
        issuer = chain[index + 1] if index + 1 < len(chain) else cert
        covered = False
        for crl in crls:
            if _crl_covers_cert(crl, issuer):
                covered = True
                break
        if not covered:
            for response in ocsps:
                if _ocsp_covers_cert(response, cert, issuer, pool):
                    covered = True
                    break
        if not covered:
            label = cert.subject.rfc4514_string()
            missing.append(label)

    if missing:
        reasons.append(
            "Incomplete revocation information: no valid CRL or OCSP response "
            "covers certificate(s): " + ", ".join(missing)
        )
        return False
    return True


def _record_field_name(record: Any) -> str:
    return str(getattr(record, "field_name", "") or "")


def _timestamp_from_record(record: Any) -> datetime | None:
    if record is None:
        return None
    for attr in ("signing_time", "timestamp"):
        value = getattr(record, attr, None)
        if isinstance(value, datetime):
            return value
    return None


def _extract_embedded_timestamp_validity(
    reader: Any,
    embedded_ts: Any,
    record: Any,
) -> tuple[bool, bool]:
    if record is not None:
        valid = bool(getattr(record, "valid", False))
        intact = bool(getattr(record, "intact", False))
        return valid, intact
    try:
        from pyhanko.sign.validation import validate_pdf_timestamp

        from pdfsigner.core.validator.validation_context import (
            ValidationPolicy,
            build_validation_context,
        )

        policy = ValidationPolicy(use_system_roots=False, allow_network=False)
        context = build_validation_context(reader, None, policy=policy)
        status = validate_pdf_timestamp(embedded_sig=embedded_ts, validation_context=context)
        return bool(getattr(status, "valid", False)), bool(getattr(status, "intact", False))
    except Exception as exc:
        logger.debug(f"Could not validate document timestamp independently: {exc}")
        return False, False


def _collect_doc_timestamps(
    reader: Any,
    sig: Any,
    doc_timestamps: list[DocumentTimestampValidation] | None,
    reasons: list[str],
) -> list[_DocTimestampEvidence]:
    try:
        embedded_list = list(getattr(reader, "embedded_timestamp_signatures", ()) or ())
    except Exception:
        embedded_list = []
    records = list(doc_timestamps) if doc_timestamps is not None else []
    records_by_name = {_record_field_name(r): r for r in records if _record_field_name(r)}
    _ = sig
    evidence: list[_DocTimestampEvidence] = []
    for index, embedded_ts in enumerate(embedded_list):
        field_name = str(getattr(embedded_ts, "field_name", "") or "")
        record = records_by_name.get(field_name)
        if record is None and len(records) == len(embedded_list):
            record = records[index]
        valid, intact = _extract_embedded_timestamp_validity(reader, embedded_ts, record)
        revision = getattr(embedded_ts, "signed_revision", None)
        if not isinstance(revision, int):
            revision = None
        signing_time = _timestamp_from_record(record)
        if signing_time is None:
            candidate = getattr(embedded_ts, "self_reported_timestamp", None)
            if isinstance(candidate, datetime):
                signing_time = candidate
        evidence.append(
            _DocTimestampEvidence(
                field_name=field_name or f"DocTimeStamp-{index + 1}",
                revision=revision,
                valid=valid,
                intact=intact,
                signing_time=signing_time,
            )
        )
    if embedded_list and not evidence:
        reasons.append("No document timestamp validation information available")
    return evidence


def _archive_timestamp_infos(
    evidence: list[_DocTimestampEvidence],
    embedded_list: list[Any],
) -> list[Any]:
    try:
        from pdfsigner.core.signer.archive_ts_manager import ArchiveTimestampInfo
    except Exception:
        return []
    infos: list[Any] = []
    for index, item in enumerate(evidence):
        timestamp = item.signing_time
        if timestamp is None and index < len(embedded_list):
            candidate = getattr(embedded_list[index], "self_reported_timestamp", None)
            if isinstance(candidate, datetime):
                timestamp = candidate
        if timestamp is None:
            continue
        embedded = embedded_list[index] if index < len(embedded_list) else None
        algorithm = getattr(embedded, "md_algorithm", None)
        if not isinstance(algorithm, str) or not algorithm:
            algorithm = "unknown"
        infos.append(
            ArchiveTimestampInfo(
                timestamp=timestamp,
                tsa_url=None,
                hash_algorithm=algorithm,
                covers_dss=bool(item.covers_dss),
            )
        )
    return infos


def _assess_archive_timestamps(
    sig: Any,
    evidence: list[_DocTimestampEvidence],
    dss_present: bool,
    dss_revision: int | None,
    reasons: list[str],
) -> tuple[bool, bool]:
    sig_revision = getattr(sig, "signed_revision", None)
    if not isinstance(sig_revision, int):
        sig_revision = None
    if not evidence:
        if dss_present:
            reasons.append(
                "No document timestamp found after the signature (B-LTA evidence missing)"
            )
        return False, False

    any_posterior = False
    any_invalid = False
    any_posterior_valid = False
    any_covers_dss = False
    for item in evidence:
        item.covers_dss = False
        if item.revision is None or sig_revision is None:
            if sig_revision is None:
                reasons.append(
                    f"Document timestamp {item.field_name} revision cannot be established"
                )
            continue
        if item.revision < sig_revision:
            continue
        any_posterior = True
        if not (item.valid and item.intact):
            any_invalid = True
            continue
        any_posterior_valid = True
        if dss_present:
            if dss_revision is None:
                reasons.append(
                    f"Document timestamp {item.field_name} cannot be checked against DSS revision"
                )
            elif item.revision >= dss_revision:
                item.covers_dss = True
                any_covers_dss = True
            else:
                reasons.append(
                    f"Document timestamp {item.field_name} does not cover the DSS revision "
                    f"({item.revision} < {dss_revision})"
                )

    if not any_posterior:
        reasons.append("Document timestamp predates the signature (B-LTA not achieved)")
        return False, False
    if any_invalid:
        reasons.append("Document timestamp is invalid or tampered")
    if not dss_present and any_posterior_valid:
        reasons.append("No DSS dictionary present: document timestamp cannot cover a DSS revision")
    if not any_posterior_valid:
        return False, False
    if dss_present and not any_covers_dss:
        if not any("does not cover the DSS revision" in r for r in reasons):
            reasons.append("Document timestamp does not cover the DSS revision")
    if any_covers_dss:
        reasons.append("Valid document timestamp covers the DSS revision")
    return any_posterior_valid, any_covers_dss


def _level_summary_reason(level: PAdESLevel, has_timestamp: bool, revinfo: bool) -> str:
    if level == PAdESLevel.B_LTA:
        return "PAdES B-LTA: valid archive timestamp covers the DSS revision"
    if level == PAdESLevel.B_LT:
        return "PAdES B-LT: VRI entry and complete revocation information present"
    if level == PAdESLevel.B_T:
        return "PAdES B-T: valid and intact signature timestamp"
    if level == PAdESLevel.B_B:
        if has_timestamp and not revinfo:
            return "PAdES B-B: basic signature without complete long-term validation evidence"
        return "PAdES B-B: basic signature"
    return "PAdES level unknown"


def _ensure_reader_authenticated(reader: Any, password: str | None) -> None:
    """Authenticate an encrypted reader when a password is available."""
    if password is None or reader is None:
        return
    handler = getattr(reader, "security_handler", None)
    is_authenticated = getattr(handler, "is_authenticated", None)
    if callable(is_authenticated):
        try:
            if is_authenticated():
                return
        except Exception as exc:
            logger.debug(f"Could not inspect reader authentication state: {exc}")
    try:
        from pdfsigner.core.pdf_security import authenticate_reader

        authenticate_reader(reader, password)
    except Exception as exc:
        logger.debug(f"Could not authenticate reader for PAdES assessment: {exc}")


def assess_pades_level(
    pdf_path: Path | str,
    reader: Any,
    sig: Any,
    *,
    status: Any,
    doc_timestamps: list[DocumentTimestampValidation] | None = None,
    password: str | None = None,
) -> LTVInfo:
    """Assess the PAdES format level of one signature using DSS/VRI evidence.

    The signature is assessed independently of trust: an intact but untrusted
    signature with valid B-T/B-LT/B-LTA evidence is still reported with that
    format level. Invalid/tampered signatures always return UNKNOWN.
    """
    _ensure_reader_authenticated(reader, password)
    _ = pdf_path
    reasons: list[str] = []
    info = LTVInfo()

    try:
        dss, dss_raw = _get_dss(reader)
    except Exception as exc:
        dss, dss_raw = None, None
        reasons.append(f"Could not read DSS dictionary: {exc}")

    info.has_dss = dss is not None
    if dss is not None:
        info.has_ocsp_in_dss = bool(_array_items(dss, "/OCSPs"))
        info.has_crl_in_dss = bool(_array_items(dss, "/CRLs"))

    ok, problem = _signature_status_integrity_ok(status)
    if not ok:
        info.pades_level = PAdESLevel.UNKNOWN
        info.reasons = [f"PAdES level unknown: {problem}"] + reasons
        return info

    timestamp_ok, timestamp_problem = _signature_timestamp_ok(status, reader, sig)
    if timestamp_ok:
        reasons.append("Valid and intact signature timestamp found")
    elif timestamp_problem:
        reasons.append(timestamp_problem)

    vri_entry = _find_vri_entry(reader, dss, dss_raw, sig)
    info.has_vri_for_signature = vri_entry is not None
    if vri_entry is None:
        reasons.append("No VRI entry matches this signature /Contents hash")
    else:
        reasons.append(f"VRI entry {vri_entry.key} matches this signature /Contents hash")

    complete_revinfo = _assess_complete_revinfo(sig, vri_entry, dss, reasons)
    info.has_complete_revinfo = complete_revinfo
    if complete_revinfo:
        reasons.append(
            "Complete certificate chain and revocation information found for this signature"
        )

    try:
        embedded_ts_list = list(getattr(reader, "embedded_timestamp_signatures", ()) or ())
    except Exception:
        embedded_ts_list = []
    ts_evidence = _collect_doc_timestamps(reader, sig, doc_timestamps, reasons)
    dss_revision = vri_entry.revision if vri_entry is not None else None
    if dss_revision is None and dss_raw is not None:
        dss_revision = _ref_revision(reader, dss_raw)
    archive_valid, archive_covers = _assess_archive_timestamps(
        sig,
        ts_evidence,
        dss_present=dss is not None,
        dss_revision=dss_revision,
        reasons=reasons,
    )
    info.archive_timestamp_valid = archive_valid
    info.archive_timestamp_covers_dss = archive_covers
    info.has_archive_timestamp = archive_valid
    info.archive_timestamps = _archive_timestamp_infos(ts_evidence, embedded_ts_list)

    if timestamp_ok:
        level = PAdESLevel.B_T
    else:
        level = PAdESLevel.B_B
    blt_evidence = timestamp_ok and vri_entry is not None and complete_revinfo
    if blt_evidence:
        level = PAdESLevel.B_LT
        if archive_valid and archive_covers:
            level = PAdESLevel.B_LTA

    info.pades_level = level
    reasons.insert(0, _level_summary_reason(level, timestamp_ok, complete_revinfo))
    info.reasons = reasons
    logger.debug(f"Assessed PAdES level: {info.pades_level.value}")
    return info
