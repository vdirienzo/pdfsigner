"""
validation_context.py - Offline point-in-time trust validation context builder

Builds pyHanko ValidationContexts from explicit trust roots and embedded DSS
revocation information. Network access is opt-in through ValidationPolicy.

Author: Homero Thompson del Lago del Terror
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from asn1crypto import x509 as asn1_x509
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from loguru import logger
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko.sign.validation.errors import NoDSSFoundError
from pyhanko.sign.validation.status import DocumentTimestampStatus, PdfSignatureStatus
from pyhanko_certvalidator.context import ValidationContext
from pyhanko_certvalidator.fetchers.requests_fetchers import RequestsFetcherBackend
from pyhanko_certvalidator.policy_decl import CertRevTrustPolicy, RevocationCheckingPolicy

from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.platform import trust_sources
from pdfsigner.core.validator.validator_types import SignatureStatus

__all__ = [
    "DSSParseError",
    "RevocationInfoUnavailableError",
    "ValidationPolicy",
    "build_validation_context",
    "classify_document_timestamp_status",
    "classify_signature_status",
]


@dataclass(frozen=True)
class ValidationPolicy:
    """Policy controlling trust roots and revocation handling during validation."""

    use_system_roots: bool = True
    allow_network: bool = False
    revocation_mode: Literal["soft-fail", "hard-fail", "require"] = "soft-fail"
    network_timeout: int = 10

    def __post_init__(self) -> None:
        if self.revocation_mode not in ("soft-fail", "hard-fail", "require"):
            raise ValueError(f"Invalid revocation mode: {self.revocation_mode!r}")
        if self.network_timeout <= 0:
            raise ValueError("network_timeout must be positive")


class RevocationInfoUnavailableError(RuntimeError):
    """Raised when the policy requires revocation info that cannot be obtained."""


class DSSParseError(RuntimeError):
    """Raised when an embedded /DSS entry cannot be parsed safely."""


def _to_asn1_certificate(cert: Any) -> asn1_x509.Certificate:
    if isinstance(cert, asn1_x509.Certificate):
        return cert
    if isinstance(cert, crypto_x509.Certificate):
        der = cert.public_bytes(serialization.Encoding.DER)
        return asn1_x509.Certificate.load(der)
    if isinstance(cert, (bytes, bytearray)):
        data = bytes(cert)
        if b"-----BEGIN CERTIFICATE-----" in data:
            parsed = crypto_x509.load_pem_x509_certificate(data)
            return asn1_x509.Certificate.load(parsed.public_bytes(serialization.Encoding.DER))
        return asn1_x509.Certificate.load(data)
    if hasattr(cert, "chosen") and hasattr(cert.chosen, "dump"):
        return asn1_x509.Certificate.load(cert.chosen.dump())
    raise TypeError(f"Unsupported certificate type: {type(cert).__name__}")


def _dedupe_asn1(certs: Iterable[asn1_x509.Certificate]) -> list[asn1_x509.Certificate]:
    result: list[asn1_x509.Certificate] = []
    seen: set[bytes] = set()
    for cert in certs:
        der = cert.dump()
        if der not in seen:
            seen.add(der)
            result.append(cert)
    return result


def _safe_asn1_certificates(certs: Iterable[Any]) -> list[asn1_x509.Certificate]:
    converted: list[asn1_x509.Certificate] = []
    for cert in certs:
        try:
            converted.append(_to_asn1_certificate(cert))
        except Exception as exc:
            logger.debug(f"Skipping invalid trust root during conversion: {exc}")
    return _dedupe_asn1(converted)


def _root_kwargs(
    trust_store: TrustStore | None,
    policy: ValidationPolicy,
    trust_roots: list[Any] | None,
) -> dict[str, Any]:
    """Return explicit trust roots for pyHanko, never ``trust_roots=None``.

    Passing ``None`` makes pyHanko fall back to its own OS trust discovery,
    which bypasses PDFSigner's trust store/policy and can silently trust
    roots the user disabled. Missing system or custom roots therefore yield
    an explicit empty list (fail-closed).
    """
    if trust_roots is not None:
        return {"trust_roots": _safe_asn1_certificates(trust_roots)}

    custom_certs: list[asn1_x509.Certificate] = []
    if trust_store is not None:
        try:
            custom_certs = _safe_asn1_certificates(
                trust_store.get_trust_roots(include_system=False)
            )
        except Exception as exc:
            logger.debug(f"Could not load custom trust roots: {exc}")
            try:
                custom_certs = _safe_asn1_certificates(
                    trust_store.list_custom_cas()
                )
            except Exception:
                custom_certs = []

    if not policy.use_system_roots:
        return {"trust_roots": _safe_asn1_certificates(custom_certs)}

    system_certs: list[asn1_x509.Certificate] = []
    if trust_store is not None:
        try:
            system_certs = _safe_asn1_certificates(trust_store.load_system_cas())
        except Exception as exc:
            logger.debug(f"Could not load system trust roots from store: {exc}")
            system_certs = []
    else:
        try:
            system_certs = _safe_asn1_certificates(
                trust_sources.load_platform_system_certificates()
            )
        except Exception as exc:
            logger.debug(f"Could not load native system trust roots: {exc}")
            system_certs = []

    return {"trust_roots": _dedupe_asn1([*system_certs, *custom_certs])}


def build_validation_context(
    reader: PdfFileReader,
    trust_store: TrustStore | None,
    *,
    policy: ValidationPolicy | None = None,
    moment: datetime | None = None,
    trust_roots: list[Any] | None = None,
    extra_other_certs: Iterable[bytes] = (),
    crls: Iterable[Any] | None = None,
    ocsps: Iterable[Any] | None = None,
) -> ValidationContext:
    """Build a pyHanko validation context from explicit roots and DSS data.

    Args:
        reader: PDF reader whose embedded DSS (if any) supplies certificates
            and revocation information.
        trust_store: Configured trust store providing custom/system roots.
        policy: Validation policy; defaults to offline soft-fail with system roots.
        moment: Optional timezone-aware validation time (point-in-time validation).
        trust_roots: Explicit roots overriding trust store/policy root selection.
        extra_other_certs: Optional DER-encoded certificates to add as intermediates.
        crls: Optional explicit CRLs (bytes or asn1crypto objects).
        ocsps: Optional explicit OCSP responses (bytes or asn1crypto objects).

    Raises:
        ValueError: On invalid policy/moment combinations or naive moment.
        DSSParseError: When embedded DSS data cannot be parsed.
        RevocationInfoUnavailableError: When revocation checking is mandatory
            (hard-fail/require), network fetching is disabled and effective
            revocation information is unavailable.
    """
    policy = policy or ValidationPolicy()

    if moment is not None:
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise ValueError("moment must be a timezone-aware datetime")
        if policy.allow_network:
            raise ValueError(
                "Point-in-time validation (moment) cannot be combined with "
                "network fetching (allow_network=True)"
            )

    revocation_checking_policy = RevocationCheckingPolicy.from_legacy(policy.revocation_mode)
    revinfo_policy = CertRevTrustPolicy(revocation_checking_policy)

    kwargs: dict[str, Any] = {
        "revinfo_policy": revinfo_policy,
        "allow_fetching": policy.allow_network,
    }
    if policy.allow_network:
        kwargs["fetcher_backend"] = RequestsFetcherBackend(
            per_request_timeout=policy.network_timeout
        )
    if moment is not None:
        kwargs["moment"] = moment
    kwargs.update(_root_kwargs(trust_store, policy, trust_roots))

    other_certs = [_to_asn1_certificate(cert) for cert in extra_other_certs]
    kwargs["other_certs"] = other_certs

    explicit_crls = list(crls or ())
    explicit_ocsps = list(ocsps or ())
    if explicit_crls:
        kwargs["crls"] = explicit_crls
    if explicit_ocsps:
        kwargs["ocsps"] = explicit_ocsps

    dss: DocumentSecurityStore | None = None
    root = getattr(reader, "root", None)
    has_dss = False
    if root is not None:
        try:
            has_dss = "/DSS" in root
        except Exception:
            has_dss = False
    if has_dss:
        try:
            dss = DocumentSecurityStore.read_dss(reader)
        except (NoDSSFoundError, KeyError):
            dss = None
        except Exception as exc:
            logger.warning(f"Could not parse embedded DSS: {exc}")
            raise DSSParseError(f"Could not parse embedded DSS: {exc}") from exc

    has_effective_revinfo = bool(explicit_crls or explicit_ocsps)
    if dss is not None and not has_effective_revinfo:
        try:
            dss_crls = list(getattr(dss, "crls", []) or [])
            dss_ocsps = list(getattr(dss, "ocsps", []) or [])
            has_effective_revinfo = bool(dss_crls) or bool(dss_ocsps)
        except Exception as exc:
            logger.warning(f"Could not inspect embedded DSS revocation data: {exc}")
            raise DSSParseError(f"Could not inspect embedded DSS revocation data: {exc}") from exc

    if (
        revocation_checking_policy.essential
        and not policy.allow_network
        and not has_effective_revinfo
    ):
        raise RevocationInfoUnavailableError(
            "Revocation checking is required by policy "
            f"({policy.revocation_mode}) but no revocation information is "
            "available in the document DSS and network fetching is disabled"
        )

    if dss is not None:
        try:
            return dss.as_validation_context(kwargs, include_revinfo=True)
        except ValueError as exc:
            message = str(exc).lower()
            if "revocation data is not optional" in message or (
                "revocation" in message and "allow_fetching" in message
            ):
                raise RevocationInfoUnavailableError(
                    "Revocation checking is required by policy "
                    f"({policy.revocation_mode}) but no revocation information is "
                    "available in the document DSS and network fetching is disabled"
                ) from exc
            logger.warning(f"Could not parse embedded DSS validation data: {exc}")
            raise DSSParseError(f"Could not parse embedded DSS validation data: {exc}") from exc
        except Exception as exc:
            logger.warning(f"Could not parse embedded DSS validation data: {exc}")
            raise DSSParseError(f"Could not parse embedded DSS validation data: {exc}") from exc

    try:
        return ValidationContext(**kwargs)
    except ValueError as exc:
        message = str(exc).lower()
        if "revocation data is not optional" in message or (
            "revocation" in message and "allow_fetching" in message
        ):
            raise RevocationInfoUnavailableError(
                "Revocation checking is required by policy "
                f"({policy.revocation_mode}) but no revocation information is "
                "available in the document DSS and network fetching is disabled"
            ) from exc
        raise


# ----------------------------------------------------------------------
# Status classification
# ----------------------------------------------------------------------


def _trust_problem_name(indic: Any) -> str | None:
    if indic is None:
        return None
    name = getattr(indic, "name", None)
    if isinstance(name, str):
        return name
    return str(indic)


def _timestamp_is_trusted(status: Any) -> bool:
    if status is None:
        return False
    return bool(
        getattr(status, "valid", False)
        and getattr(status, "intact", False)
        and getattr(status, "trusted", False)
    )


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _certificate_time_problem(status: Any) -> tuple[SignatureStatus, str] | None:
    cert = getattr(status, "signing_cert", None)
    if cert is None:
        return None
    not_before = getattr(cert, "not_valid_before_utc", None)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not isinstance(not_before, datetime) or not isinstance(not_after, datetime):
        not_before = getattr(cert, "not_valid_before", None)
        not_after = getattr(cert, "not_valid_after", None)
    if not isinstance(not_before, datetime) or not isinstance(not_after, datetime):
        try:
            validity = cert["tbs_certificate"]["validity"]
            not_before = validity["not_before"].native
            not_after = validity["not_after"].native
        except Exception:
            return None
    if not isinstance(not_before, datetime) or not isinstance(not_after, datetime):
        return None
    reference = getattr(status, "validation_time", None)
    if isinstance(reference, datetime):
        reference = _as_utc(reference)
    else:
        reference = datetime.now(UTC)
    try:
        if reference > _as_utc(not_after):
            return SignatureStatus.EXPIRED, "Signer certificate has expired"
        if reference < _as_utc(not_before):
            return SignatureStatus.EXPIRED, "Signer certificate is not yet valid"
    except TypeError:
        return None
    return None


def _revocation_message(details: Any) -> str:
    message = "Signer certificate has been revoked"
    revocation_date = getattr(details, "revocation_date", None)
    if isinstance(revocation_date, datetime):
        message += f" on {revocation_date.isoformat()}"
    reason = getattr(details, "revocation_reason", None)
    reason_name = getattr(reason, "name", None) or getattr(reason, "native", None)
    if isinstance(reason_name, str) and reason_name:
        message += f" ({reason_name})"
    if getattr(details, "ca_revoked", False):
        message = "Certificate chain has been revoked: " + message
    return message


def classify_signature_status(status: PdfSignatureStatus) -> tuple[SignatureStatus, str]:
    """Classify a pyHanko PDF signature status into the PDFSigner status model."""
    intact = bool(getattr(status, "intact", False))
    valid = bool(getattr(status, "valid", False))
    docmdp_ok = getattr(status, "docmdp_ok", None)
    seed_ok = getattr(status, "seed_value_ok", True)

    if not intact or not valid:
        return SignatureStatus.INVALID, "Signature is invalid or document was modified"
    if docmdp_ok is False:
        return SignatureStatus.INVALID, "Document modification policy violated"
    if not seed_ok:
        return (
            SignatureStatus.INVALID,
            "Signature field seed value constraints are not satisfied",
        )

    revocation_details = getattr(status, "revocation_details", None)
    if revocation_details is not None:
        return SignatureStatus.REVOKED, _revocation_message(revocation_details)

    trusted = bool(getattr(status, "trusted", False))
    if not trusted:
        problem = getattr(status, "trust_problem_indic", None)
        problem_name = _trust_problem_name(problem)
        if problem_name == "NOT_YET_VALID":
            return SignatureStatus.EXPIRED, "Signer certificate is not yet valid"
        if problem_name == "EXPIRED":
            return SignatureStatus.EXPIRED, "Signer certificate has expired"
        time_problem = _certificate_time_problem(status)
        if time_problem is not None:
            return time_problem
        if problem_name:
            return (
                SignatureStatus.INTACT_UNTRUSTED,
                f"Signature is intact but signer certificate is not trusted ({problem_name})",
            )
        return (
            SignatureStatus.INTACT_UNTRUSTED,
            "Signature is intact but signer certificate is not trusted",
        )

    if getattr(status, "timestamp_validity", None) is not None and not _timestamp_is_trusted(
        getattr(status, "timestamp_validity", None)
    ):
        return (
            SignatureStatus.INDETERMINATE,
            "Signature timestamp could not be validated as trusted",
        )
    if getattr(
        status, "content_timestamp_validity", None
    ) is not None and not _timestamp_is_trusted(
        getattr(status, "content_timestamp_validity", None)
    ):
        return (
            SignatureStatus.INDETERMINATE,
            "Content timestamp could not be validated as trusted",
        )

    return SignatureStatus.VALID, "Valid and trusted signature"


def classify_document_timestamp_status(
    status: DocumentTimestampStatus,
) -> tuple[SignatureStatus, str]:
    """Classify a pyHanko PDF document timestamp status."""
    intact = bool(getattr(status, "intact", False))
    valid = bool(getattr(status, "valid", False))
    docmdp_ok = getattr(status, "docmdp_ok", None)

    if not intact or not valid:
        return (
            SignatureStatus.INVALID,
            "Document timestamp is invalid or document was modified",
        )
    if docmdp_ok is False:
        return SignatureStatus.INVALID, "Document modification policy violated"

    revocation_details = getattr(status, "revocation_details", None)
    if revocation_details is not None:
        return SignatureStatus.REVOKED, _revocation_message(revocation_details)

    trusted = bool(getattr(status, "trusted", False))
    if not trusted:
        problem = getattr(status, "trust_problem_indic", None)
        problem_name = _trust_problem_name(problem)
        if problem_name == "NOT_YET_VALID":
            return SignatureStatus.EXPIRED, "Document timestamp authority is not yet valid"
        if problem_name == "EXPIRED":
            return SignatureStatus.EXPIRED, "Document timestamp authority has expired"
        time_problem = _certificate_time_problem(status)
        if time_problem is not None:
            return time_problem
        if problem_name:
            return (
                SignatureStatus.INTACT_UNTRUSTED,
                "Document timestamp is intact but timestamp authority is not trusted "
                f"({problem_name})",
            )
        return (
            SignatureStatus.INTACT_UNTRUSTED,
            "Document timestamp is intact but timestamp authority is not trusted",
        )

    return SignatureStatus.VALID, "Valid and trusted document timestamp"
