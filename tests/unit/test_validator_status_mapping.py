"""Tests for signature status classification."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.sign.ades.report import AdESFailure, AdESIndeterminate

from pdfsigner.core.validator.validation_context import (
    classify_document_timestamp_status,
    classify_signature_status,
)
from pdfsigner.core.validator.validator_types import (
    DocumentTimestampValidation,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)


class _RevocationDetails:
    def __init__(self, reason: str = "key_compromise", ca_revoked: bool = False):
        self.revocation_date = datetime(2026, 1, 1, tzinfo=UTC)
        self.revocation_reason = SimpleNamespace(native=reason)
        self.ca_revoked = ca_revoked


def make_cert(expired: bool = False, future: bool = False) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Signer")])
    now = datetime.now(UTC)
    if expired:
        not_before = now - timedelta(days=400)
        not_after = now - timedelta(days=30)
    elif future:
        not_before = now + timedelta(days=30)
        not_after = now + timedelta(days=400)
    else:
        not_before = now - timedelta(days=1)
        not_after = now + timedelta(days=365)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def make_status(**overrides: Any) -> SimpleNamespace:
    defaults: dict[str, Any] = {
        "intact": True,
        "valid": True,
        "trusted": True,
        "trust_problem_indic": None,
        "revocation_details": None,
        "docmdp_ok": True,
        "seed_value_ok": True,
        "timestamp_validity": None,
        "content_timestamp_validity": None,
        "validation_time": datetime.now(UTC),
        "signing_cert": None,
        "error_time_horizon": None,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def ts_status(valid: bool = True, intact: bool = True, trusted: bool = True) -> SimpleNamespace:
    return SimpleNamespace(valid=valid, intact=intact, trusted=trusted, timestamp=datetime.now(UTC))


class TestClassifySignatureStatus:
    def test_valid_trusted_signature(self):
        status, message = classify_signature_status(make_status())  # type: ignore[arg-type]
        assert status == SignatureStatus.VALID
        assert "trusted" in message.lower()

    def test_intact_but_untrusted_signature_is_not_valid(self):
        status, message = classify_signature_status(
            make_status(
                trusted=False,
                trust_problem_indic=AdESIndeterminate.NO_CERTIFICATE_CHAIN_FOUND,
            )  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.INTACT_UNTRUSTED
        assert "trusted" in message.lower()

    def test_untrusted_without_indic_is_intact_untrusted(self):
        status, _ = classify_signature_status(make_status(trusted=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INTACT_UNTRUSTED

    def test_revoked_wins_over_intact_untrusted(self):
        status, message = classify_signature_status(
            make_status(
                trusted=False,
                revoked=True,
                revocation_details=_RevocationDetails(),
                trust_problem_indic=AdESIndeterminate.REVOKED_NO_POE,
            )  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.REVOKED
        assert "revoked" in message.lower()

    def test_revoked_with_valid_status_fields_still_revoked(self):
        status, _ = classify_signature_status(
            make_status(revocation_details=_RevocationDetails(ca_revoked=True))  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.REVOKED

    @pytest.mark.parametrize(
        "indic",
        [AdESIndeterminate.EXPIRED, AdESFailure.NOT_YET_VALID, AdESIndeterminate.NOT_YET_VALID],
    )
    def test_expired_and_not_yet_valid_indicators(self, indic):
        status, message = classify_signature_status(
            make_status(trusted=False, trust_problem_indic=indic)  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.EXPIRED
        assert "expired" in message.lower() or "valid" in message.lower()

    def test_real_expired_certificate_detected_with_out_of_bounds_indicator(self):
        cert = make_cert(expired=True)
        status, message = classify_signature_status(
            make_status(
                trusted=False,
                trust_problem_indic=AdESIndeterminate.OUT_OF_BOUNDS_NO_POE,
                signing_cert=cert,
                validation_time=datetime.now(UTC),
            )  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.EXPIRED
        assert "expired" in message.lower()

    def test_real_not_yet_valid_certificate_detected(self):
        cert = make_cert(future=True)
        status, message = classify_signature_status(
            make_status(
                trusted=False,
                trust_problem_indic=AdESIndeterminate.CERTIFICATE_CHAIN_GENERAL_FAILURE,
                signing_cert=cert,
                validation_time=datetime.now(UTC),
            )  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.EXPIRED
        assert "not yet valid" in message.lower()

    def test_seed_value_violation_is_invalid(self):
        status, message = classify_signature_status(make_status(seed_value_ok=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INVALID
        assert "seed" in message.lower()

    def test_docmdp_violation_is_invalid(self):
        status, message = classify_signature_status(make_status(docmdp_ok=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INVALID
        assert "modification" in message.lower()

    def test_not_intact_is_invalid(self):
        status, _ = classify_signature_status(make_status(intact=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INVALID

    def test_not_valid_is_invalid(self):
        status, _ = classify_signature_status(make_status(valid=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INVALID

    def test_untrusted_timestamp_is_indeterminate(self):
        status, message = classify_signature_status(
            make_status(timestamp_validity=ts_status(trusted=False))  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.INDETERMINATE
        assert "timestamp" in message.lower()

    def test_untrusted_content_timestamp_is_indeterminate(self):
        status, message = classify_signature_status(
            make_status(content_timestamp_validity=ts_status(valid=False))  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.INDETERMINATE
        assert "timestamp" in message.lower()

    def test_trusted_timestamp_is_valid(self):
        status, _ = classify_signature_status(
            make_status(
                timestamp_validity=ts_status(),
                content_timestamp_validity=ts_status(),
            )  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.VALID


class TestClassifyDocumentTimestampStatus:
    def test_valid_trusted_timestamp(self):
        status, message = classify_document_timestamp_status(make_status())  # type: ignore[arg-type]
        assert status == SignatureStatus.VALID
        assert "timestamp" in message.lower()

    def test_untrusted_doc_timestamp(self):
        status, message = classify_document_timestamp_status(
            make_status(
                trusted=False,
                trust_problem_indic=AdESIndeterminate.NO_CERTIFICATE_CHAIN_FOUND,
            )  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.INTACT_UNTRUSTED
        assert "not trusted" in message.lower()

    def test_invalid_doc_timestamp(self):
        status, _ = classify_document_timestamp_status(make_status(valid=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INVALID

    def test_revoked_doc_timestamp(self):
        status, _ = classify_document_timestamp_status(
            make_status(revocation_details=_RevocationDetails())  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.REVOKED

    def test_expired_doc_timestamp(self):
        status, _ = classify_document_timestamp_status(
            make_status(trusted=False, trust_problem_indic=AdESIndeterminate.EXPIRED)  # type: ignore[arg-type]
        )
        assert status == SignatureStatus.EXPIRED

    def test_docmdp_failure_doc_timestamp(self):
        status, _ = classify_document_timestamp_status(make_status(docmdp_ok=False))  # type: ignore[arg-type]
        assert status == SignatureStatus.INVALID


class TestNewTypeDefaults:
    def test_signature_info_defaults(self):
        info = SignatureInfo(
            signer_name="Signer",
            signer_email=None,
            signing_time=None,
            is_timestamp_valid=False,
            certificate_issuer="CA",
            certificate_serial="01",
            certificate_valid_from=None,
            certificate_valid_to=None,
            status=SignatureStatus.VALID,
            status_message="ok",
            field_name="Sig1",
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=None,
        )
        assert info.trusted is False
        assert info.integrity_ok is False
        assert info.trust_anchor is None
        assert info.trust_problem is None
        assert info.revocation_source is None
        assert info.timestamp_trusted is False
        assert info.validation_time is None

    def test_validation_result_defaults(self):
        result = ValidationResult(
            file_path="x.pdf",  # type: ignore[arg-type]
            is_signed=False,
            signature_count=0,
            all_valid=True,
            signatures=[],
        )
        assert result.all_trusted is False
        assert result.document_timestamps == []

    def test_document_timestamp_validation_fields(self):
        now = datetime.now(UTC)
        item = DocumentTimestampValidation(
            field_name="Timestamp1",
            signing_time=now,
            valid=True,
            intact=True,
            trusted=True,
            status=SignatureStatus.VALID,
            message="ok",
            validation_time=now,
        )
        assert item.status == SignatureStatus.VALID
        assert item.validation_time == now
