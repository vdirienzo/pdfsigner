"""Tests for issuer candidate resolution and explicit trust actions."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pdfsigner.core.certificate.chain_validator import ChainStatus, ChainValidationResult
from pdfsigner.core.certificate.trust_actions import (
    format_certificate_fingerprint,
    issuer_candidate_for_signature,
    trust_issuer,
)
from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.validator.validator_types import (
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _make_cert(
    cn: str,
    *,
    issuer: x509.Certificate | None = None,
    issuer_key=None,
    ca: bool = True,
    tamper_issuer_name: bool = False,
) -> tuple[x509.Certificate, object]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = _name(cn)
    issuer_name = issuer.subject if issuer is not None else subject
    signing_key = issuer_key if issuer is not None and issuer_key is not None else key
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if tamper_issuer_name:
        # Self-issued DN but signed with an unrelated key: self-signature fails.
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        signing_key = wrong_key
    cert = builder.sign(signing_key, hashes.SHA256())
    return cert, key


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _signature(cert: x509.Certificate, *, chain=None, status=SignatureStatus.INTACT_UNTRUSTED):
    return SignatureInfo(
        signer_name="Test Signer",
        signer_email=None,
        signing_time=None,
        is_timestamp_valid=False,
        certificate_issuer=cert.issuer.rfc4514_string(),
        certificate_serial="1",
        certificate_valid_from=None,
        certificate_valid_to=None,
        status=status,
        status_message="Untrusted",
        field_name="Signature1",
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
        certificate_bytes=_der(cert),
        chain_validation_result=chain,
        trusted=False,
        integrity_ok=True,
    )


class TestIssuerCandidate:
    def test_self_signed_certificate_is_candidate(self):
        cert, _ = _make_cert("Self Signed Root", ca=True)
        signature = _signature(cert)
        candidate = issuer_candidate_for_signature(signature)
        assert candidate is not None
        assert candidate.serial_number == cert.serial_number

    def test_self_signed_leaf_without_ca_is_candidate(self):
        cert, _ = _make_cert("Self Signed Leaf", ca=False)
        candidate = issuer_candidate_for_signature(_signature(cert))
        assert candidate is not None
        assert candidate.serial_number == cert.serial_number

    def test_chain_root_is_candidate_for_ca_issued_leaf(self):
        root, root_key = _make_cert("Root CA", ca=True)
        intermediate, intermediate_key = _make_cert(
            "Intermediate CA", issuer=root, issuer_key=root_key, ca=True
        )
        leaf, _ = _make_cert("Leaf", issuer=intermediate, issuer_key=intermediate_key, ca=False)
        chain = ChainValidationResult(
            status=ChainStatus.PARTIAL_CHAIN,
            chain=[leaf, intermediate, root],
        )
        candidate = issuer_candidate_for_signature(_signature(leaf, chain=chain))
        assert candidate is not None
        assert candidate.serial_number == root.serial_number

    def test_non_self_signed_leaf_without_root_has_no_candidate(self):
        root, root_key = _make_cert("Root CA", ca=True)
        leaf, _ = _make_cert("Leaf", issuer=root, issuer_key=root_key, ca=False)
        candidate = issuer_candidate_for_signature(_signature(leaf))
        assert candidate is None
        partial = ChainValidationResult(status=ChainStatus.PARTIAL_CHAIN, chain=[leaf])
        assert issuer_candidate_for_signature(_signature(leaf, chain=partial)) is None

    def test_validation_result_resolves_first_untrusted_candidate(self):
        root1, _ = _make_cert("Valid Root", ca=True)
        root2, _ = _make_cert("Untrusted Root", ca=True)
        valid = _signature(root1, status=SignatureStatus.VALID)
        untrusted = _signature(root2)
        result = ValidationResult(
            file_path=Path("/documents/sample.pdf"),
            is_signed=True,
            signature_count=2,
            all_valid=False,
            signatures=[valid, untrusted],
        )
        candidate = issuer_candidate_for_signature(result)
        assert candidate is not None
        assert candidate.serial_number == root2.serial_number

    def test_no_certificate_data_returns_none(self):
        sig = SimpleNamespace(
            certificate_bytes=None,
            chain_validation_result=None,
            field_name="F",
        )
        assert issuer_candidate_for_signature(sig) is None

    def test_extra_certificates_can_complete_chain(self):
        root, root_key = _make_cert("Extra Root", ca=True)
        leaf, _ = _make_cert("Extra Leaf", issuer=root, issuer_key=root_key, ca=False)
        candidate = issuer_candidate_for_signature(_signature(leaf), extra_certificates=[root])
        assert candidate is not None
        assert candidate.serial_number == root.serial_number


class TestTrustIssuer:
    def test_ca_certificate_persists_through_add_custom_ca_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        root, _ = _make_cert("Trusted CA Root", ca=True)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        calls: list[tuple[str, bytes]] = []
        original_ca = store.add_custom_ca_bytes
        original_leaf = store.add_trusted_certificate_bytes

        def record_ca(data: bytes):
            calls.append(("ca", bytes(data)))
            return original_ca(data)

        def record_leaf(data: bytes):
            calls.append(("leaf", bytes(data)))
            return original_leaf(data)

        monkeypatch.setattr(store, "add_custom_ca_bytes", record_ca)
        monkeypatch.setattr(store, "add_trusted_certificate_bytes", record_leaf)
        stored = trust_issuer(root, store)
        assert stored.serial_number == root.serial_number
        assert calls == [("ca", _der(root))]
        assert store.custom_count == 1
        assert store.is_trusted(root)
        assert (tmp_path / "cas" / f"{_fingerprint(root)}.pem").exists()

    def test_self_signed_leaf_persists_through_add_trusted_certificate_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        leaf, _ = _make_cert("Trusted Self Signed", ca=False)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        calls: list[tuple[str, bytes]] = []
        original = store.add_trusted_certificate_bytes

        def record(data: bytes):
            calls.append(("leaf", bytes(data)))
            return original(data)

        monkeypatch.setattr(store, "add_trusted_certificate_bytes", record)
        stored = trust_issuer(leaf, store)
        assert stored.serial_number == leaf.serial_number
        assert calls == [("leaf", _der(leaf))]
        assert store.is_trusted(leaf)

    def test_accepts_bytes_pem_and_signature_inputs(self, tmp_path: Path):
        root, _ = _make_cert("Bytes Root", ca=True)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        assert trust_issuer(_der(root), store).serial_number == root.serial_number
        store2 = TrustStore(custom_ca_dir=tmp_path / "cas2", system_ca_paths=[])
        sig = _signature(root)
        assert trust_issuer(sig, store2).serial_number == root.serial_number

    def test_accepts_store_first_argument_for_convenience(self, tmp_path: Path):
        root, _ = _make_cert("Swapped Args Root", ca=True)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        stored = trust_issuer(store, _der(root))
        assert stored.serial_number == root.serial_number
        assert store.is_trusted(root)

    def test_rejects_non_self_signed_leaf(self, tmp_path: Path):
        root, root_key = _make_cert("Root CA", ca=True)
        leaf, _ = _make_cert("Issued Leaf", issuer=root, issuer_key=root_key, ca=False)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        with pytest.raises(ValueError, match="self-signed"):
            trust_issuer(leaf, store)
        assert store.custom_count == 0

    def test_rejects_invalid_self_signature(self, tmp_path: Path):
        fake, _ = _make_cert("Fake Self Signed", ca=True, tamper_issuer_name=True)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        with pytest.raises(ValueError, match="self-signed"):
            trust_issuer(fake, store)
        assert store.custom_count == 0

    def test_rejects_signature_without_candidate(self, tmp_path: Path):
        root, root_key = _make_cert("Root CA", ca=True)
        leaf, _ = _make_cert("Issued Leaf", issuer=root, issuer_key=root_key, ca=False)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        with pytest.raises(ValueError, match="No trustable"):
            trust_issuer(_signature(leaf), store)
        assert store.custom_count == 0

    def test_fingerprint_format_is_uppercase_colon_separated(self):
        cert, _ = _make_cert("Fingerprint Root", ca=True)
        formatted = format_certificate_fingerprint(cert)
        parts = formatted.split(":")
        assert len(parts) == 32
        assert all(len(part) == 2 and part == part.upper() for part in parts)
        assert formatted.replace(":", "").lower() == _fingerprint(cert)


def _fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(_der(cert)).hexdigest()


class TestTrustIssuerPathSafety:
    def test_rejects_oversized_path_and_bytes(self, tmp_path: Path):
        root, _ = _make_cert("Oversized Root", ca=True)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        oversized = tmp_path / "oversized.pem"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        with pytest.raises(ValueError, match="size"):
            trust_issuer(oversized, store)
        with pytest.raises(ValueError, match="size"):
            trust_issuer(b"x" * (1024 * 1024 + 1), store)
        with pytest.raises(FileNotFoundError):
            trust_issuer(tmp_path / "missing.pem", store)
        assert store.custom_count == 0
        assert root.subject.rfc4514_string() not in store._trusted_fingerprints
