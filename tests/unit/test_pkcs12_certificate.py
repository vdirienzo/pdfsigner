"""Tests for PKCS#12 certificate inspection and signer creation."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.sign.signers import SimpleSigner

from pdfsigner.core.certificate import pkcs12_certificate as pkcs12_module
from pdfsigner.core.certificate.pkcs12_certificate import (
    MAX_PKCS12_BYTES,
    Pkcs12CertificateInfo,
    create_pkcs12_signer,
    inspect_pkcs12,
)
from pdfsigner.core.token.nss_handler import CertificateInfo
from pdfsigner.exceptions import (
    CertificateError,
    CertificateExpiredError,
    CertificateLoadError,
    CertificateNotYetValidError,
    CertificatePasswordError,
)
from tests.fixtures.test_certificates import (
    DEFAULT_P12_PASSWORD,
    UTF8_P12_PASSWORD,
    create_certificate_chain,
    create_pkcs12_file,
    create_rsa_key,
    create_x509_certificate,
)

EXPECTED_DAYS_TOLERANCE = 2


def _create_self_signed_p12(
    tmp_path,
    *,
    filename: str = "signer.p12",
    password: str = DEFAULT_P12_PASSWORD,
    common_name: str = "Test Signer",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    key_usage: str = "signing",
    key=None,
):
    key = key or create_rsa_key()
    now = datetime.now(UTC)
    cert = create_x509_certificate(
        key,
        common_name=common_name,
        not_before=not_before if not_before is not None else now - timedelta(days=1),
        not_after=not_after if not_after is not None else now + timedelta(days=365),
        key_usage=key_usage,
    )
    path = tmp_path / filename
    create_pkcs12_file(path, key, cert, password=password)
    return path, key, cert


class TestExceptions:
    """Exception hierarchy and messages for PKCS#12 loading."""

    def test_new_exceptions_inherit_certificate_error(self):
        assert issubclass(CertificatePasswordError, CertificateError)
        assert issubclass(CertificateLoadError, CertificateError)
        assert issubclass(CertificateNotYetValidError, CertificateError)

    def test_default_messages_are_actionable(self):
        assert "password" in str(CertificatePasswordError()).lower()
        assert "certificate" in str(CertificateLoadError()).lower()
        assert "not yet valid" in str(CertificateNotYetValidError()).lower()


class TestInspectPkcs12Metadata:
    """Metadata extraction and credential handling."""

    def test_inspect_self_signed_returns_complete_metadata(self, tmp_path):
        path, _, cert = _create_self_signed_p12(tmp_path, common_name="Metadata Signer")

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert isinstance(result, Pkcs12CertificateInfo)
        assert isinstance(result.info, CertificateInfo)
        assert result.info.label == "Metadata Signer"
        assert result.info.subject == cert.subject.rfc4514_string()
        assert result.info.issuer == cert.issuer.rfc4514_string()
        assert result.info.serial_number == format(cert.serial_number, "x")
        assert result.info.not_before == cert.not_valid_before_utc.isoformat()
        assert result.info.not_after == cert.not_valid_after_utc.isoformat()
        assert result.info.can_sign is True
        assert result.info.pkcs11_id == b""
        assert result.fingerprint_sha256 == cert.fingerprint(hashes.SHA256()).hex()
        assert len(result.fingerprint_sha256) == 64
        assert result.days_until_expiry == pytest.approx(365, abs=EXPECTED_DAYS_TOLERANCE)
        assert result.is_expiring_soon is False
        assert result.chain_length == 1
        assert result.has_chain is False

    def test_inspect_result_is_frozen(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path)
        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        with pytest.raises(FrozenInstanceError):
            result.days_until_expiry = 1  # type: ignore[misc]

    def test_inspect_label_falls_back_to_filename_without_cn(self, tmp_path):
        key = create_rsa_key()
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN Org")])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        path = tmp_path / "fallback_label.p12"
        create_pkcs12_file(path, key, cert)

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.label == "fallback_label.p12"

    def test_expiring_soon_flag(self, tmp_path):
        now = datetime.now(UTC)
        path, _, _ = _create_self_signed_p12(
            tmp_path,
            filename="expiring.p12",
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=10),
        )

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.is_expiring_soon is True
        assert 8 <= result.days_until_expiry <= 10

    def test_utf8_password(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path, password=UTF8_P12_PASSWORD)

        result = inspect_pkcs12(path, UTF8_P12_PASSWORD)

        assert result.info.can_sign is True
        assert result.info.pkcs11_id == b""

    def test_unencrypted_bundle_with_empty_password(self, tmp_path):
        key = create_rsa_key()
        cert = create_x509_certificate(key)
        path = tmp_path / "unencrypted.p12"
        create_pkcs12_file(path, key, cert, password="", encrypted=False)

        result = inspect_pkcs12(path, "")

        assert result.info.pkcs11_id == b""

    def test_empty_password_retries_none_fallback(self, tmp_path, monkeypatch):
        key = create_rsa_key()
        cert = create_x509_certificate(key)
        path = tmp_path / "empty_password.p12"
        create_pkcs12_file(path, key, cert, password="", encrypted=False)
        real_loader = pkcs12_module.load_key_and_certificates
        calls: list[bytes | None] = []

        def fake_loader(data, passphrase):
            calls.append(passphrase)
            if passphrase == b"":
                raise ValueError("empty password does not unlock this bundle")
            return real_loader(data, passphrase)

        monkeypatch.setattr(pkcs12_module, "load_key_and_certificates", fake_loader)

        result = inspect_pkcs12(path, "")

        assert calls == [b"", None]
        assert result.info.can_sign is True


class TestInspectPkcs12Errors:
    """Malformed, password, content and policy errors."""

    def test_wrong_password_raises_password_error(self, tmp_path):
        path, _, _ = _create_self_signed_p12(
            tmp_path,
            password="correct-password",  # noqa: S106
        )

        with pytest.raises(CertificatePasswordError) as exc_info:
            inspect_pkcs12(path, "wrong-password")

        assert not isinstance(exc_info.value, CertificateLoadError)
        assert "wrong-password" not in str(exc_info.value)

    def test_utf8_wrong_password_raises_password_error(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path, password=UTF8_P12_PASSWORD)

        with pytest.raises(CertificatePasswordError):
            inspect_pkcs12(path, UTF8_P12_PASSWORD + "-wrong")

    def test_malformed_data_raises_load_error(self, tmp_path):
        path = tmp_path / "malformed.p12"
        path.write_bytes(b"this is not a PKCS#12 file")

        with pytest.raises(CertificateLoadError):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_empty_file_raises_load_error(self, tmp_path):
        path = tmp_path / "empty.p12"
        path.write_bytes(b"")

        with pytest.raises(CertificateLoadError):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_truncated_bundle_raises_load_error(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path)
        truncated = tmp_path / "truncated.p12"
        truncated.write_bytes(path.read_bytes()[:32])

        with pytest.raises(CertificateLoadError):
            inspect_pkcs12(truncated, DEFAULT_P12_PASSWORD)

    def test_missing_file_raises_load_error(self, tmp_path):
        with pytest.raises(CertificateLoadError):
            inspect_pkcs12(tmp_path / "missing.p12", DEFAULT_P12_PASSWORD)

    def test_oversized_file_rejected(self, tmp_path):
        path = tmp_path / "oversized.p12"
        with path.open("wb") as handle:
            handle.seek(MAX_PKCS12_BYTES)
            handle.write(b"xx")

        with pytest.raises(CertificateLoadError, match="maximum"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_missing_key_and_cert_raise_load_error(self, tmp_path, monkeypatch):
        path, _, _ = _create_self_signed_p12(tmp_path)
        monkeypatch.setattr(
            pkcs12_module,
            "load_key_and_certificates",
            lambda data, passphrase: (None, None, []),
        )

        with pytest.raises(CertificateLoadError, match="private key or certificate"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_missing_private_key_raises_load_error(self, tmp_path, monkeypatch):
        path, _, cert = _create_self_signed_p12(tmp_path)
        monkeypatch.setattr(
            pkcs12_module,
            "load_key_and_certificates",
            lambda data, passphrase: (None, cert, []),
        )

        with pytest.raises(CertificateLoadError, match="private key"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_missing_certificate_raises_load_error(self, tmp_path, monkeypatch):
        path, key, _ = _create_self_signed_p12(tmp_path)
        monkeypatch.setattr(
            pkcs12_module,
            "load_key_and_certificates",
            lambda data, passphrase: (key, None, []),
        )

        with pytest.raises(CertificateLoadError, match="certificate"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_unsupported_algorithm_raises_load_error(self, tmp_path, monkeypatch):
        path, _, _ = _create_self_signed_p12(tmp_path)

        def fake_loader(data, passphrase):
            raise UnsupportedAlgorithm("unsupported cipher")

        monkeypatch.setattr(pkcs12_module, "load_key_and_certificates", fake_loader)

        with pytest.raises(CertificateLoadError, match="algorithm"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_mismatched_key_and_certificate_raises_load_error(self, tmp_path, monkeypatch):
        path, _, cert = _create_self_signed_p12(tmp_path)
        other_key = create_rsa_key()
        monkeypatch.setattr(
            pkcs12_module,
            "load_key_and_certificates",
            lambda data, passphrase: (other_key, cert, []),
        )

        with pytest.raises(CertificateLoadError, match="match"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_expired_certificate_raises_expired_error(self, tmp_path):
        now = datetime.now(UTC)
        path, _, _ = _create_self_signed_p12(
            tmp_path,
            common_name="Expired Signer",
            not_before=now - timedelta(days=30),
            not_after=now - timedelta(days=1),
        )

        with pytest.raises(CertificateExpiredError, match="Expired Signer"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_future_certificate_raises_not_yet_valid_error(self, tmp_path):
        now = datetime.now(UTC)
        path, _, _ = _create_self_signed_p12(
            tmp_path,
            common_name="Future Signer",
            not_before=now + timedelta(days=2),
            not_after=now + timedelta(days=365),
        )

        with pytest.raises(CertificateNotYetValidError, match="Future Signer"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_invalid_key_usage_raises_load_error(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path, key_usage="invalid")

        with pytest.raises(CertificateLoadError, match="KeyUsage"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_absent_key_usage_is_allowed(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path, key_usage="none")

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.can_sign is True

    def test_unsupported_extended_key_usage_rejected(self, tmp_path):
        key = create_rsa_key()
        cert = create_x509_certificate(
            key,
            extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        )
        path = tmp_path / "bad_eku.p12"
        create_pkcs12_file(path, key, cert)

        with pytest.raises(CertificateLoadError, match="ExtendedKeyUsage"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_code_signing_extended_key_usage_accepted(self, tmp_path):
        key = create_rsa_key()
        cert = create_x509_certificate(
            key,
            extended_key_usage=[ExtendedKeyUsageOID.CODE_SIGNING],
        )
        path = tmp_path / "good_eku.p12"
        create_pkcs12_file(path, key, cert)

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.can_sign is True

    def test_legacy_microsoft_document_signing_eku_accepted(self, tmp_path):
        legacy_oid = x509.ObjectIdentifier("1.3.6.1.4.1.311.10.3.12")
        key = create_rsa_key()
        cert = create_x509_certificate(key, extended_key_usage=[legacy_oid])
        path = tmp_path / "legacy_document_signing_eku.p12"
        create_pkcs12_file(path, key, cert)

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.can_sign is True

    def test_rsa_1024_rejected(self, tmp_path):
        key = create_rsa_key(1024)
        path, _, _ = _create_self_signed_p12(tmp_path, key=key)

        with pytest.raises(CertificateLoadError, match="2048"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

    def test_ec_p521_rejected(self, tmp_path):
        key = ec.generate_private_key(ec.SECP521R1())
        path, _, _ = _create_self_signed_p12(tmp_path, key=key)

        with pytest.raises(CertificateLoadError) as exc_info:
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        message = str(exc_info.value)
        assert "P-521" in message or "521" in message
        assert "P-256" in message and "P-384" in message

    def test_ed25519_rejected(self, tmp_path):
        key = ed25519.Ed25519PrivateKey.generate()
        path, _, _ = _create_self_signed_p12(tmp_path, key=key)

        with pytest.raises(CertificateLoadError, match="EdDSA"):
            inspect_pkcs12(path, DEFAULT_P12_PASSWORD)


class TestInspectPkcs12AlgorithmsAndChains:
    """Supported algorithms, self-signed leaves and chain handling."""

    def test_ec_p256_accepted(self, tmp_path):
        key = ec.generate_private_key(ec.SECP256R1())
        path, _, _ = _create_self_signed_p12(tmp_path, key=key)

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.can_sign is True

    def test_ec_p384_accepted(self, tmp_path):
        key = ec.generate_private_key(ec.SECP384R1())
        path, _, _ = _create_self_signed_p12(tmp_path, key=key)

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.can_sign is True

    def test_self_signed_allowed_without_chain(self, tmp_path):
        path, _, cert = _create_self_signed_p12(tmp_path)

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.info.subject == result.info.issuer
        assert result.info.subject == cert.subject.rfc4514_string()
        assert result.has_chain is False

    def test_chain_bundle_reports_length_and_flag(self, tmp_path):
        chain = create_certificate_chain()
        path = tmp_path / "chain.p12"
        create_pkcs12_file(
            path,
            chain["leaf_key"],
            chain["leaf_cert"],
            cas=[chain["intermediate_cert"], chain["root_cert"]],
            password=UTF8_P12_PASSWORD,
        )

        result = inspect_pkcs12(path, UTF8_P12_PASSWORD)

        assert result.chain_length == 3
        assert result.has_chain is True
        assert result.info.subject == chain["leaf_cert"].subject.rfc4514_string()
        assert result.info.issuer == chain["intermediate_cert"].subject.rfc4514_string()

    def test_missing_intermediate_is_allowed(self, tmp_path):
        chain = create_certificate_chain()
        path = tmp_path / "leaf_only_signed_by_missing_ca.p12"
        create_pkcs12_file(path, chain["leaf_key"], chain["leaf_cert"])

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.chain_length == 1
        assert result.has_chain is False

    def test_duplicate_extra_certificates_are_deduplicated(self, tmp_path):
        chain = create_certificate_chain()
        path = tmp_path / "duplicate_chain.p12"
        create_pkcs12_file(
            path,
            chain["leaf_key"],
            chain["leaf_cert"],
            cas=[
                chain["intermediate_cert"],
                chain["root_cert"],
                chain["intermediate_cert"],
                chain["leaf_cert"],
            ],
            password=DEFAULT_P12_PASSWORD,
        )

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.chain_length == 3
        assert result.has_chain is True

    def test_duplicate_leaf_only_is_not_a_chain(self, tmp_path):
        key = create_rsa_key()
        cert = create_x509_certificate(key)
        path = tmp_path / "duplicate_leaf.p12"
        create_pkcs12_file(path, key, cert, cas=[cert])

        result = inspect_pkcs12(path, DEFAULT_P12_PASSWORD)

        assert result.chain_length == 1
        assert result.has_chain is False


class TestCreatePkcs12Signer:
    """Signer factory behaviour and validation propagation."""

    def test_creates_simple_signer_with_matching_key_and_cert(self, tmp_path):
        path, _, cert = _create_self_signed_p12(tmp_path)

        signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)

        assert isinstance(signer, SimpleSigner)
        assert signer.signing_cert.dump() == cert.public_bytes(serialization.Encoding.DER)
        assert signer.signing_key is not None

    def test_signer_registers_chain_certificates(self, tmp_path):
        chain = create_certificate_chain()
        path = tmp_path / "chain.p12"
        create_pkcs12_file(
            path,
            chain["leaf_key"],
            chain["leaf_cert"],
            cas=[chain["intermediate_cert"], chain["root_cert"]],
        )

        signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)

        assert isinstance(signer, SimpleSigner)
        registered = list(signer.cert_registry)
        assert len(registered) == 2
        registered_ders = {item.dump() for item in registered}
        assert registered_ders == {
            chain["intermediate_cert"].public_bytes(serialization.Encoding.DER),
            chain["root_cert"].public_bytes(serialization.Encoding.DER),
        }

    def test_signer_chain_extract_is_leaf_to_root(self, tmp_path):
        from pdfsigner.core.signer.signing_pipeline import extract_cert_chain

        chain = create_certificate_chain()
        path = tmp_path / "chain_for_extract.p12"
        create_pkcs12_file(
            path,
            chain["leaf_key"],
            chain["leaf_cert"],
            cas=[chain["root_cert"], chain["intermediate_cert"]],
        )

        signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)
        extracted = extract_cert_chain(signer)

        assert [cert.public_bytes(serialization.Encoding.DER) for cert in extracted] == [
            chain["leaf_cert"].public_bytes(serialization.Encoding.DER),
            chain["intermediate_cert"].public_bytes(serialization.Encoding.DER),
            chain["root_cert"].public_bytes(serialization.Encoding.DER),
        ]

    def test_signer_with_utf8_password(self, tmp_path):
        path, _, cert = _create_self_signed_p12(tmp_path, password=UTF8_P12_PASSWORD)

        signer = create_pkcs12_signer(path, UTF8_P12_PASSWORD)

        assert isinstance(signer, SimpleSigner)
        assert signer.signing_cert.dump() == cert.public_bytes(serialization.Encoding.DER)

    def test_signer_unencrypted_with_empty_password(self, tmp_path):
        key = create_rsa_key()
        cert = create_x509_certificate(key)
        path = tmp_path / "signer_unencrypted.p12"
        create_pkcs12_file(path, key, cert, password="", encrypted=False)

        signer = create_pkcs12_signer(path, "")

        assert isinstance(signer, SimpleSigner)
        assert signer.signing_cert.dump() == cert.public_bytes(serialization.Encoding.DER)

    def test_signer_empty_password_retries_none_fallback(self, tmp_path, monkeypatch):
        key = create_rsa_key()
        cert = create_x509_certificate(key)
        path = tmp_path / "signer_empty_password.p12"
        create_pkcs12_file(path, key, cert, password="", encrypted=False)
        real_loader = SimpleSigner.load_pkcs12_data
        calls: list[bytes | None] = []

        def fake_loader(data, *, other_certs, passphrase):
            calls.append(passphrase)
            if passphrase == b"":
                raise ValueError("empty password does not unlock this bundle")
            return real_loader(data, other_certs=other_certs, passphrase=passphrase)

        monkeypatch.setattr(
            pkcs12_module.signers.SimpleSigner,
            "load_pkcs12_data",
            staticmethod(fake_loader),
        )

        signer = create_pkcs12_signer(path, "")

        assert calls == [b"", None]
        assert isinstance(signer, SimpleSigner)

    def test_signer_reads_file_once(self, tmp_path, monkeypatch):
        path, _, _ = _create_self_signed_p12(tmp_path)
        real_read = pkcs12_module._read_bounded
        calls = 0

        def counting_read(target_path):
            nonlocal calls
            calls += 1
            return real_read(target_path)

        monkeypatch.setattr(pkcs12_module, "_read_bounded", counting_read)

        signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)

        assert isinstance(signer, SimpleSigner)
        assert calls == 1

    def test_signer_wrong_password_raises_password_error(self, tmp_path):
        path, _, _ = _create_self_signed_p12(tmp_path, password="right")  # noqa: S106

        with pytest.raises(CertificatePasswordError):
            create_pkcs12_signer(path, "wrong")

    def test_signer_malformed_raises_load_error(self, tmp_path):
        path = tmp_path / "bad.p12"
        path.write_bytes(b"not-pkcs12")

        with pytest.raises(CertificateLoadError):
            create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)

    def test_signer_revalidates_expired_certificate(self, tmp_path):
        now = datetime.now(UTC)
        path, _, _ = _create_self_signed_p12(
            tmp_path,
            not_before=now - timedelta(days=30),
            not_after=now - timedelta(days=1),
        )

        with pytest.raises(CertificateExpiredError):
            create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)

    def test_signer_maps_pyhanko_value_error_to_password_error(self, tmp_path, monkeypatch):
        path, _, _ = _create_self_signed_p12(tmp_path)

        def fake_load_pkcs12_data(*args, **kwargs):
            raise ValueError("Could not load key material from PKCS#12 data")

        monkeypatch.setattr(
            pkcs12_module.signers.SimpleSigner,
            "load_pkcs12_data",
            fake_load_pkcs12_data,
        )

        with pytest.raises(CertificatePasswordError):
            create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)


class TestSecretsHandling:
    """Passwords are never logged, persisted or exposed in metadata."""

    def test_password_not_logged_or_persisted(self, tmp_path):
        from loguru import logger

        secret = "Sup3r-Secret-P12-Password-ñ"  # noqa: S105
        path, _, _ = _create_self_signed_p12(tmp_path, password=secret)
        other_files_before = sorted(p.name for p in tmp_path.iterdir())
        messages: list[str] = []
        sink_id = logger.add(lambda message: messages.append(str(message)), level="DEBUG")
        try:
            result = inspect_pkcs12(path, secret)
            with pytest.raises(CertificatePasswordError):
                inspect_pkcs12(path, secret + "-bad")
            signer = create_pkcs12_signer(path, secret)
        finally:
            logger.remove(sink_id)

        other_files_after = sorted(p.name for p in tmp_path.iterdir())
        assert result.info.pkcs11_id == b""
        assert secret not in repr(result)
        assert secret not in str(result.info)
        assert signer is not None
        assert all(secret not in message for message in messages)
        assert other_files_after == other_files_before

    def test_password_error_never_contains_password(self, tmp_path):
        secret = "do-not-leak-this-password"  # noqa: S105
        wrong = "wrong-do-not-leak-either"  # noqa: S105
        path, _, _ = _create_self_signed_p12(tmp_path, password=secret)

        with pytest.raises(CertificatePasswordError) as exc_info:
            inspect_pkcs12(path, wrong)
        with pytest.raises(CertificatePasswordError) as signer_exc_info:
            create_pkcs12_signer(path, wrong)

        assert wrong not in str(exc_info.value)
        assert secret not in str(exc_info.value)
        assert wrong not in str(signer_exc_info.value)
        assert secret not in str(signer_exc_info.value)
