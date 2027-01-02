"""Real offline integration tests for validating password-protected PDFs."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from asn1crypto import crl as asn1_crl
from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from loguru import logger
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import IndirectObject, pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign import PdfTimeStamper, signers
from pyhanko.sign.fields import SigFieldSpec, SigSeedSubFilter
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    probe_pdf_access,
)
from pdfsigner.core.signer.archive_ts_manager import ArchiveTimestampManager
from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.signature_validation import get_archive_timestamps
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validation_report import generate_eidas_report

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105
EMPTY_PASSWORD = ""  # noqa: S105


def _page() -> generic.DictionaryObject:
    return generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject(
                [generic.NumberObject(value) for value in (0, 0, 612, 792)]
            ),
            pdf_name("/Resources"): generic.DictionaryObject(),
        }
    )


def _create_encrypted_pdf(
    path: Path,
    *,
    owner_password: str = OWNER_PASSWORD,
    user_password: str = USER_PASSWORD,
    permissions: StandardPermissions | None = None,
) -> Path:
    writer = PdfFileWriter()
    writer.insert_page(_page())
    writer.encrypt(
        owner_password,
        user_password,
        perms=permissions or StandardPermissions.allow_everything(),
    )
    with path.open("wb") as output:
        writer.write(output)
    return path


def _create_pubkey_encrypted_pdf(path: Path) -> Path:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Recipient")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )
    recipient = asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER))
    writer = PdfFileWriter()
    writer.insert_page(_page())
    writer.encrypt_pubkey([recipient])
    with path.open("wb") as output:
        writer.write(output)
    return path


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _make_cert(
    cn: str,
    *,
    issuer: x509.Certificate | None = None,
    issuer_key=None,
    ca: bool = True,
    time_stamping: bool = False,
) -> tuple[x509.Certificate, object]:
    key = _make_key()
    now = datetime.now(UTC)
    subject = _name(cn)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=not ca,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    if time_stamping:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=False,
        )
    if issuer is not None and issuer_key is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()),
            critical=False,
        )
        cert = builder.sign(issuer_key, hashes.SHA256())
    else:
        cert = builder.sign(key, hashes.SHA256())
    return cert, key


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _make_crl(issuer_cert: x509.Certificate, issuer_key) -> bytes:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(now - timedelta(days=1))
        .next_update(now + timedelta(days=7))
    )
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@dataclass
class EncryptedPKI:
    root_cert: x509.Certificate
    root_key: object
    intermediate_cert: x509.Certificate
    intermediate_key: object
    leaf_cert: x509.Certificate
    leaf_key: object
    tsa_cert: x509.Certificate
    tsa_key: object
    signer: signers.SimpleSigner
    base_dir: Path

    @property
    def chain_ders(self) -> list[bytes]:
        return [_der(self.leaf_cert), _der(self.intermediate_cert), _der(self.root_cert)]

    def crls(self) -> list[bytes]:
        return [
            _make_crl(self.intermediate_cert, self.intermediate_key),
            _make_crl(self.root_cert, self.root_key),
        ]

    def timestamper(self) -> DummyTimeStamper:
        tsa_asn1 = asn1_x509.Certificate.load(_der(self.tsa_cert))
        tsa_key_asn1 = asn1_keys.PrivateKeyInfo.load(
            self.tsa_key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        embedded = [
            asn1_x509.Certificate.load(_der(cert))
            for cert in (self.root_cert, self.intermediate_cert, self.tsa_cert)
        ]
        return DummyTimeStamper(
            tsa_asn1,
            tsa_key_asn1,
            certs_to_embed=SimpleCertificateStore.from_certs(embedded),
            fixed_dt=datetime.now(UTC),
        )

    def validator(self) -> PDFValidator:
        cas_dir = self.base_dir / "trusted_cas"
        store = TrustStore(custom_ca_dir=cas_dir)
        store._system_ca_paths = [self.base_dir / "missing-system-bundle.pem"]
        root_file = self.base_dir / "root-ca.pem"
        root_file.write_bytes(_pem(self.root_cert))
        store.add_custom_ca(root_file)
        return PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )


@pytest.fixture(scope="module")
def encrypted_pki(tmp_path_factory: pytest.TempPathFactory) -> EncryptedPKI:
    base = tmp_path_factory.mktemp("encrypted_validation_pki")
    root_cert, root_key = _make_cert("Encrypted Root CA")
    intermediate_cert, intermediate_key = _make_cert(
        "Encrypted Intermediate CA",
        issuer=root_cert,
        issuer_key=root_key,
    )
    leaf_cert, leaf_key = _make_cert(
        "Encrypted PDF Signer",
        issuer=intermediate_cert,
        issuer_key=intermediate_key,
        ca=False,
    )
    tsa_cert, tsa_key = _make_cert(
        "Encrypted TSA",
        issuer=root_cert,
        issuer_key=root_key,
        ca=False,
        time_stamping=True,
    )
    key_path = base / "signer-key.pem"
    cert_path = base / "signer-cert.pem"
    chain_path = base / "signer-chain.pem"
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(_pem(leaf_cert))
    chain_path.write_bytes(b"\n".join(_pem(c) for c in (root_cert, intermediate_cert)))
    signer = signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(cert_path),
        ca_chain_files=(str(chain_path),),
        key_passphrase=None,
    )
    return EncryptedPKI(
        root_cert=root_cert,
        root_key=root_key,
        intermediate_cert=intermediate_cert,
        intermediate_key=intermediate_key,
        leaf_cert=leaf_cert,
        leaf_key=leaf_key,
        tsa_cert=tsa_cert,
        tsa_key=tsa_key,
        signer=signer,
        base_dir=base,
    )


def _sign_encrypted(
    pki: EncryptedPKI,
    source: Path,
    output: Path,
    password: str,
    *,
    with_timestamp: bool = False,
    with_dss: bool = False,
    with_archive_timestamp: bool = False,
) -> Path:
    with source.open("rb") as inf:
        reader = PdfFileReader(inf, strict=False)
        reader.decrypt(password)
        inf.seek(0)
        writer = IncrementalPdfFileWriter(inf, strict=False)
        writer.encrypt(password)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(
                field_name="Signature1",
                subfilter=SigSeedSubFilter.PADES,
            ),
            signer=pki.signer,
            timestamper=pki.timestamper() if with_timestamp else None,
            new_field_spec=SigFieldSpec(sig_field_name="Signature1"),
        )
        output.write_bytes(result.getbuffer())

    if with_dss:
        with output.open("rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            reader.decrypt(password)
            sig_contents = bytes(next(iter(reader.embedded_regular_signatures)).pkcs7_content)
        with output.open("r+b") as stream:
            reader = PdfFileReader(stream, strict=False)
            reader.decrypt(password)
            credential = reader.security_handler.extract_credential()
            serialised = credential.serialise() if credential else None
            stream.seek(0)
            DocumentSecurityStore.add_dss(
                output_stream=stream,
                sig_contents=sig_contents,
                certs=[asn1_x509.Certificate.load(der) for der in pki.chain_ders],
                crls=[asn1_crl.CertificateList.load(crl) for crl in pki.crls()],
                force_write=True,
                strict=False,
                file_credential=serialised,
            )

    if with_archive_timestamp:
        with output.open("r+b") as stream:
            reader = PdfFileReader(stream, strict=False)
            reader.decrypt(password)
            stream.seek(0)
            writer = IncrementalPdfFileWriter(stream, prev=reader, strict=False)
            writer.encrypt(password)
            encrypt_obj = getattr(writer, "_encrypt", None)
            if encrypt_obj is not None and not isinstance(encrypt_obj, IndirectObject):
                writer._encrypt = writer.add_object(encrypt_obj)
            PdfTimeStamper(pki.timestamper()).timestamp_pdf(
                writer,
                "sha256",
                in_place=True,
            )
    return output


def test_validate_encrypted_missing_password_reports_password_required(tmp_path: Path) -> None:
    pdf = _create_encrypted_pdf(tmp_path / "locked.pdf")

    result = PDFValidator().validate(pdf)

    assert result.is_signed is False
    assert result.all_valid is False
    assert result.error_code == "password_required"
    assert result.encrypted is True
    assert result.error is not None
    assert "encrypted" in result.error.lower()
    assert "password" in result.error.lower()


def test_validate_encrypted_wrong_password_reports_password_incorrect(
    tmp_path: Path,
) -> None:
    pdf = _create_encrypted_pdf(tmp_path / "locked.pdf")
    secret = "wrong-unique-secret-value"  # noqa: S105

    result = PDFValidator().validate(pdf, password=secret)

    assert result.error_code == "password_incorrect"
    assert result.encrypted is True
    assert result.error is not None
    assert secret not in result.error
    assert secret not in repr(result)


def test_validate_encrypted_user_and_owner_passwords_succeed(tmp_path: Path) -> None:
    pdf = _create_encrypted_pdf(tmp_path / "locked.pdf")

    user_result = PDFValidator().validate(pdf, password=USER_PASSWORD)
    owner_result = PDFValidator().validate(pdf, password=OWNER_PASSWORD)

    for result in (user_result, owner_result):
        assert result.error is None
        assert result.error_code is None
        assert result.encrypted is True
        assert result.is_signed is False
        assert result.all_valid is True


def test_validate_encrypted_empty_user_password_succeeds_without_password(
    tmp_path: Path,
) -> None:
    pdf = _create_encrypted_pdf(
        tmp_path / "empty-user.pdf",
        owner_password=OWNER_PASSWORD,
        user_password=EMPTY_PASSWORD,
    )

    result = PDFValidator().validate(pdf)

    assert result.error is None
    assert result.error_code is None
    assert result.encrypted is True
    assert result.is_signed is False
    assert result.all_valid is True


def test_validate_restricted_user_password_is_accepted_for_validation(
    tmp_path: Path,
) -> None:
    pdf = _create_encrypted_pdf(
        tmp_path / "restricted.pdf",
        permissions=StandardPermissions.ALLOW_PRINTING,
    )

    result = PDFValidator().validate(pdf, password=USER_PASSWORD)

    assert result.error is None
    assert result.error_code is None
    assert result.encrypted is True
    assert result.all_valid is True


def test_probe_pdf_access_read_only_never_reports_owner_required(tmp_path: Path) -> None:
    pdf = _create_encrypted_pdf(
        tmp_path / "restricted.pdf",
        permissions=StandardPermissions.ALLOW_PRINTING,
    )

    signing_probe = probe_pdf_access(pdf, USER_PASSWORD)
    read_probe = probe_pdf_access(pdf, USER_PASSWORD, read_only=True)
    missing_probe = probe_pdf_access(pdf)
    wrong_probe = probe_pdf_access(pdf, WRONG_PASSWORD, read_only=True)

    assert signing_probe.state == "owner_required"
    assert read_probe.state == "ok"
    assert read_probe.auth_status == "USER"
    assert read_probe.encrypted is True
    assert missing_probe.state == "password_required"
    assert wrong_probe.state == "password_incorrect"


def test_validate_public_key_encrypted_reports_unsupported_encryption(
    tmp_path: Path,
) -> None:
    pdf = _create_pubkey_encrypted_pdf(tmp_path / "pubkey.pdf")

    result = PDFValidator().validate(pdf, password=USER_PASSWORD)

    assert result.error_code == "unsupported_encryption"
    assert result.encrypted is True
    assert result.all_valid is False
    assert result.error is not None
    assert "public-key" in result.error.lower()
    assert "not supported" in result.error.lower()


def test_validate_unreadable_file_reports_unreadable(tmp_path: Path) -> None:
    missing = PDFValidator().validate(tmp_path / "missing.pdf")
    corrupt_path = tmp_path / "corrupt.pdf"
    corrupt_path.write_bytes(b"not a pdf at all")
    corrupt = PDFValidator().validate(corrupt_path)

    assert missing.error_code == "unreadable"
    assert missing.encrypted is False
    assert corrupt.error_code == "unreadable"
    assert corrupt.encrypted is False
    assert corrupt.error is not None


def test_validate_signed_encrypted_output_with_user_and_owner_password(
    encrypted_pki: EncryptedPKI,
    tmp_path: Path,
) -> None:
    source = _create_encrypted_pdf(tmp_path / "source.pdf")
    signed = _sign_encrypted(
        encrypted_pki,
        source,
        tmp_path / "signed.pdf",
        USER_PASSWORD,
    )
    validator = encrypted_pki.validator()

    user_result = validator.validate(signed, password=USER_PASSWORD)
    owner_result = validator.validate(signed, password=OWNER_PASSWORD)

    for result in (user_result, owner_result):
        assert result.error is None
        assert result.error_code is None
        assert result.encrypted is True
        assert result.is_signed is True
        assert result.signature_count == 1
        signature = result.signatures[0]
        assert signature.field_name == "Signature1"
        assert signature.integrity_ok is True
        assert signature.ltv_info is not None


def test_validate_signed_encrypted_output_via_post_sign_verification(
    encrypted_pki: EncryptedPKI,
    tmp_path: Path,
) -> None:
    from pdfsigner.core.validator.post_sign import verify_signed_output

    source = _create_encrypted_pdf(tmp_path / "source.pdf")
    signed = _sign_encrypted(
        encrypted_pki,
        source,
        tmp_path / "signed.pdf",
        USER_PASSWORD,
    )

    verified = verify_signed_output(signed, password=USER_PASSWORD)
    missing = verify_signed_output(signed)
    wrong = verify_signed_output(signed, password=WRONG_PASSWORD)

    assert verified.checked is True
    assert verified.valid is True
    assert verified.error is None
    assert missing.checked is False
    assert missing.error == "password_required"
    assert wrong.checked is False
    assert wrong.error == "password_incorrect"


def test_validate_encrypted_pades_lt_and_archive_timestamp_with_password(
    encrypted_pki: EncryptedPKI,
    tmp_path: Path,
) -> None:
    source = _create_encrypted_pdf(tmp_path / "source.pdf")
    signed = _sign_encrypted(
        encrypted_pki,
        source,
        tmp_path / "signed-lta.pdf",
        USER_PASSWORD,
        with_timestamp=True,
        with_dss=True,
        with_archive_timestamp=True,
    )

    result = encrypted_pki.validator().validate(signed, password=USER_PASSWORD)

    assert result.error is None
    assert result.encrypted is True
    assert result.is_signed is True
    signature = result.signatures[0]
    assert signature.ltv_info is not None
    assert signature.ltv_info.has_dss is True
    assert signature.ltv_info.has_vri_for_signature is True
    assert signature.ltv_info.has_complete_revinfo is True
    assert signature.ltv_info.has_archive_timestamp is True
    assert signature.ltv_info.pades_level.value == "B-LTA"
    assert len(result.document_timestamps) == 1
    assert result.document_timestamps[0].valid is True

    timestamps = get_archive_timestamps(signed, password=USER_PASSWORD)
    assert len(timestamps) == 1
    assert timestamps[0].hash_algorithm == "sha256"

    report = generate_eidas_report(result, signed)
    assert report["document"]["encrypted"] is True
    assert report["document"]["error_code"] is None

    locked = PDFValidator().validate(signed)
    assert locked.error_code == "password_required"
    locked_report = generate_eidas_report(locked, signed)
    assert locked_report["document"]["encrypted"] is True
    assert locked_report["document"]["error_code"] == "password_required"


def test_legacy_detect_pades_level_authenticates_encrypted_reader(
    encrypted_pki: EncryptedPKI,
    tmp_path: Path,
) -> None:
    from pdfsigner.core.validator.signature_validation import detect_pades_level

    source = _create_encrypted_pdf(tmp_path / "source.pdf")
    signed = _sign_encrypted(
        encrypted_pki,
        source,
        tmp_path / "signed.pdf",
        USER_PASSWORD,
        with_timestamp=False,
    )
    with signed.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        with pytest.warns(DeprecationWarning):
            info = detect_pades_level(signed, reader, False, password=USER_PASSWORD)

    assert info.pades_level != "unknown"
    assert not any(
        "could not parse embedded signature objects" in reason for reason in info.reasons
    )


def test_archive_timestamp_manager_authenticates_encrypted_pdf(
    encrypted_pki: EncryptedPKI,
    tmp_path: Path,
) -> None:
    source = _create_encrypted_pdf(tmp_path / "source.pdf")
    signed = _sign_encrypted(
        encrypted_pki,
        source,
        tmp_path / "signed-lta.pdf",
        USER_PASSWORD,
        with_timestamp=True,
        with_dss=True,
        with_archive_timestamp=True,
    )
    manager = ArchiveTimestampManager([])

    with pytest.raises(PDFPasswordRequiredError):
        manager.get_archive_timestamps(signed)

    timestamps = manager.get_archive_timestamps(signed, password=USER_PASSWORD)
    assert len(timestamps) == 1


def test_validate_never_leaks_password_in_errors_repr_or_logs(
    tmp_path: Path,
) -> None:
    pdf = _create_encrypted_pdf(tmp_path / "locked.pdf")
    wrong_secret = "ultra-secret-wrong-password-123"  # noqa: S105
    right_secret = USER_PASSWORD
    captured: list[str] = []
    sink_id = logger.add(lambda message: captured.append(str(message)), level="TRACE")
    try:
        wrong = PDFValidator().validate(pdf, password=wrong_secret)
        right = PDFValidator().validate(pdf, password=right_secret)
    finally:
        logger.remove(sink_id)

    logs = "".join(captured)
    for secret in (wrong_secret, right_secret):
        assert secret not in logs
        assert secret not in (wrong.error or "")
        assert secret not in (right.error or "")
        assert secret not in repr(wrong)
        assert secret not in repr(right)
        assert secret not in repr(wrong.signatures)
    assert wrong.error_code == "password_incorrect"
    assert right.error is None
