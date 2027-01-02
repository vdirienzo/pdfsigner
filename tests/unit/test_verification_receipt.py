"""Tests for separate verifiable verification receipts for signed PDFs."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec, SigSeedSubFilter

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.reports.verification_receipt import (
    ReceiptDetails,
    VerificationReceiptError,
    build_receipt_qr_payload,
    build_verification_receipt,
    collect_receipt_details,
    extract_receipt_qr_payload,
)
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.qr_verify import verify_qr_payload
from pdfsigner.core.stamp.qr_payload import (
    SCOPE_FILE,
    QRPayload,
    encode_qr_payload,
    parse_qr_payload,
)
from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.post_sign import verify_signed_output
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import (
    PAdESLevel,
    SignatureStatus,
    ValidationResult,
)
from tests.fixtures.test_certificates import create_basic_pkcs12

OFFLINE_POLICY = ValidationPolicy(use_system_roots=False, allow_network=False)
PDF_PASSWORD = "receipt-user-secret"  # noqa: S105
PDF_OWNER_PASSWORD = "receipt-owner-secret"  # noqa: S105
P12_PASSWORD = "p12-secret"  # noqa: S105


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory: pytest.TempPathFactory) -> signers.SimpleSigner:
    directory = tmp_path_factory.mktemp("receipt_signer")
    path, password = create_basic_pkcs12(
        directory / "signer.p12",
        password=P12_PASSWORD,
        common_name="Receipt Test Signer",
    )
    return create_pkcs12_signer(path, password)


@pytest.fixture(scope="module")
def other_signer(tmp_path_factory: pytest.TempPathFactory) -> signers.SimpleSigner:
    directory = tmp_path_factory.mktemp("receipt_other_signer")
    path, password = create_basic_pkcs12(
        directory / "other.p12",
        password=P12_PASSWORD,
        common_name="Other Receipt Signer",
    )
    return create_pkcs12_signer(path, password)


@pytest.fixture(autouse=True)
def _silence_signing_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)


def _patch_validator_trust(
    monkeypatch: pytest.MonkeyPatch,
    ca_dir: Path | None,
) -> None:
    settings = SimpleNamespace(
        validation_custom_ca_dir=str(ca_dir) if ca_dir is not None else "",
        validation_use_system_trust_store=False,
        validation_allow_network=False,
        validation_revocation_mode="soft-fail",
        validation_network_timeout=10,
        eidas_enabled=False,
        argentine_compliance_enabled=False,
    )
    monkeypatch.setattr(
        "pdfsigner.core.validator.pdf_validator.get_settings",
        lambda: settings,
    )


def _write_trust_ca(directory: Path, signer: signers.SimpleSigner) -> Path:
    cert = x509.load_der_x509_certificate(signer.signing_cert.dump())
    ca_dir = directory / "trusted_ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "signer.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return ca_dir


def _make_pdf(path: Path, *, pages: int = 1) -> Path:
    document = fitz.open()
    try:
        for index in range(pages):
            page = document.new_page(width=400, height=600)
            page.insert_text((40, 60), f"Receipt test page {index + 1}")
        document.save(str(path))
    finally:
        document.close()
    return path


def _make_text_pdf(path: Path, text: str) -> Path:
    document = fitz.open()
    try:
        page = document.new_page(width=612, height=792)
        page.insert_textbox(fitz.Rect(20, 20, 592, 760), text, fontsize=5, fontname="helv")
        document.save(str(path))
    finally:
        document.close()
    return path


def _make_encrypted_pdf(path: Path, *, user_password: str = PDF_PASSWORD) -> Path:
    writer = PdfFileWriter()
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject(
                [generic.NumberObject(value) for value in (0, 0, 612, 792)]
            ),
            pdf_name("/Resources"): generic.DictionaryObject(),
        }
    )
    writer.insert_page(page)
    writer.encrypt(PDF_OWNER_PASSWORD, user_password, perms=StandardPermissions.allow_everything())
    with path.open("wb") as output:
        writer.write(output)
    return path


def _sign_plain(
    source: Path,
    output: Path,
    signer: signers.SimpleSigner,
    *,
    field_name: str = "Signature1",
) -> Path:
    with source.open("rb") as stream:
        writer = IncrementalPdfFileWriter(stream)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(
                field_name=field_name,
                subfilter=SigSeedSubFilter.PADES,
            ),
            signer=signer,
            new_field_spec=SigFieldSpec(sig_field_name=field_name),
        )
        output.write_bytes(result.getbuffer())
    return output


def _sign_encrypted(
    source: Path,
    output: Path,
    signer: signers.SimpleSigner,
    monkeypatch: pytest.MonkeyPatch,
    *,
    password: str = PDF_PASSWORD,
) -> Path:
    settings = SimpleNamespace(
        output_suffix="_signed",
        output_overwrite=False,
        ltv_enabled=False,
        ltv_fail_open=True,
        ltv_ocsp_timeout=10,
        ltv_crl_timeout=30,
        ltv_prefer_ocsp=True,
        archive_ts_enabled=False,
        archive_ts_auto=False,
        tsa_url="",
        archive_ts_tsa_urls=[],
        signature_template="",
        auto_verify_after_signing=False,
    )
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: settings,
    )
    result = PDFSigner(signer=signer).sign_pdf(
        source,
        output_path=output,
        appearance=SignatureAppearance(visible=True, qr_enabled=True),
        template_override="",
        embed_ltv=False,
        password=password,
    )
    assert result.success is True, result.error
    return output


def _receipt_text(path: Path) -> str:
    with fitz.open(path) as document:
        assert document.page_count == 1
        return "\n".join(page.get_text() for page in document)


@pytest.fixture(scope="module")
def signed_pdf(tmp_path_factory: pytest.TempPathFactory, p12_signer) -> Path:
    base = tmp_path_factory.mktemp("receipt_signed_pdf")
    source = _make_pdf(base / "source.pdf")
    return _sign_plain(source, base / "signed.pdf", p12_signer)


def test_build_receipt_trusted_content_qr_and_unchanged_pdf(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_dir = _write_trust_ca(tmp_path, p12_signer)
    _patch_validator_trust(monkeypatch, ca_dir)
    signed_bytes = signed_pdf.read_bytes()
    expected_sha256 = hashlib.sha256(signed_bytes).hexdigest()

    verification = verify_signed_output(signed_pdf)
    assert verification.checked is True
    assert verification.valid is True
    assert verification.trusted is True
    assert verification.pades_level == PAdESLevel.B_B

    receipt = build_verification_receipt(verification, signed_pdf)

    assert receipt == signed_pdf.with_name("signed_receipt.pdf")
    assert receipt.is_file()
    assert signed_pdf.read_bytes() == signed_bytes

    text = _receipt_text(receipt)
    flat = " ".join(text.split())
    compact = "".join(text.split())
    assert "VERIFICATION CERTIFICATE" in flat.upper()
    assert "Verification Receipt" in flat
    assert "Signature1" in flat
    assert "Receipt Test Signer" in flat
    assert "<asn1crypto" not in flat
    assert expected_sha256 in compact.lower()
    assert "B-B" in flat
    assert "TRUSTED" in flat
    assert "NOT TRUSTED" not in flat
    assert "NOT VERIFIED" not in flat
    assert "VERIFIED" in flat
    assert "Warnings and reasons" in flat
    assert "Verified PAdES level" in flat
    assert "PAdES B-B" in flat
    assert "cloud" in flat.lower()
    assert "local" in flat.lower()
    assert "not proof by itself" in flat.lower()
    assert "Generated" in flat

    details = collect_receipt_details(verification, signed_pdf)
    assert isinstance(details, ReceiptDetails)
    assert details.field_name == "Signature1"
    assert details.signer_name == "Receipt Test Signer"
    assert details.document_sha256 == expected_sha256
    assert details.pades_level == PAdESLevel.B_B
    assert details.valid is True and details.trusted is True
    assert details.qr_payload.scope == SCOPE_FILE
    assert details.qr_payload.field_name == "Signature1"
    assert details.qr_payload.digest_bytes == hashlib.sha256(signed_bytes).digest()
    assert build_receipt_qr_payload(verification, signed_pdf) == details.qr_payload

    extracted_uri = extract_receipt_qr_payload(receipt)
    assert extracted_uri is not None
    extracted_payload = parse_qr_payload(extracted_uri)
    assert isinstance(extracted_payload, QRPayload)
    assert extracted_payload == details.qr_payload
    assert extracted_payload.to_uri() == details.qr_payload.to_uri()
    assert details.qr_payload.to_uri() in compact

    report = verify_qr_payload(signed_pdf, details.qr_payload, policy=OFFLINE_POLICY)
    assert report.scope == "file"
    assert report.field_name == "Signature1"
    assert report.file_hash_matches is True
    assert report.prefix_matches is None
    assert report.hash_matches is True
    assert report.certificate_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_valid is True
    assert report.signature_intact is True
    assert report.signature_trusted is True
    assert report.verified is True
    assert report.error_code is None and report.error is None
    assert report.payload == details.qr_payload
    assert signed_pdf.read_bytes() == signed_bytes


def test_receipt_untrusted_reflects_state_without_claiming_trust(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, None)
    signed_bytes = signed_pdf.read_bytes()

    verification = verify_signed_output(signed_pdf)
    assert verification.checked is True
    assert verification.valid is True
    assert verification.trusted is False
    assert verification.status == SignatureStatus.INTACT_UNTRUSTED

    receipt = build_verification_receipt(
        verification,
        signed_pdf,
        tmp_path / "untrusted_receipt.pdf",
    )
    text = _receipt_text(receipt)
    flat = " ".join(text.split())

    assert "NOT VERIFIED" in flat
    assert "VERIFIED" not in flat.replace("NOT VERIFIED", "")
    assert "NOT TRUSTED" in flat
    assert "Trust status" in flat
    assert "intact_untrusted" in flat
    assert "Signature is intact but signer certificate is not trusted" in flat
    assert "B-B" in flat
    assert signed_bytes == signed_pdf.read_bytes()

    details = collect_receipt_details(verification, signed_pdf)
    assert details.checked is True
    assert details.valid is False
    assert details.trusted is False
    assert details.status == SignatureStatus.INTACT_UNTRUSTED
    report = verify_qr_payload(signed_pdf, details.qr_payload, policy=OFFLINE_POLICY)
    assert report.scope == "file"
    assert report.file_hash_matches is True
    assert report.hash_matches is True
    assert report.certificate_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_intact is True
    assert report.signature_trusted is False
    assert report.signature_valid is False
    assert report.verified is False
    assert report.status == SignatureStatus.INTACT_UNTRUSTED


def test_receipt_supports_compatible_trust_details_warnings_and_custom_output(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, _write_trust_ca(tmp_path, p12_signer))
    cert_fp = hashlib.sha256(p12_signer.signing_cert.dump()).hexdigest()
    anchor_fp = "ab" * 32
    secret = "never-write-this-password"  # noqa: S105
    compatible = SimpleNamespace(
        checked=True,
        signature_field="Signature1",
        valid=True,
        trusted=True,
        pades_level=PAdESLevel.B_LT,
        status=SignatureStatus.VALID,
        reasons=("PAdES B-LT: DSS/VRI evidence present",),
        warnings=("Timestamp server unreachable; archive timestamp skipped",),
        error=None,
        signer_name="Compatible Signer Name",
        signing_time=datetime(2026, 5, 1, 12, 30, tzinfo=UTC),
        timestamp_trusted=False,
        certificate_fingerprint=cert_fp,
        trust_anchor="Test Root CA",
        trust_anchor_fingerprint=anchor_fp,
        encrypted=False,
    )
    output = tmp_path / "nested" / "custom_receipt.pdf"

    receipt = build_verification_receipt(
        compatible,
        signed_pdf,
        output,
        password=secret,
    )
    assert receipt == output and receipt.is_file()
    text = _receipt_text(receipt)
    flat = " ".join(text.split())
    compact = "".join(text.split())
    assert "Compatible Signer Name" in flat
    assert "Test Root CA" in flat
    assert anchor_fp in compact.lower()
    assert cert_fp in compact.lower()
    assert "Timestamp server unreachable" in flat
    assert "Warning:" in flat
    assert "PAdES B-LT" in flat
    assert "B-LT" in flat
    assert "VERIFIED" in flat.replace("NOT VERIFIED", "")
    assert "NOT VERIFIED" not in flat
    assert "2026-05-01 12:30:00 UTC" in flat
    assert "Timestamp trusted" in flat
    assert secret not in flat
    assert secret.encode() not in receipt.read_bytes()

    details = collect_receipt_details(compatible, signed_pdf, password=secret)
    assert details.certificate_fingerprint_hex == cert_fp
    assert details.trust_anchor == "Test Root CA"
    assert details.trust_anchor_fingerprint == anchor_fp
    assert details.pades_level == PAdESLevel.B_LT
    report = verify_qr_payload(signed_pdf, details.qr_payload, policy=OFFLINE_POLICY)
    assert report.qr_matches_signature is True
    assert report.file_hash_matches is True
    assert report.verified is True


def test_receipt_accepts_validator_validation_result_and_signature_info(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, _write_trust_ca(tmp_path, p12_signer))
    result = PDFValidator(policy=OFFLINE_POLICY).validate(signed_pdf)
    assert isinstance(result, ValidationResult)
    assert len(result.signatures) == 1
    signature = result.signatures[0]
    assert signature.status == SignatureStatus.VALID
    assert signature.trusted is True

    receipt_from_result = build_verification_receipt(
        result,
        signed_pdf,
        tmp_path / "from_result.pdf",
    )
    flat_result = " ".join(_receipt_text(receipt_from_result).split())
    assert "Receipt Test Signer" in flat_result
    assert "TRUSTED" in flat_result
    assert "B-B" in flat_result
    assert "Trust anchor" in flat_result
    assert "Timestamp trusted" in flat_result

    receipt_from_signature = build_verification_receipt(
        signature,
        signed_pdf,
        tmp_path / "from_signature.pdf",
    )
    flat_signature = " ".join(_receipt_text(receipt_from_signature).split())
    assert "Signature1" in flat_signature
    assert "TRUSTED" in flat_signature
    assert "B-B" in flat_signature
    assert "PAdES B-B" in flat_signature

    result_details = collect_receipt_details(result, signed_pdf)
    assert result_details.trust_anchor
    assert result_details.trust_anchor_fingerprint
    assert result_details.timestamp_trusted is False

    details = collect_receipt_details(signature, signed_pdf)
    assert details.field_name == "Signature1"
    assert details.trusted is True
    assert details.valid is True
    report = verify_qr_payload(signed_pdf, details.qr_payload, policy=OFFLINE_POLICY)
    assert report.verified is True
    assert report.scope == "file"
    assert report.file_hash_matches is True


def test_receipt_encrypted_pdf_password_and_no_secret_leak(
    tmp_path: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, _write_trust_ca(tmp_path, p12_signer))
    source = _make_encrypted_pdf(tmp_path / "locked.pdf")
    signed = _sign_encrypted(
        source,
        tmp_path / "locked_signed.pdf",
        p12_signer,
        monkeypatch,
    )
    signed_bytes = signed.read_bytes()
    verification = verify_signed_output(signed, password=PDF_PASSWORD)
    assert verification.checked is True
    assert verification.valid is True
    assert verification.trusted is True
    assert verification.signature_field

    with pytest.raises(VerificationReceiptError) as missing_error:
        build_verification_receipt(verification, signed, tmp_path / "missing_pw_receipt.pdf")
    missing_message = str(missing_error.value).lower()
    assert "password" in missing_message or "encrypt" in missing_message
    assert PDF_PASSWORD not in str(missing_error.value)

    wrong_secret = "wrong-password-secret"  # noqa: S105
    with pytest.raises(VerificationReceiptError) as wrong_error:
        build_verification_receipt(
            verification,
            signed,
            tmp_path / "wrong_pw_receipt.pdf",
            password=wrong_secret,
        )
    assert wrong_secret not in str(wrong_error.value)

    receipt = build_verification_receipt(
        verification,
        signed,
        tmp_path / "locked_receipt.pdf",
        password=PDF_PASSWORD,
    )
    text = _receipt_text(receipt)
    flat = " ".join(text.split())
    compact = "".join(text.split())
    assert verification.signature_field in flat
    assert hashlib.sha256(signed_bytes).hexdigest() in compact.lower()
    assert "Encrypted PDF" in flat
    assert "B-B" in flat
    assert PDF_PASSWORD not in flat
    assert PDF_PASSWORD.encode() not in receipt.read_bytes()
    assert signed.read_bytes() == signed_bytes

    details = collect_receipt_details(verification, signed, password=PDF_PASSWORD)
    assert details.encrypted is True
    assert PDF_PASSWORD not in repr(details)
    report = verify_qr_payload(
        signed,
        details.qr_payload,
        PDF_PASSWORD,
        policy=OFFLINE_POLICY,
    )
    assert report.scope == "file"
    assert report.encrypted is True
    assert report.file_hash_matches is True
    assert report.hash_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_valid is True
    assert report.verified is True


def test_receipt_rejects_output_colliding_with_signed_pdf(
    tmp_path: Path,
    signed_pdf: Path,
) -> None:
    signed_bytes = signed_pdf.read_bytes()
    before_entries = sorted(path.name for path in signed_pdf.parent.iterdir())

    with pytest.raises(VerificationReceiptError, match="differ from the signed PDF"):
        build_verification_receipt(
            verify_signed_output(signed_pdf),
            signed_pdf,
            signed_pdf,
        )
    alias = tmp_path / "alias_signed.pdf"
    alias.symlink_to(signed_pdf)
    with pytest.raises(VerificationReceiptError, match="differ from the signed PDF"):
        build_verification_receipt(
            verify_signed_output(signed_pdf),
            signed_pdf,
            alias,
        )

    assert signed_pdf.read_bytes() == signed_bytes
    assert sorted(path.name for path in signed_pdf.parent.iterdir()) == before_entries


def test_receipt_multipage_full_file_hash_and_one_page(
    tmp_path: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, _write_trust_ca(tmp_path, p12_signer))
    source = _make_pdf(tmp_path / "multipage.pdf", pages=3)
    signed = _sign_plain(source, tmp_path / "multipage_signed.pdf", p12_signer)
    signed_bytes = signed.read_bytes()
    verification = verify_signed_output(signed)
    assert verification.valid is True

    receipt = build_verification_receipt(verification, signed)
    assert receipt.name == "multipage_signed_receipt.pdf"
    text = _receipt_text(receipt)
    flat = " ".join(text.split())
    compact = "".join(text.split())
    assert hashlib.sha256(signed_bytes).hexdigest() in compact.lower()
    assert "Signature1" in flat

    details = collect_receipt_details(verification, signed)
    report = verify_qr_payload(signed, details.qr_payload, policy=OFFLINE_POLICY)
    assert report.verified is True
    assert report.file_hash_matches is True
    assert report.scope == "file"
    assert signed.read_bytes() == signed_bytes


def test_receipt_with_many_warnings_stays_one_page(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, _write_trust_ca(tmp_path, p12_signer))
    verification = verify_signed_output(signed_pdf)
    warnings = tuple(f"Warning {index}: " + ("long diagnostic detail " * 12) for index in range(40))
    compatible = SimpleNamespace(
        checked=True,
        signature_field=verification.signature_field,
        valid=verification.valid,
        trusted=verification.trusted,
        pades_level=verification.pades_level,
        status=verification.status,
        reasons=verification.reasons,
        warnings=warnings,
        error=None,
    )
    receipt = build_verification_receipt(
        compatible,
        signed_pdf,
        tmp_path / "many_warnings_receipt.pdf",
    )
    text = _receipt_text(receipt)
    flat = " ".join(text.split())
    assert "VERIFICATION CERTIFICATE" in flat.upper()
    assert "Signature1" in flat
    assert "omitted" in flat.lower()


@pytest.mark.parametrize(
    "status",
    [
        SignatureStatus.INTACT_UNTRUSTED,
        SignatureStatus.REVOKED,
        SignatureStatus.EXPIRED,
        SignatureStatus.INVALID,
    ],
)
def test_receipt_non_valid_statuses_never_claim_verified(
    tmp_path: Path,
    signed_pdf: Path,
    status: SignatureStatus,
) -> None:
    compatible = SimpleNamespace(
        checked=True,
        signature_field="Signature1",
        valid=True,
        trusted=False,
        pades_level=PAdESLevel.B_B,
        status=status,
        reasons=(f"Signature status is {status.value}",),
        warnings=(),
        error=None,
    )
    receipt = build_verification_receipt(
        compatible,
        signed_pdf,
        tmp_path / f"{status.value}_receipt.pdf",
    )
    flat = " ".join(_receipt_text(receipt).split())
    assert "NOT VERIFIED" in flat
    assert "VERIFIED" not in flat.replace("NOT VERIFIED", "")
    assert status.value in flat
    assert "NOT TRUSTED" in flat
    details = collect_receipt_details(compatible, signed_pdf)
    assert details.valid is False
    assert details.status == status


def test_receipt_checked_false_reports_not_checked_without_trust_claim(
    tmp_path: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_validator_trust(monkeypatch, _write_trust_ca(tmp_path, p12_signer))
    source = _make_encrypted_pdf(tmp_path / "unchecked_locked.pdf")
    signed = _sign_encrypted(
        source,
        tmp_path / "unchecked_locked_signed.pdf",
        p12_signer,
        monkeypatch,
    )
    verification = verify_signed_output(signed)
    assert verification.checked is False
    assert verification.valid is False
    assert verification.trusted is False
    assert verification.error == "password_required"

    receipt = build_verification_receipt(
        verification,
        signed,
        tmp_path / "unchecked_receipt.pdf",
        password=PDF_PASSWORD,
    )
    flat = " ".join(_receipt_text(receipt).split())
    assert flat.count("NOT CHECKED") >= 2
    assert "NOT TRUSTED" not in flat
    assert "NOT VERIFIED" not in flat
    assert "Signer certificate is not trusted" not in flat

    details = collect_receipt_details(verification, signed, password=PDF_PASSWORD)
    assert details.checked is False
    assert details.valid is False
    assert details.field_name == "Signature1"
    report = verify_qr_payload(
        signed,
        details.qr_payload,
        PDF_PASSWORD,
        policy=OFFLINE_POLICY,
    )
    assert report.scope == "file"
    assert report.file_hash_matches is True
    assert report.qr_matches_signature is True


def test_receipt_rejects_missing_named_field_even_with_explicit_metadata(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
) -> None:
    cert_fp = hashlib.sha256(p12_signer.signing_cert.dump()).hexdigest()
    compatible = SimpleNamespace(
        checked=True,
        signature_field="MissingField",
        valid=True,
        trusted=True,
        pades_level=PAdESLevel.B_B,
        status=SignatureStatus.VALID,
        reasons=(),
        warnings=(),
        error=None,
        certificate_fingerprint=cert_fp,
    )
    output = tmp_path / "missing_field_receipt.pdf"
    with pytest.raises(VerificationReceiptError, match="MissingField.*not found"):
        build_verification_receipt(compatible, signed_pdf, output)
    assert not output.exists()


def test_receipt_rejects_mismatched_explicit_fingerprint(
    tmp_path: Path,
    signed_pdf: Path,
    other_signer,
) -> None:
    other_fp = hashlib.sha256(other_signer.signing_cert.dump()).hexdigest()
    compatible = SimpleNamespace(
        checked=True,
        signature_field="Signature1",
        valid=True,
        trusted=True,
        pades_level=PAdESLevel.B_B,
        status=SignatureStatus.VALID,
        reasons=(),
        warnings=(),
        error=None,
        certificate_fingerprint=other_fp,
    )
    output = tmp_path / "wrong_fingerprint_receipt.pdf"
    with pytest.raises(VerificationReceiptError, match="fingerprint does not match"):
        build_verification_receipt(compatible, signed_pdf, output)
    assert not output.exists()

    invalid_fp = SimpleNamespace(
        checked=True,
        signature_field="Signature1",
        valid=True,
        trusted=True,
        pades_level=PAdESLevel.B_B,
        status=SignatureStatus.VALID,
        reasons=(),
        warnings=(),
        error=None,
        certificate_fingerprint="not-a-sha256-digest",
    )
    with pytest.raises(VerificationReceiptError, match="not a valid SHA-256 fingerprint"):
        build_verification_receipt(invalid_fp, signed_pdf, output)
    assert not output.exists()


def test_receipt_rejects_mismatched_explicit_certificate_bytes(
    tmp_path: Path,
    signed_pdf: Path,
    other_signer,
) -> None:
    compatible = SimpleNamespace(
        checked=True,
        signature_field="Signature1",
        valid=True,
        trusted=True,
        pades_level=PAdESLevel.B_B,
        status=SignatureStatus.VALID,
        reasons=(),
        warnings=(),
        error=None,
        certificate_bytes=other_signer.signing_cert.dump(),
    )
    output = tmp_path / "wrong_certificate_receipt.pdf"
    with pytest.raises(VerificationReceiptError, match="certificate does not match"):
        build_verification_receipt(compatible, signed_pdf, output)
    assert not output.exists()


def test_receipt_fails_explicitly_when_content_cannot_fit_one_page(
    tmp_path: Path,
    signed_pdf: Path,
) -> None:
    compatible = SimpleNamespace(
        checked=True,
        signature_field="Signature1",
        valid=True,
        trusted=True,
        pades_level=PAdESLevel.B_B,
        status=SignatureStatus.VALID,
        reasons=(),
        warnings=(),
        error=None,
        signer_name="X" * 20000,
    )
    output = tmp_path / "too_tall_receipt.pdf"
    with pytest.raises(VerificationReceiptError, match="does not fit on a single page"):
        build_verification_receipt(compatible, signed_pdf, output)
    assert not output.exists()


def test_extract_receipt_qr_payload_requires_complete_file_scope(
    tmp_path: Path,
    p12_signer,
) -> None:
    cert_der = p12_signer.signing_cert.dump()
    prefix_uri = encode_qr_payload(
        field_name="Signature1",
        cert_der=cert_der,
        scope="prefix",
        prefix=b"prefix bytes",
    )
    file_uri = encode_qr_payload(
        field_name="Signature1",
        cert_der=cert_der,
        scope="file",
        full_pdf=b"signed pdf bytes",
    )
    prefix_pdf = _make_text_pdf(tmp_path / "prefix_only.pdf", prefix_uri)
    assert extract_receipt_qr_payload(prefix_pdf) is None
    mixed_pdf = _make_text_pdf(tmp_path / "mixed_scope.pdf", f"{prefix_uri}\n{file_uri}")
    assert extract_receipt_qr_payload(mixed_pdf) == file_uri


def test_post_sign_verification_carries_trust_metadata_and_receipt_warnings(
    tmp_path: Path,
    signed_pdf: Path,
    p12_signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_dir = _write_trust_ca(tmp_path, p12_signer)
    _patch_validator_trust(monkeypatch, ca_dir)

    verification = verify_signed_output(signed_pdf)
    expected_anchor_fp = hashlib.sha256(p12_signer.signing_cert.dump()).hexdigest()

    assert verification.checked is True
    assert verification.valid is True
    assert verification.trusted is True
    assert verification.trust_anchor
    assert "Receipt Test Signer" in verification.trust_anchor
    assert verification.trust_anchor_fingerprint == expected_anchor_fp
    assert verification.timestamp_trusted is False

    receipt = build_verification_receipt(
        verification,
        signed_pdf,
        tmp_path / "enriched_receipt.pdf",
        warnings=("Signing warning alpha", "Signing warning alpha"),
    )
    with fitz.open(receipt) as receipt_doc:
        flat = " ".join(receipt_doc[0].get_text().split())
        compact = "".join(flat.split())

    assert "Receipt Test Signer" in flat
    assert "Trust anchor" in flat
    assert "not available" not in flat.split("Trust anchor", 1)[1].split("Signer certificate", 1)[0]
    assert expected_anchor_fp in compact.lower()
    assert "Timestamp trusted" in flat
    assert "no" in flat.lower()
    assert "Warning: Signing warning alpha" in flat
    assert "Trust anchor fingerprint (SHA-256)" in flat
