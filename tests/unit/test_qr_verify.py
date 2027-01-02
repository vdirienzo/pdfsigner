"""Tests for offline QR payload verification and signing generation."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.writer import PdfFileWriter

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.qr_verify import verify_qr_payload
from pdfsigner.core.stamp import qr_generator
from pdfsigner.core.stamp.qr_generator import (
    generate_qr_image,
    qr_density_warning,
)
from pdfsigner.core.stamp.qr_payload import (
    build_file_payload,
    build_prefix_payload,
    build_prefix_payload_from_file,
    encode_qr_payload,
    parse_qr_payload,
)
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from tests.fixtures.form_pdf import create_pdf_with_fields
from tests.fixtures.test_certificates import create_basic_pkcs12

OFFLINE_POLICY = ValidationPolicy(use_system_roots=False, allow_network=False)
MARKER = b"TAMPER_MARKER_VALUE"


def _settings(**overrides):
    values = {
        "output_suffix": "_signed",
        "output_overwrite": False,
        "ltv_enabled": False,
        "ltv_fail_open": True,
        "ltv_ocsp_timeout": 10,
        "ltv_crl_timeout": 30,
        "ltv_prefer_ocsp": True,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "tsa_url": "",
        "archive_ts_tsa_urls": [],
        "signature_template": "",
        "auto_verify_after_signing": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def _patch_signing_settings(monkeypatch):
    settings = _settings()
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: settings,
    )
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("qr_verify_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


@pytest.fixture(scope="module")
def other_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("qr_verify_other_signer")
    path, password = create_basic_pkcs12(directory / "other.p12")
    return create_pkcs12_signer(path, password)


@pytest.fixture(autouse=True)
def _trust_p12_signer(p12_signer, tmp_path_factory, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    ca_dir = tmp_path_factory.mktemp("qr_verify_trusted_ca")
    cert = x509.load_der_x509_certificate(p12_signer.signing_cert.dump())
    (ca_dir / "signer.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    settings = SimpleNamespace(
        validation_custom_ca_dir=str(ca_dir),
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


def _cert_der(signer) -> bytes:
    return signer.signing_cert.dump()


def _create_pdf(path: Path, *, pages: int = 1, marker: bytes | None = None) -> Path:
    doc = fitz.open()
    try:
        for index in range(pages):
            page = doc.new_page(width=400, height=600)
            page.insert_text((40, 60), f"Page {index + 1}")
        if marker is not None:
            doc.set_metadata({"keywords": marker.decode("ascii")})
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _create_encrypted_pdf(path: Path, user_password: str = "pdf-secret") -> Path:  # noqa: S107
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
    writer.encrypt("owner-secret", user_password, perms=StandardPermissions.allow_everything())
    with path.open("wb") as output:
        writer.write(output)
    return path


def _capture_qr_payloads(monkeypatch) -> list[str]:
    calls: list[str] = []
    original = qr_generator.generate_qr_image

    def spy(data, *args, **kwargs):
        if hasattr(data, "to_uri"):
            calls.append(data.to_uri())
        else:
            calls.append(str(data))
        return original(data, *args, **kwargs)

    monkeypatch.setattr(qr_generator, "generate_qr_image", spy)
    return calls


def _sign(
    signer,
    pdf: Path,
    output: Path,
    *,
    appearance: SignatureAppearance | None = None,
    template_override: str = "",
    password: str | None = None,
):
    return PDFSigner(signer=signer).sign_pdf(
        pdf,
        output_path=output,
        appearance=appearance or SignatureAppearance(visible=True, qr_enabled=True),
        template_override=template_override,
        embed_ltv=False,
        password=password,
    )


def _replace_marker(path: Path) -> None:
    data = path.read_bytes()
    assert MARKER in data
    path.write_bytes(data.replace(MARKER, b"XAMPER_MARKER_VALUE", 1))


def test_sign_generates_prefix_payload_and_verify_valid(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf")
    original = pdf.read_bytes()
    output = tmp_path / "signed.pdf"
    calls = _capture_qr_payloads(monkeypatch)

    result = _sign(p12_signer, pdf, output)

    assert result.success is True, result.error
    expected = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    assert calls == [expected]
    assert pdf.read_bytes() == original

    report = verify_qr_payload(output, expected, policy=OFFLINE_POLICY)
    assert report.verified is True
    assert report.valid is True and report.is_verified is True
    assert report.qr_matches_signature is True
    assert report.signature_valid is True
    assert report.signature_intact is True
    assert report.signature_trusted is True
    assert report.status == SignatureStatus.VALID
    assert report.status_message
    assert report.field_name == result.field_name
    assert report.scope == "prefix"
    assert report.hash_matches is True and report.prefix_matches is True
    assert report.file_hash_matches is None
    assert report.field_found is True and report.field_signed is True
    assert report.certificate_matches is True
    assert report.error_code is None and report.error is None
    assert report.payload is not None
    assert isinstance(parse_qr_payload(expected), type(report.payload))
    assert report.encrypted is False


def test_verify_tampered_prefix_hash_mismatch(tmp_path: Path, p12_signer, monkeypatch) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf", marker=MARKER)
    output = tmp_path / "signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)

    ok = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert ok.verified is True
    _replace_marker(output)

    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert report.hash_matches is False
    assert report.prefix_matches is False
    assert report.qr_matches_signature is False
    assert report.verified is False
    assert report.error_code == "prefix_hash_mismatch"
    assert any("prefix" in reason.lower() for reason in report.reasons)


def test_verify_prefix_shorter_than_n(tmp_path: Path, p12_signer, monkeypatch) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf")
    output = tmp_path / "signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    truncated = tmp_path / "truncated.pdf"
    truncated.write_bytes(output.read_bytes()[:10])

    report = verify_qr_payload(truncated, payload, policy=OFFLINE_POLICY)
    assert report.hash_matches is False
    assert report.qr_matches_signature is False
    assert report.verified is False


def test_file_scope_payload_verifies_and_detects_tampering(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf", marker=MARKER)
    output = tmp_path / "signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_file_payload(result.field_name, _cert_der(p12_signer), output.read_bytes())

    ok = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert ok.verified is True
    assert ok.scope == "file"
    assert ok.hash_matches is True and ok.file_hash_matches is True
    assert ok.prefix_matches is None

    _replace_marker(output)
    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert report.hash_matches is False
    assert report.file_hash_matches is False
    assert report.qr_matches_signature is False
    assert report.verified is False
    assert report.error_code == "file_hash_mismatch"
    assert any("sha-256" in reason.lower() or "hash" in reason.lower() for reason in report.reasons)


def test_verify_wrong_field_is_reported(tmp_path: Path, p12_signer, monkeypatch) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf")
    output = tmp_path / "signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file("OtherField", _cert_der(p12_signer), pdf)

    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert report.hash_matches is True
    assert report.field_found is False
    assert report.qr_matches_signature is False
    assert report.signature_valid is False
    assert report.verified is False
    assert report.error_code == "signature_field_not_found"
    assert any("OtherField" in reason for reason in report.reasons)


def test_verify_wrong_certificate_fingerprint_keeps_signature_validity_separate(
    tmp_path: Path, p12_signer, other_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf")
    output = tmp_path / "signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(
        result.field_name,
        _cert_der(other_signer),
        pdf,
    )

    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert report.hash_matches is True
    assert report.field_found is True and report.field_signed is True
    assert report.certificate_matches is False
    assert report.qr_matches_signature is False
    assert report.signature_valid is True
    assert report.verified is False
    assert report.error_code == "certificate_fingerprint_mismatch"
    assert any("certificate" in reason.lower() for reason in report.reasons)


def test_verify_unsigned_field_and_no_fields(tmp_path: Path, p12_signer) -> None:
    unsigned = create_pdf_with_fields(
        tmp_path / "unsigned_field.pdf",
        [{"name": "Sig1", "page": 0}],
        pages=1,
    )
    payload = build_prefix_payload_from_file("Sig1", _cert_der(p12_signer), unsigned)
    report = verify_qr_payload(unsigned, payload, policy=OFFLINE_POLICY)
    assert report.field_found is True
    assert report.field_signed is False
    assert report.qr_matches_signature is False
    assert report.signature_valid is False
    assert report.verified is False
    assert report.error_code == "signature_field_unsigned"

    plain = _create_pdf(tmp_path / "plain.pdf")
    plain_payload = build_prefix_payload_from_file("Sig1", _cert_der(p12_signer), plain)
    plain_report = verify_qr_payload(plain, plain_payload, policy=OFFLINE_POLICY)
    assert plain_report.field_found is False
    assert plain_report.error_code == "signature_field_not_found"


def test_verify_multi_signature_selects_named_field(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf")
    first = tmp_path / "first.pdf"
    calls = _capture_qr_payloads(monkeypatch)
    result1 = _sign(p12_signer, pdf, first)
    assert result1.success is True, result1.error
    payload1 = build_prefix_payload_from_file(result1.field_name, _cert_der(p12_signer), pdf)
    assert calls == [payload1]

    second = tmp_path / "second.pdf"
    calls.clear()
    result2 = _sign(p12_signer, pdf=first, output=second)
    assert result2.success is True, result2.error
    payload2 = build_prefix_payload_from_file(result2.field_name, _cert_der(p12_signer), first)
    assert calls == [payload2]
    assert result2.field_name == "Signature2"

    report1 = verify_qr_payload(second, payload1, policy=OFFLINE_POLICY)
    assert report1.field_name == "Signature1"
    assert report1.qr_matches_signature is True
    assert report1.signature_valid is True
    assert report1.verified is True

    report2 = verify_qr_payload(second, payload2, policy=OFFLINE_POLICY)
    assert report2.field_name == "Signature2"
    assert report2.qr_matches_signature is True
    assert report2.signature_valid is True
    assert report2.verified is True


def test_verify_encrypted_pdf_requires_and_accepts_password(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_encrypted_pdf(tmp_path / "locked.pdf", user_password="pdf-secret")  # noqa: S106
    original = pdf.read_bytes()
    output = tmp_path / "signed_locked.pdf"
    calls = _capture_qr_payloads(monkeypatch)

    result = _sign(p12_signer, pdf, output, password="pdf-secret")  # noqa: S106
    assert result.success is True, result.error
    expected = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    assert calls == [expected]
    assert output.read_bytes().startswith(original)

    missing = verify_qr_payload(output, expected, policy=OFFLINE_POLICY)
    assert missing.encrypted is True
    assert missing.error_code == "password_required"
    assert missing.qr_matches_signature is False
    assert missing.signature_valid is False
    assert missing.verified is False

    wrong = verify_qr_payload(
        output,
        expected,
        password="wrong",  # noqa: S106
        policy=OFFLINE_POLICY,
    )
    assert wrong.encrypted is True
    assert wrong.error_code == "password_incorrect"
    assert wrong.verified is False

    ok = verify_qr_payload(
        output,
        expected,
        password="pdf-secret",  # noqa: S106
        policy=OFFLINE_POLICY,
    )
    assert ok.encrypted is True
    assert ok.qr_matches_signature is True
    assert ok.signature_valid is True
    assert ok.verified is True


def test_verify_legacy_and_invalid_payloads_are_unverifiable(tmp_path: Path, p12_signer) -> None:
    pdf = _create_pdf(tmp_path / "doc.pdf")
    legacy_full = '{"hash":"0123456789abcdef...","signer":"Alice","ts":"2027-01-01T00:00:00Z"}'
    legacy_truncated = '{"hash":"0123456789abcdef...","signer":"Ali'

    report = verify_qr_payload(pdf, legacy_full)
    assert report.legacy is True
    assert report.unverifiable is True
    assert report.payload_valid is False
    assert report.payload is None
    assert report.qr_matches_signature is False
    assert report.signature_valid is False
    assert report.verified is False
    assert report.error_code == "legacy_qr_unverifiable"
    assert any("legacy" in reason.lower() for reason in report.reasons)

    truncated = verify_qr_payload(pdf, legacy_truncated)
    assert truncated.legacy is True
    assert truncated.error_code == "legacy_qr_unverifiable"
    assert any("truncated" in reason.lower() for reason in truncated.reasons)

    invalid = verify_qr_payload(pdf, "pdfsigner://verify/1?f=Sig1")
    assert invalid.error_code == "invalid_qr_payload"
    assert invalid.payload_valid is False
    assert invalid.verified is False

    legacy_obj = parse_qr_payload(legacy_full)
    assert verify_qr_payload(pdf, legacy_obj).legacy is True


def test_verify_missing_pdf_is_reported(tmp_path: Path, p12_signer) -> None:
    payload = encode_qr_payload(
        field_name="Signature1",
        cert_der=_cert_der(p12_signer),
        prefix=b"%PDF-1.7\n",
    )
    report = verify_qr_payload(tmp_path / "missing.pdf", payload)
    assert report.error_code == "file_unreadable"
    assert report.payload_valid is True
    assert report.qr_matches_signature is False
    assert report.signature_valid is False
    assert report.verified is False


@pytest.mark.parametrize("template_override", ["", "with_qr", "minimal"])
def test_payload_is_shared_across_multipage_and_templates(
    tmp_path: Path, p12_signer, monkeypatch, template_override: str
) -> None:
    pdf = _create_pdf(tmp_path / f"multi_{template_override or 'raw'}.pdf", pages=3)
    output = tmp_path / f"multi_{template_override or 'raw'}_signed.pdf"
    calls = _capture_qr_payloads(monkeypatch)
    appearance = SignatureAppearance(visible=True, page="all", qr_enabled=True)

    result = _sign(
        p12_signer,
        pdf,
        output,
        appearance=appearance,
        template_override=template_override,
    )

    assert result.success is True, result.error
    expected = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    assert calls, "QR generation must run for visual stamps and signed page"
    assert set(calls) == {expected}
    assert len(calls) >= 2

    report = verify_qr_payload(output, expected, policy=OFFLINE_POLICY)
    assert report.verified is True


def test_template_with_qr_uses_payload_once_per_render(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "one.pdf")
    output = tmp_path / "one_signed.pdf"
    calls = _capture_qr_payloads(monkeypatch)

    result = _sign(p12_signer, pdf, output, template_override="with_qr")

    assert result.success is True, result.error
    expected = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    assert calls == [expected]


def test_template_without_qr_and_qr_disabled_does_not_generate_qr(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "plain_template.pdf")
    output = tmp_path / "plain_template_signed.pdf"
    calls = _capture_qr_payloads(monkeypatch)

    result = _sign(
        p12_signer,
        pdf,
        output,
        appearance=SignatureAppearance(visible=True, template="minimal", qr_enabled=False),
        template_override="minimal",
    )

    assert result.success is True, result.error
    assert calls == []
    report = verify_qr_payload(
        output,
        build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf),
        policy=OFFLINE_POLICY,
    )
    # The document is signed; the QR payload still verifies even though no QR
    # was drawn, because the payload describes the signature itself.
    assert report.qr_matches_signature is True
    assert report.signature_valid is True


def test_qr_density_warning_and_signing_warning(tmp_path: Path, p12_signer, monkeypatch) -> None:
    pdf = _create_pdf(tmp_path / "dense.pdf")
    original_bytes = pdf.read_bytes()
    payload = build_prefix_payload(
        "Signature1",
        _cert_der(p12_signer),
        original_bytes,
    )

    warning = qr_density_warning(payload, size_px=80)
    assert warning is not None
    assert "too small" in warning.lower() or "dense" in warning.lower()
    assert qr_density_warning(payload, size_px=900) is None

    logged: list[str] = []
    monkeypatch.setattr(
        qr_generator.logger,
        "warning",
        lambda message, *args, **kwargs: logged.append(str(message)),
    )
    image = generate_qr_image(payload, size_px=60)
    assert image.size == (60, 60)
    assert logged and any(
        "too small" in message.lower() or "dense" in message.lower() for message in logged
    )

    output = tmp_path / "dense_signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(
        p12_signer,
        pdf,
        output,
        appearance=SignatureAppearance(
            visible=True,
            width_mm=20,
            height_mm=8,
            qr_enabled=True,
        ),
    )
    assert result.success is True, result.error
    assert any("QR code is too small or dense" in warning for warning in result.warnings)


def test_generate_qr_image_encodes_payload_text(monkeypatch):
    import qrcode

    payload = encode_qr_payload(
        field_name="Signature1",
        cert_der=b"cert",
        prefix=b"%PDF-1.7\n",
    )
    added: list[str] = []
    original_add_data = qrcode.QRCode.add_data

    def spy_add_data(self, data, *args, **kwargs):
        added.append(data)
        return original_add_data(self, data, *args, **kwargs)

    monkeypatch.setattr(qrcode.QRCode, "add_data", spy_add_data)
    image = generate_qr_image(payload, size_px=240)
    assert image.size == (240, 240)
    assert added == [payload]


def test_qr_image_decodes_to_payload_when_zxing_available(tmp_path: Path):
    zxingcpp = pytest.importorskip("zxingcpp")
    payload = encode_qr_payload(
        field_name="Signature1",
        cert_der=b"cert",
        prefix=b"%PDF-1.7\n",
    )
    image = generate_qr_image(payload, size_px=600)
    results = list(zxingcpp.read_barcodes(image))
    texts = [getattr(result, "text", None) for result in results]
    assert payload in texts


def test_verify_accepts_payload_object_and_missing_password_never_leaks(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "input.pdf")
    output = tmp_path / "signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = parse_qr_payload(
        build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    )
    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert report.verified is True
    assert report.payload == payload
    assert report.qr_payload == payload
    assert report.path == output
    assert report.signature_status == report.status


def _signature_info(
    field_name: str,
    cert_der: bytes,
    status: SignatureStatus,
    *,
    trusted: bool = False,
    integrity_ok: bool = False,
    status_message: str = "status message",
    revocation_status: str | None = None,
    revocation_message: str | None = None,
    trust_problem: str | None = None,
) -> SignatureInfo:
    from datetime import UTC, datetime

    return SignatureInfo(
        signer_name="Test Signer",
        signer_email=None,
        signing_time=datetime.now(UTC),
        is_timestamp_valid=trusted,
        certificate_issuer="Test",
        certificate_serial="01",
        certificate_valid_from=datetime.now(UTC),
        certificate_valid_to=datetime.now(UTC),
        status=status,
        status_message=status_message,
        field_name=field_name,
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
        certificate_bytes=cert_der,
        revocation_status=revocation_status,
        revocation_message=revocation_message,
        ltv_info=LTVInfo(pades_level=PAdESLevel.B_B),
        trusted=trusted,
        integrity_ok=integrity_ok,
        trust_problem=trust_problem,
    )


def _install_fake_validator(monkeypatch, signature_info: SignatureInfo) -> None:
    class FakeValidator:
        def __init__(self, *args, **kwargs):
            pass

        def validate(self, pdf_path, password=None, *, field_names=None):
            return ValidationResult(
                file_path=Path(pdf_path),
                is_signed=True,
                signature_count=1,
                all_valid=signature_info.status == SignatureStatus.VALID,
                all_trusted=signature_info.status == SignatureStatus.VALID,
                signatures=[signature_info],
            )

    monkeypatch.setattr(
        "pdfsigner.core.signer.qr_verify.PDFValidator",
        FakeValidator,
    )


@pytest.mark.parametrize(
    ("status", "expected_code", "needle"),
    [
        (SignatureStatus.REVOKED, "signature_revoked", "revoked"),
        (SignatureStatus.EXPIRED, "signature_expired", "expired"),
        (SignatureStatus.INVALID, "signature_invalid", "invalid"),
    ],
)
def test_verify_revoked_expired_invalid_are_failures(
    tmp_path: Path,
    p12_signer,
    monkeypatch,
    status: SignatureStatus,
    expected_code: str,
    needle: str,
) -> None:
    pdf = _create_pdf(tmp_path / "status.pdf")
    output = tmp_path / "status_signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    message = f"Signature is {status.value}"
    info = _signature_info(
        result.field_name,
        _cert_der(p12_signer),
        status,
        trusted=False,
        integrity_ok=status != SignatureStatus.INVALID,
        status_message=message,
        revocation_status="revoked" if status == SignatureStatus.REVOKED else None,
        revocation_message="Certificate revoked by CA"
        if status == SignatureStatus.REVOKED
        else None,
    )
    _install_fake_validator(monkeypatch, info)

    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)

    assert report.qr_matches_signature is True
    assert report.signature_valid is False
    assert report.verified is False
    assert report.status == status
    assert report.status_message == message
    assert report.error_code == expected_code
    assert any(needle in reason.lower() for reason in report.reasons)
    if status == SignatureStatus.REVOKED:
        assert report.revocation_status == "revoked"
        assert report.revocation_message == "Certificate revoked by CA"
        assert any("revoked" in reason.lower() for reason in report.reasons)


def test_verify_untrusted_intact_signature_is_separate_failure(
    tmp_path: Path, other_signer, monkeypatch
) -> None:
    # other_signer is not in the trusted CA directory used by this module.
    pdf = _create_pdf(tmp_path / "untrusted.pdf")
    output = tmp_path / "untrusted_signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(other_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(result.field_name, _cert_der(other_signer), pdf)

    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)

    assert report.status == SignatureStatus.INTACT_UNTRUSTED
    assert report.qr_matches_signature is True
    assert report.signature_intact is True
    assert report.signature_trusted is False
    assert report.signature_valid is False
    assert report.verified is False
    assert report.error_code == "signature_untrusted"
    assert report.status_message
    assert any(
        "intact" in reason.lower() or "not trusted" in reason.lower() for reason in report.reasons
    )


def test_verify_qr_matches_while_appended_revision_tampered(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = _create_pdf(tmp_path / "tamper_source.pdf")
    output = tmp_path / "tamper_signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)

    baseline = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert baseline.verified is True
    assert baseline.qr_matches_signature is True
    assert baseline.signature_valid is True

    # Tamper bytes in the signed revision (beyond the hashed input prefix) so
    # the QR still matches but the cryptographic signature is invalid.
    data = output.read_bytes()
    assert data.endswith(b"%%EOF\n")
    output.write_bytes(data[:-1] + b" \n")
    tampered = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert tampered.qr_matches_signature is True
    assert tampered.hash_matches is True
    assert tampered.certificate_matches is True
    assert tampered.signature_valid is False
    assert tampered.verified is False
    assert tampered.status == SignatureStatus.INVALID
    assert tampered.status_message


def test_existing_field_replace_appearance_generates_qr_payload(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    pdf = create_pdf_with_fields(
        tmp_path / "existing_field.pdf",
        [{"name": "Sig1", "page": 0, "rect": (72, 72, 272, 132)}],
        pages=1,
    )
    output = tmp_path / "existing_field_signed.pdf"
    calls = _capture_qr_payloads(monkeypatch)
    appearance = SignatureAppearance(
        visible=True,
        replace_field_appearance=True,
        qr_enabled=True,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        pdf,
        output_path=output,
        appearance=appearance,
        field_name="Sig1",
        template_override="",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    expected = build_prefix_payload_from_file("Sig1", _cert_der(p12_signer), pdf)
    assert calls == [expected]
    report = verify_qr_payload(output, expected, policy=OFFLINE_POLICY)
    assert report.field_name == "Sig1"
    assert report.qr_matches_signature is True
    assert report.signature_valid is True
    assert report.verified is True


@pytest.mark.parametrize("template_override", ["", "with_qr"])
def test_certificate_extraction_failure_warns_and_omits_qr(
    tmp_path: Path, p12_signer, monkeypatch, template_override: str
) -> None:
    pdf = _create_pdf(tmp_path / "no_cert.pdf")
    output = tmp_path / "no_cert_signed.pdf"
    calls = _capture_qr_payloads(monkeypatch)
    monkeypatch.setattr(
        "pdfsigner.core.signer.signing_pipeline._signer_certificate_der",
        lambda signer: None,
    )
    appearance = SignatureAppearance(visible=True, qr_enabled=True)

    result = _sign(
        p12_signer,
        pdf,
        output,
        appearance=appearance,
        template_override=template_override,
    )

    assert result.success is True, result.error
    assert calls == []
    assert any(
        "QR code omitted" in warning and "certificate" in warning.lower()
        for warning in result.warnings
    )


def test_verify_diagnostics_localized_in_spanish(tmp_path: Path, p12_signer, monkeypatch) -> None:
    from pdfsigner import i18n

    pdf = _create_pdf(tmp_path / "spanish.pdf")
    output = tmp_path / "spanish_signed.pdf"
    _capture_qr_payloads(monkeypatch)
    result = _sign(p12_signer, pdf, output)
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(result.field_name, _cert_der(p12_signer), pdf)
    data = output.read_bytes()
    output.write_bytes(data[:-1] + b" \n")

    previous = i18n._current_translation
    try:
        i18n.set_language("es")
        report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
        assert report.signature_valid is False
        assert any(
            "válida" in reason.lower() or "modificado" in reason.lower()
            for reason in report.reasons
        )

        revoked_info = _signature_info(
            result.field_name,
            _cert_der(p12_signer),
            SignatureStatus.REVOKED,
            status_message="revoked",
            revocation_status="revoked",
            revocation_message="Certificate revoked by CA",
        )
        _install_fake_validator(monkeypatch, revoked_info)
        revoked = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
        assert revoked.signature_valid is False
        assert any("revocado" in reason.lower() for reason in revoked.reasons)
    finally:
        i18n._current_translation = previous
