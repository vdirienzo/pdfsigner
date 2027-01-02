"""Tests for the ``verify-qr`` CLI command and optional QR image decoding."""

from __future__ import annotations

import io
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fitz
import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.writer import PdfFileWriter

from pdfsigner.cli.verify_qr import (
    QRImageDecodeUnavailableError,
    decode_qr_image,
)
from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.stamp.qr_payload import (
    build_prefix_payload,
    build_prefix_payload_from_file,
)
from pdfsigner.main import main
from tests.fixtures.test_certificates import create_basic_pkcs12

PDF_PASSWORD = "pdf-secret"  # noqa: S105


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


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("cli_qr_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


@pytest.fixture(autouse=True)
def _trust_p12_signer(p12_signer, tmp_path_factory, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    ca_dir = tmp_path_factory.mktemp("cli_qr_trusted_ca")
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


@pytest.fixture(autouse=True)
def _patch_signing(monkeypatch):
    settings = _settings()
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: settings,
    )
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)


def _create_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((40, 60), "CLI QR verification")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _create_encrypted_pdf(path: Path) -> Path:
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
    writer.encrypt("owner-secret", PDF_PASSWORD, perms=StandardPermissions.allow_everything())
    with path.open("wb") as output:
        writer.write(output)
    return path


def _signed_and_payload(tmp_path: Path, p12_signer, *, encrypted: bool = False):
    pdf = tmp_path / "source.pdf"
    if encrypted:
        _create_encrypted_pdf(pdf)
    else:
        _create_pdf(pdf)
    output = tmp_path / "signed.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        pdf,
        output_path=output,
        appearance=SignatureAppearance(visible=True, qr_enabled=True),
        template_override="",
        embed_ltv=False,
        password=PDF_PASSWORD if encrypted else None,
    )
    assert result.success is True, result.error
    payload = build_prefix_payload_from_file(
        result.field_name,
        p12_signer.signing_cert.dump(),
        pdf,
    )
    return output, payload


@pytest.fixture
def signed_fixture(tmp_path_factory, p12_signer):
    directory = tmp_path_factory.mktemp("cli_qr_signed")
    return _signed_and_payload(directory, p12_signer)


@pytest.fixture
def encrypted_signed_fixture(tmp_path_factory, p12_signer):
    directory = tmp_path_factory.mktemp("cli_qr_encrypted")
    return _signed_and_payload(directory, p12_signer, encrypted=True)


def test_verify_qr_help_options(capsys):
    with patch.object(sys, "argv", ["pdfsigner", "verify-qr", "--help"]):
        with pytest.raises(SystemExit) as exc_info:
            main()
    assert exc_info.value.code == 0
    output = capsys.readouterr().out
    assert "--payload" in output
    assert "--qr-image" in output
    assert "--password-stdin" in output
    assert "--password " not in output
    assert "--password=" not in output


def test_verify_qr_cli_valid_payload(signed_fixture, capsys):
    signed, payload = signed_fixture
    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "verify-qr", str(signed), "--payload", payload],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 0
    assert "QR matches signature: yes" in output
    assert "Signature valid: yes" in output
    assert "Signature trusted: yes" in output
    assert "Signature status: valid and trusted" in output
    assert "Note:" in output
    assert "QR matches signature" in output


def test_verify_qr_cli_wrong_field_reports_both_dimensions(signed_fixture, p12_signer, capsys):
    signed, _payload = signed_fixture
    wrong_payload = build_prefix_payload(
        "OtherField",
        p12_signer.signing_cert.dump(),
        _extract_unsigned_prefix(signed),
    )
    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "verify-qr", str(signed), "--payload", wrong_payload],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "QR matches signature: no" in output
    assert "Signature valid: no" in output
    assert "OtherField" in output


def _extract_unsigned_prefix(signed: Path) -> bytes:
    # The original input file is not stored next to the signed output; use a
    # reference signed fixture's matching prefix length by rebuilding from the
    # source PDF stored beside it.
    source = signed.with_name("source.pdf")
    return source.read_bytes()


def test_verify_qr_cli_legacy_and_invalid_payloads(signed_fixture, capsys):
    signed, _payload = signed_fixture
    with patch.object(
        sys,
        "argv",
        [
            "pdfsigner",
            "verify-qr",
            str(signed),
            "--payload",
            '{"hash":"0123456789abcdef...","signer":"Alice"',
        ],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "legacy" in output.lower()
    assert "unverifiable" in output.lower()

    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "verify-qr", str(signed), "--payload", "not-a-payload"],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "invalid QR payload" in output


def test_verify_qr_cli_requires_payload_or_image(signed_fixture, capsys):
    signed, payload = signed_fixture
    with patch.object(sys, "argv", ["pdfsigner", "verify-qr", str(signed)]):
        assert main() == 1
    assert "Provide a QR payload" in capsys.readouterr().out

    with patch.object(
        sys,
        "argv",
        [
            "pdfsigner",
            "verify-qr",
            str(signed),
            "--payload",
            payload,
            "--qr-image",
            str(signed.with_suffix(".png")),
        ],
    ):
        assert main() == 1
    assert "not both" in capsys.readouterr().out


def test_verify_qr_cli_decodes_optional_image(monkeypatch, signed_fixture, capsys):
    signed, payload = signed_fixture
    monkeypatch.setattr(
        "pdfsigner.cli.verify_qr.decode_qr_image",
        lambda path: payload,
    )
    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "verify-qr", str(signed), "--qr-image", str(signed.with_suffix(".png"))],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 0
    assert "QR matches signature: yes" in output


def test_verify_qr_cli_missing_qr_extra_is_graceful(monkeypatch, signed_fixture, capsys):
    signed, _payload = signed_fixture

    def unavailable(path):
        raise QRImageDecodeUnavailableError(
            "QR image decoding is unavailable: install the optional 'qr' extra (zxing-cpp)."
        )

    monkeypatch.setattr("pdfsigner.cli.verify_qr.decode_qr_image", unavailable)
    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "verify-qr", str(signed), "--qr-image", "qr.png"],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "optional 'qr' extra" in output
    assert "zxing-cpp" in output


def test_decode_qr_image_unavailable_without_zxing(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "zxingcpp", None)
    image = tmp_path / "qr.png"
    image.write_bytes(b"not relevant")
    with pytest.raises(QRImageDecodeUnavailableError) as exc_info:
        decode_qr_image(image)
    assert "qr" in str(exc_info.value).lower()
    assert "zxing-cpp" in str(exc_info.value)


def test_decode_qr_image_uses_zxingcpp(monkeypatch, tmp_path):
    from PIL import Image

    image_path = tmp_path / "qr.png"
    Image.new("RGB", (10, 10), "white").save(image_path)
    calls: list[object] = []

    class FakeResult:
        text = "pdfsigner://verify/1?f=Sig1&fp=x&n=0&h=y&scope=prefix"

    class FakeZXing:
        @staticmethod
        def read_barcodes(img):
            calls.append(img)
            return [FakeResult()]

    monkeypatch.setitem(sys.modules, "zxingcpp", FakeZXing)
    assert decode_qr_image(image_path) == FakeResult.text
    assert calls and calls[0].mode == "L"


def test_decode_qr_image_no_qr_found(monkeypatch, tmp_path):
    from PIL import Image

    image_path = tmp_path / "qr.png"
    Image.new("RGB", (10, 10), "white").save(image_path)

    class EmptyZXing:
        @staticmethod
        def read_barcodes(img):
            return []

    monkeypatch.setitem(sys.modules, "zxingcpp", EmptyZXing)
    with pytest.raises(Exception) as exc_info:
        decode_qr_image(image_path)
    assert "No QR code" in str(exc_info.value)


def test_verify_qr_cli_encrypted_password_stdin(encrypted_signed_fixture, monkeypatch, capsys):
    signed, payload = encrypted_signed_fixture
    argv = ["pdfsigner", "verify-qr", str(signed), "--payload", payload, "--password-stdin"]

    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{PDF_PASSWORD}\n"))
    with patch.object(sys, "argv", argv):
        code = main()
    output = capsys.readouterr().out
    assert code == 0
    assert "QR matches signature: yes" in output
    assert PDF_PASSWORD not in output

    monkeypatch.setattr(sys, "stdin", io.StringIO("wrong-password\n"))
    with patch.object(sys, "argv", argv):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "password" in output.lower()
    assert "wrong-password" not in output
    assert PDF_PASSWORD not in output

    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    with patch.object(sys, "argv", argv):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "password" in output.lower()
    assert PDF_PASSWORD not in output


def test_verify_qr_cli_encrypted_missing_password_non_interactive(
    encrypted_signed_fixture, monkeypatch, capsys
):
    signed, payload = encrypted_signed_fixture
    monkeypatch.setattr("pdfsigner.cli.verify_qr.prompt_validation_password", lambda *a, **k: None)
    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "verify-qr", str(signed), "--payload", payload],
    ):
        code = main()
    output = capsys.readouterr().out
    assert code == 1
    assert "password" in output.lower()
    assert "QR matches signature: no" in output
    assert PDF_PASSWORD not in output


@pytest.mark.parametrize("template", ["corporate", "with_qr"])
def test_sign_cli_qr_code_with_template_embeds_one_payload(
    tmp_path: Path, monkeypatch, p12_signer, template: str
) -> None:
    from pdfsigner.cli.sign import _sign_real
    from pdfsigner.core.signer.batch_manager import BatchManager
    from pdfsigner.core.signer.qr_verify import verify_qr_payload
    from pdfsigner.core.stamp import qr_generator
    from pdfsigner.core.validator.validation_context import ValidationPolicy

    source = _create_pdf(tmp_path / f"cli_template_{template}.pdf")
    original = source.read_bytes()
    settings = _settings(
        signature_template=template,
        default_visible=True,
        default_page="last",
        signature_width_mm=50,
        signature_height_mm=20,
        qr_enabled=False,
        qr_position="left",
    )
    monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)

    class FakeHandler:
        def initialize(self):
            pass

        def connect_token(self):
            pass

        def get_available_tokens(self):
            return ["Token"]

        def authenticate(self, pin):
            pass

        def close(self):
            pass

    class FakeSelector:
        def __init__(self, handler):
            pass

        def get_valid_certificates(self):
            return [
                SimpleNamespace(
                    display_name="Signer",
                    days_until_expiry=100,
                    is_expiring_soon=False,
                    info=SimpleNamespace(pkcs11_id=b"cert-id"),
                )
            ]

    class RealBatchManager(BatchManager):
        def __init__(self, handler, lta_handler):
            super().__init__(signer=p12_signer)

    monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
    monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
    monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", RealBatchManager)
    monkeypatch.setattr("pdfsigner.cli.sign.create_lta_handler_from_settings", lambda: None)
    monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
    monkeypatch.setattr(
        "pdfsigner.cli.sign.collect_pdf_passwords",
        lambda files, **kwargs: ({}, {}),
    )

    calls: list[str] = []
    original_generate = qr_generator.generate_qr_image

    def spy(data, *args, **kwargs):
        calls.append(data.to_uri() if hasattr(data, "to_uri") else str(data))
        return original_generate(data, *args, **kwargs)

    monkeypatch.setattr(qr_generator, "generate_qr_image", spy)
    args = SimpleNamespace(
        cert=None,
        page=None,
        visible=None,
        qr_code=True,
        reason=None,
        location=None,
        contact=None,
        overwrite=False,
        field=None,
        scan_phi=False,
    )

    assert _sign_real(args, [source]) == 0
    expected = build_prefix_payload("Signature1", p12_signer.signing_cert.dump(), original)
    assert calls == [expected]
    output = tmp_path / f"cli_template_{template}_signed.pdf"
    report = verify_qr_payload(
        output,
        expected,
        policy=ValidationPolicy(use_system_roots=False, allow_network=False),
    )
    assert report.qr_matches_signature is True
    assert report.signature_valid is True
    assert report.verified is True


def test_sign_cli_dry_run_qr_code_with_template_overlays_payload(
    tmp_path: Path, monkeypatch
) -> None:
    from pdfsigner.cli.sign import _sign_dry_run
    from pdfsigner.core.mock import MockBatchManager
    from pdfsigner.core.stamp import qr_generator

    source = _create_pdf(tmp_path / "dry_template.pdf")
    settings = _settings(
        signature_template="minimal",
        default_visible=True,
        default_page="last",
        signature_width_mm=50,
        signature_height_mm=20,
        qr_enabled=False,
        qr_position="left",
    )
    monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
    monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
    monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _s: None)
    original_init = MockBatchManager.__init__

    def fast_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.delay = 0.0

    monkeypatch.setattr(MockBatchManager, "__init__", fast_init)
    calls: list[str] = []
    original_generate = qr_generator.generate_qr_image

    def spy(data, *args, **kwargs):
        calls.append(data.to_uri() if hasattr(data, "to_uri") else str(data))
        return original_generate(data, *args, **kwargs)

    monkeypatch.setattr(qr_generator, "generate_qr_image", spy)
    args = SimpleNamespace(
        page=None,
        visible=None,
        qr_code=True,
        overwrite=True,
        field=None,
    )
    assert _sign_dry_run(args, [source]) == 0
    output = tmp_path / "dry_template_signed.pdf"
    assert output.exists()
    assert calls and calls[0].startswith("pdfsigner://verify/1?")
    assert not calls[0].startswith("{")


def _fake_signature_info(
    field_name: str,
    cert_der: bytes,
    status,
    *,
    status_message: str = "status message",
    revocation_status: str | None = None,
    revocation_message: str | None = None,
):
    from datetime import UTC, datetime

    from pdfsigner.core.validator.validator_types import (
        LTVInfo,
        PAdESLevel,
        SignatureInfo,
        SignatureStatus,
    )

    return SignatureInfo(
        signer_name="Test Signer",
        signer_email=None,
        signing_time=datetime.now(UTC),
        is_timestamp_valid=False,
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
        trusted=False,
        integrity_ok=status != SignatureStatus.INVALID,
    )


def test_verify_qr_cli_revoked_and_expired_fail_with_clear_message(
    signed_fixture, p12_signer, monkeypatch, capsys
):
    from pdfsigner.core.validator.validator_types import SignatureStatus, ValidationResult

    signed, payload = signed_fixture
    for status, expected_label, expected_code in (
        (SignatureStatus.REVOKED, "Signature status: revoked", "signature_revoked"),
        (
            SignatureStatus.EXPIRED,
            "Signature status: expired or not yet valid",
            "signature_expired",
        ),
    ):
        info = _fake_signature_info(
            "Signature1",
            p12_signer.signing_cert.dump(),
            status,
            status_message=f"status {status.value}",
            revocation_status="revoked" if status == SignatureStatus.REVOKED else None,
            revocation_message="Certificate revoked by CA"
            if status == SignatureStatus.REVOKED
            else None,
        )

        class FakeValidator:
            def __init__(self, *args, **kwargs):
                pass

            def validate(self, pdf_path, password=None, *, field_names=None):
                return ValidationResult(
                    file_path=Path(pdf_path),
                    is_signed=True,
                    signature_count=1,
                    all_valid=False,
                    all_trusted=False,
                    signatures=[info],
                )

        monkeypatch.setattr(
            "pdfsigner.core.signer.qr_verify.PDFValidator",
            FakeValidator,
        )
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "verify-qr", str(signed), "--payload", payload],
        ):
            code = main()
        output = capsys.readouterr().out
        assert code == 1
        assert "Signature valid: no" in output
        assert expected_label in output
        assert status.value in output.lower()
        assert "Revocation:" in output or status != SignatureStatus.REVOKED
        from pdfsigner.core.signer.qr_verify import verify_qr_payload

        report = verify_qr_payload(signed, payload)
        assert report.error_code == expected_code
        assert report.signature_valid is False
        assert report.verified is False
        assert report.status_message == f"status {status.value}"


def test_verify_qr_cli_spanish_locale_output(signed_fixture, capsys):
    from pdfsigner import i18n
    from pdfsigner.core.stamp.qr_payload import build_prefix_payload

    signed, _payload = signed_fixture
    source = signed.with_name("source.pdf")
    wrong_payload = build_prefix_payload("MissingField", b"x", source.read_bytes())
    previous = i18n._current_translation
    try:
        i18n.set_language("es")
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "verify-qr", str(signed), "--payload", wrong_payload],
        ):
            code = main()
    finally:
        i18n._current_translation = previous
    output = capsys.readouterr().out
    assert code == 1
    assert "El QR coincide con la firma: no" in output
    assert "Firma válida: no" in output
    assert "Campo de firma" in output
    assert "no encontrado" in output.lower()
