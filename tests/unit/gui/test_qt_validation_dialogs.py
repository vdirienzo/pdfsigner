"""Tests for the PySide6 validation, certificate and export dialogs."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PySide6.QtWidgets import QApplication, QLabel

from pdfsigner.core.argentina import (
    ArgentineValidationResult,
    ArgentineValidationStatus,
)
from pdfsigner.core.certificate import X509Parser
from pdfsigner.core.types.report_format import ReportFormat
from pdfsigner.core.validator.validator_types import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.dialogs import export_report_dialog as export_module
from pdfsigner.gui.dialogs import validation_dialog as validation_module
from pdfsigner.gui.dialogs.certificate_details_dialog import (
    CertificateDetailsDialog,
    format_thumbprint,
)
from pdfsigner.gui.dialogs.export_report_dialog import ExportReportDialog
from pdfsigner.gui.dialogs.validation_dialog import (
    ValidationDialog,
    ValidationResultDialog,
    show_validation_result,
)

pytestmark = pytest.mark.gui


@pytest.fixture(scope="module")
def cert_der() -> bytes:
    """Generate a self-signed DER certificate with rich extensions."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Test Org"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Signing Unit"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test Signer"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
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
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("signer.example.com"),
                    x509.RFC822Name("signer@example.com"),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[
                            x509.UniformResourceIdentifier("http://crl.example.com/test.crl")
                        ],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier("http://ocsp.example.com"),
                    )
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def make_signature(**overrides) -> SignatureInfo:
    defaults = {
        "signer_name": "Alice Signer",
        "signer_email": "alice@example.com",
        "signing_time": datetime(2024, 5, 6, 14, 30),
        "is_timestamp_valid": True,
        "certificate_issuer": "Test CA",
        "certificate_serial": "ABC123",
        "certificate_valid_from": datetime(2023, 1, 1),
        "certificate_valid_to": datetime(2026, 1, 1),
        "status": SignatureStatus.VALID,
        "status_message": "Signature is valid",
        "field_name": "Signature1",
        "covers_whole_document": True,
        "is_modification_allowed": False,
        "page_number": 1,
    }
    defaults.update(overrides)
    if "trusted" not in overrides:
        defaults["trusted"] = defaults["status"] == SignatureStatus.VALID
    if "integrity_ok" not in overrides:
        defaults["integrity_ok"] = defaults["status"] != SignatureStatus.INVALID
    if "timestamp_trusted" not in overrides:
        defaults["timestamp_trusted"] = (
            bool(defaults["is_timestamp_valid"]) and defaults["status"] == SignatureStatus.VALID
        )
    return SignatureInfo(**defaults)


def make_result(**overrides) -> ValidationResult:
    signatures = overrides.pop("signatures", [make_signature()])
    all_valid = overrides.pop("all_valid", True)
    all_trusted = overrides.pop(
        "all_trusted",
        bool(all_valid) and all(sig.trusted for sig in signatures),
    )
    defaults = {
        "file_path": Path("/documents/sample.pdf"),
        "is_signed": True,
        "signature_count": len(signatures),
        "all_valid": all_valid,
        "all_trusted": all_trusted,
        "signatures": signatures,
        "error": None,
    }
    defaults.update(overrides)
    return ValidationResult(**defaults)


@pytest.fixture
def sample_result() -> ValidationResult:
    return make_result()


# ---------------------------------------------------------------------------
# ValidationDialog
# ---------------------------------------------------------------------------
def test_validation_dialog_none_result_shows_neutral_empty_state(qapp):
    dialog = ValidationDialog(result=None)

    assert dialog.windowTitle() == "Signature Validation"
    assert dialog.isModal()
    assert dialog.state == "empty"
    assert dialog.error_label is None
    assert dialog.unsigned_label is None
    assert dialog.empty_title is not None
    assert dialog.empty_title.text() == "Not validated yet"
    assert dialog.empty_label is not None
    assert "validate" in dialog.empty_label.text().lower()
    assert isinstance(dialog.empty_icon, IconLabel)
    assert dialog.empty_icon.accessibleName() != ""
    assert dialog.empty_icon.styleSheet() == ""
    assert dialog.export_button is None
    assert dialog.close_button.text() == "Close"


def test_validation_dialog_error_result_shows_message_and_hides_export(qapp):
    result = ValidationResult(
        file_path=Path("/documents/broken.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error="Corrupt PDF structure",
    )
    dialog = ValidationDialog(result=result)

    assert dialog.state == "error"
    assert dialog.error_label is not None
    assert "Error validating document" in dialog.error_label.text()
    assert "Corrupt PDF structure" in dialog.error_label.text()
    assert dialog.empty_label is None
    assert dialog.export_button is None
    assert dialog.signature_cards == []


def test_validation_dialog_encrypted_password_required_state(qapp):
    result = ValidationResult(
        file_path=Path("/documents/locked.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error="PDF is encrypted and requires a password",
        error_code="password_required",
        encrypted=True,
    )
    dialog = ValidationDialog(result=result)

    assert dialog.state == "encrypted"
    assert dialog.encrypted_title is not None
    assert dialog.encrypted_title.text() == "Encrypted PDF"
    assert dialog.encrypted_label is not None
    text = dialog.encrypted_label.text()
    assert "encrypted" in text.lower()
    assert "password" in text.lower()
    assert "owner" not in text.lower()
    assert dialog.error_label is dialog.encrypted_label
    assert dialog.export_button is None


def test_validation_dialog_encrypted_incorrect_password_state(qapp):
    result = ValidationResult(
        file_path=Path("/documents/locked.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error="PDF password is incorrect",
        error_code="password_incorrect",
        encrypted=True,
    )
    dialog = ValidationDialog(result=result)

    assert dialog.state == "encrypted"
    assert dialog.encrypted_label is not None
    text = dialog.encrypted_label.text()
    assert "incorrect" in text.lower()
    assert "owner" not in text.lower()


def test_validation_dialog_unsigned_encrypted_document_shows_encrypted_indicator(qapp):
    result = ValidationResult(
        file_path=Path("/documents/encrypted.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=True,
        signatures=[],
        error=None,
        encrypted=True,
    )
    dialog = ValidationDialog(result=result)

    assert dialog.state == "unsigned"
    assert dialog.encrypted_label is not None
    assert "encrypted" in dialog.encrypted_label.text().lower()


def test_validation_dialog_unsigned_document(qapp):
    result = ValidationResult(
        file_path=Path("/documents/unsigned.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error=None,
    )
    dialog = ValidationDialog(result=result)

    assert dialog.state == "unsigned"
    assert dialog.unsigned_label is not None
    assert dialog.unsigned_label.text() == "This document has no digital signatures."
    assert dialog.error_label is None
    assert dialog.empty_label is None
    assert dialog.export_button is None
    assert dialog.signature_cards == []


def test_validation_dialog_signed_valid_renders_all_details(qapp, cert_der, monkeypatch):
    compliance = ArgentineValidationResult(
        status=ArgentineValidationStatus.VALID,
        certifier=SimpleNamespace(name="AFIP"),
        has_legal_validity=True,
        algorithm_compliant=True,
        issues=[],
        recommendations=[],
    )
    signature = make_signature(
        certificate_bytes=cert_der,
        ltv_info=LTVInfo(pades_level=PAdESLevel.B_LT),
        revocation_status="valid",
        revocation_message="OCSP good",
        eidas_level="QES",
        eidas_tsp_name="ACME TSP",
        argentine_compliance_result=compliance,
    )
    result = make_result(signatures=[signature], signature_count=1, all_valid=True)

    dialog = ValidationDialog(result=result)

    assert dialog.state == "signatures"
    assert dialog.summary_label is not None
    assert dialog.summary_label.text() == "All signatures are valid and trusted (1)"
    assert isinstance(dialog.summary_icon, IconLabel)
    assert dialog.summary_icon.accessibleName() != ""
    assert dialog.summary_icon.styleSheet() == ""
    assert dialog.file_label is not None
    assert "sample.pdf" in dialog.file_label.text()
    assert dialog.export_button is not None
    assert dialog.export_button.text() == "Export Report"
    assert not dialog.export_button.icon().isNull()
    assert dialog.export_button.accessibleName() != ""
    assert len(dialog.signature_cards) == 1
    assert dialog.scroll_area is not None

    card = dialog.signature_cards[0]
    texts = "\n".join(label.text() for label in card.findChildren(QLabel))
    assert "Alice Signer" in texts
    assert "06/05/2024 14:30" in texts
    assert "Signature is valid" in texts
    assert "Issuer: Test CA" in texts
    assert "Covers entire document" in texts
    assert "PAdES B-LT" in texts
    assert "Revocation Status" in texts
    assert "OCSP good" in texts
    assert "eIDAS Level: QES" in texts
    assert "eIDAS TSP: ACME TSP" in texts
    assert "Argentine Compliance (Ley 25.506)" in texts
    assert "AFIP" in texts
    assert "Legal validity: Yes" in texts

    status_icon = card.findChild(QLabel, "signatureStatusIcon")
    assert isinstance(status_icon, IconLabel)
    assert status_icon.text() == ""
    assert status_icon.property("status") == "valid"
    assert status_icon.accessibleName() != ""
    assert not status_icon.pixmap().isNull()

    revocation_label = card.findChild(QLabel, "revocationStatus")
    assert revocation_label is not None
    assert revocation_label.property("revocationStatus") == "valid"

    # View Certificate opens CertificateDetailsDialog with the certificate bytes.
    created: dict[str, object] = {}

    class FakeCertDialog:
        def __init__(self, parent=None, cert_bytes=None):
            created["parent"] = parent
            created["cert_bytes"] = cert_bytes

        def show(self):
            created["shown"] = True

    monkeypatch.setattr(validation_module, "CertificateDetailsDialog", FakeCertDialog)
    assert len(dialog.view_certificate_buttons) == 1
    assert not dialog.view_certificate_buttons[0].icon().isNull()
    assert dialog.view_certificate_buttons[0].accessibleName() != ""
    dialog.view_certificate_buttons[0].click()
    assert created["cert_bytes"] == cert_der
    assert created["parent"] is dialog
    assert created["shown"] is True

    # Export Report button opens ExportReportDialog with the result.
    export_created: dict[str, object] = {}

    class FakeExportDialog:
        def __init__(self, parent=None, validation_result=None):
            export_created["parent"] = parent
            export_created["validation_result"] = validation_result

        def show(self):
            export_created["shown"] = True

    monkeypatch.setattr(validation_module, "ExportReportDialog", FakeExportDialog)
    dialog.export_button.click()
    assert export_created["validation_result"] is result
    assert export_created["parent"] is dialog
    assert export_created["shown"] is True


def test_validation_dialog_mixed_statuses_and_card_icons(qapp):
    invalid_sig = make_signature(
        signer_name="Bob Invalid",
        status=SignatureStatus.INVALID,
        status_message="Document modified",
        signing_time=datetime(2024, 6, 1, 9, 0),
        is_timestamp_valid=False,
        covers_whole_document=False,
    )
    unknown_sig = make_signature(
        signer_name="Carol Unknown",
        status=SignatureStatus.UNKNOWN,
        status_message="Trust unknown",
    )
    indeterminate_sig = make_signature(
        signer_name="Dave Indeterminate",
        status=SignatureStatus.INDETERMINATE,
        status_message="Revocation unknown",
    )
    result = make_result(
        signatures=[make_signature(), invalid_sig, unknown_sig, indeterminate_sig],
        signature_count=4,
        all_valid=False,
    )

    dialog = ValidationDialog(result=result)

    assert dialog.summary_label.text() == "1/4 valid and trusted signatures"
    assert dialog.export_button is not None
    assert len(dialog.signature_cards) == 4

    icons = [card.findChild(QLabel, "signatureStatusIcon") for card in dialog.signature_cards]
    assert all(isinstance(icon, IconLabel) for icon in icons)
    assert [icon.text() for icon in icons] == ["", "", "", ""]
    assert [icon.property("status") for icon in icons] == [
        "valid",
        "invalid",
        "unknown",
        "warning",
    ]
    assert all(icon.accessibleName() != "" for icon in icons)
    assert all(not icon.pixmap().isNull() for icon in icons)
    assert [card.property("status") for card in dialog.signature_cards] == [
        "valid",
        "invalid",
        "unknown",
        "indeterminate",
    ]
    assert dialog.header.title_label.text() == "Signature validation"
    assert dialog.header.subtitle_label.text() == "sample.pdf"
    assert dialog.summary_card.objectName() == "summaryCard"
    assert dialog.summary_chip.objectName() == "statusBadge"
    assert dialog.summary_icon is not None
    assert not dialog.summary_icon.pixmap().isNull()
    assert all(icon.styleSheet() == "" for icon in icons)

    invalid_texts = "\n".join(
        label.text() for label in dialog.signature_cards[1].findChildren(QLabel)
    )
    assert "Bob Invalid" in invalid_texts
    assert "Covers partial revision" in invalid_texts
    # Timestamp not valid: signing time is not displayed on the card.
    assert "01/06/2024 09:00" not in invalid_texts
    # No certificate bytes: no View Certificate button.
    assert dialog.view_certificate_buttons == []


def test_validation_dialog_alias_and_show_helper(qapp, monkeypatch):
    assert ValidationResultDialog is ValidationDialog

    captured: dict[str, object] = {}

    class FakeDialog:
        def __init__(self, parent=None, result=None):
            captured["parent"] = parent
            captured["result"] = result

        def exec(self):
            return 7

    monkeypatch.setattr(validation_module, "ValidationDialog", FakeDialog)
    result = make_result()
    assert show_validation_result(None, result) == 7
    assert captured["result"] is result


# ---------------------------------------------------------------------------
# CertificateDetailsDialog
# ---------------------------------------------------------------------------
def test_format_thumbprint():
    assert format_thumbprint("AABBCC") == "AA:BB:CC"
    assert format_thumbprint("aa:bb:cc") == "aa:bb:cc"
    assert format_thumbprint("") == ""


def test_certificate_details_dialog_requires_input(qapp):
    with pytest.raises(ValueError):
        CertificateDetailsDialog()
    with pytest.raises(ValueError):
        CertificateDetailsDialog(cert_bytes=b"not a certificate")


def test_certificate_details_dialog_tabs_content_and_copy(qapp, cert_der):
    parsed = X509Parser.parse(cert_der)
    dialog = CertificateDetailsDialog(cert_bytes=cert_der)

    assert dialog.windowTitle() == "Certificate Details"
    assert dialog.isModal()
    assert dialog.tabs.count() == 4
    titles = [dialog.tabs.tabText(i) for i in range(4)]
    assert titles == ["General", "Details", "Extensions", "Thumbprints"]

    all_text = "\n".join(label.text() for label in dialog.findChildren(QLabel))
    assert "Test Signer" in all_text
    assert "PDFSigner Test Org" in all_text
    assert "Signing Unit" in all_text
    assert parsed.serial_number in all_text
    assert parsed.serial_number_decimal in all_text
    assert "RSA" in all_text
    assert "SHA256withRSA" in all_text
    assert "Digital Signature" in all_text
    assert "signer@example.com" in all_text
    assert "http://crl.example.com/test.crl" in all_text
    assert "http://ocsp.example.com" in all_text
    assert "Basic Constraints" in all_text
    assert "Critical" in all_text

    expected_sha256 = format_thumbprint(parsed.thumbprint_sha256)
    expected_sha1 = format_thumbprint(parsed.thumbprint_sha1)
    assert ":" in expected_sha256
    assert dialog.header.title_label.text() == "Test Signer"
    assert "Issued by Test Signer" in dialog.header.subtitle_label.text()
    assert dialog.close_button.objectName() == "primaryButton"
    assert dialog.thumbprint_labels["SHA-256"].text() == expected_sha256
    assert dialog.thumbprint_labels["SHA-1"].text() == expected_sha1

    clipboard = QApplication.clipboard()
    for algorithm, button in dialog.copy_buttons.items():
        assert button.objectName() == "iconButton"
        assert button.text() == ""
        assert not button.icon().isNull()
        assert button.toolTip() == "Copy to clipboard"
        assert button.accessibleName() == f"Copy {algorithm} thumbprint"
    assert dialog.close_button.accessibleName() != ""
    dialog.copy_buttons["SHA-256"].click()
    assert clipboard.text() == expected_sha256
    dialog.copy_buttons["SHA-1"].click()
    assert clipboard.text() == expected_sha1


def test_certificate_details_dialog_accepts_preparsed_details(qapp, cert_der):
    parsed = X509Parser.parse(cert_der)
    dialog = CertificateDetailsDialog(cert_details=parsed)
    assert dialog.details is parsed
    assert dialog.thumbprint_labels["SHA-256"].text() == format_thumbprint(parsed.thumbprint_sha256)


# ---------------------------------------------------------------------------
# ExportReportDialog
# ---------------------------------------------------------------------------
def test_export_dialog_defaults_and_validation_errors(qapp, tmp_path):
    dialog = ExportReportDialog(validation_result=None)
    assert dialog.windowTitle() == "Export Validation Report"
    assert dialog.format_combo.accessibleName() != ""
    assert dialog.format_label.buddy() is dialog.format_combo
    assert dialog.output_label.buddy() is dialog.path_edit
    assert not dialog.browse_button.icon().isNull()
    assert not dialog.export_button.icon().isNull()
    assert dialog.cancel_button.accessibleName() != ""
    assert dialog.isModal()
    assert dialog.get_format() == ReportFormat.PDF
    assert dialog.get_output_path() is None
    assert not dialog.was_successful()
    assert not dialog.was_cancelled()
    assert dialog.include_summary_checkbox.isChecked()
    assert dialog.include_details_checkbox.isChecked()
    assert dialog.include_certificate_checkbox.isChecked()

    dialog.set_output_path(tmp_path / "out.pdf")
    assert dialog.export() is False
    assert "No validation result" in dialog.error_label.text()
    assert not dialog.was_successful()

    dialog_no_path = ExportReportDialog(validation_result=make_result())
    assert dialog_no_path.export() is False
    assert "output file location" in dialog_no_path.error_label.text().lower()
    assert not dialog_no_path.was_successful()


def test_export_dialog_csv_json_pdf(qapp, tmp_path, sample_result):
    # CSV
    csv_dialog = ExportReportDialog(validation_result=sample_result)
    assert csv_dialog.header.title_label.text() == "Export validation report"
    csv_dialog.format_combo.setCurrentIndex(1)
    assert csv_dialog.get_format() == ReportFormat.CSV
    csv_path = tmp_path / "report.csv"
    csv_dialog.set_output_path(csv_path)
    assert csv_dialog.get_output_path() == csv_path
    assert csv_dialog.export() is True
    assert csv_dialog.was_successful()
    assert not csv_dialog.was_cancelled()
    assert csv_dialog.export_button.isEnabled() is False
    assert not csv_dialog.error_label.isVisible()
    assert csv_dialog.stack.currentWidget() is csv_dialog._success_page
    assert isinstance(csv_dialog.success_icon, IconLabel)
    assert csv_dialog.success_icon.objectName() == "validationSummaryIcon"
    assert csv_dialog.success_icon.property("status") == "valid"
    assert csv_dialog.success_icon.text() == ""
    assert csv_dialog.success_icon.styleSheet() == ""
    assert not csv_dialog.success_icon.pixmap().isNull()
    assert csv_dialog.success_icon.accessibleName() != ""
    csv_text = csv_path.read_text(encoding="utf-8")
    assert "Filename" in csv_text
    assert "sample.pdf" in csv_text

    # JSON
    json_dialog = ExportReportDialog(validation_result=sample_result)
    json_dialog.set_format(ReportFormat.JSON)
    assert json_dialog.get_format() == ReportFormat.JSON
    json_path = tmp_path / "nested" / "report.json"
    json_dialog.set_output_path(str(json_path))
    assert json_dialog.export() is True
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["metadata"]["total_files"] == 1
    assert data["files"][0]["filename"] == "sample.pdf"

    # PDF
    pdf_dialog = ExportReportDialog(validation_result=sample_result)
    assert pdf_dialog.get_format() == ReportFormat.PDF
    pdf_path = tmp_path / "report.pdf"
    pdf_dialog.set_output_path(pdf_path)
    assert pdf_dialog.export() is True
    assert pdf_dialog.was_successful()
    assert pdf_path.read_bytes().startswith(b"%PDF")


def test_export_dialog_browse_uses_format_filter(qapp, tmp_path, sample_result, monkeypatch):
    calls: list[tuple] = []

    class FakeFileDialog:
        @staticmethod
        def getSaveFileName(parent, caption, directory, file_filter):  # noqa: N802
            calls.append((parent, caption, directory, file_filter))
            return (str(tmp_path / "chosen.csv"), "")

    monkeypatch.setattr(export_module, "QFileDialog", FakeFileDialog)

    dialog = ExportReportDialog(validation_result=sample_result)
    dialog.format_combo.setCurrentIndex(1)
    dialog.browse_button.click()

    assert len(calls) == 1
    assert calls[0][2] == "validation_report.csv"
    assert "*.csv" in calls[0][3]
    assert dialog.get_output_path() == tmp_path / "chosen.csv"


def test_export_dialog_handles_write_failure(qapp, tmp_path, sample_result):
    dialog = ExportReportDialog(validation_result=sample_result)
    dialog.set_output_path(tmp_path)  # A directory, not a writable file.
    assert dialog.export() is False
    assert "Export failed" in dialog.error_label.text()
    assert not dialog.was_successful()


def test_export_dialog_cancel(qapp, sample_result):
    dialog = ExportReportDialog(validation_result=sample_result)
    dialog.cancel_button.click()
    assert dialog.was_cancelled()
    assert not dialog.was_successful()


# ---------------------------------------------------------------------------
# Static hygiene: no inline colors / emoji glyphs in dialog UI modules
# ---------------------------------------------------------------------------
def test_validation_dialog_modules_have_no_inline_colors_or_glyphs():
    dialogs_dir = Path(validation_module.__file__).parent
    names = [
        "validation_dialog.py",
        "export_report_dialog.py",
        "certificate_details_dialog.py",
    ]
    for name in names:
        source = (dialogs_dir / name).read_text(encoding="utf-8")
        assert "setStyleSheet" not in source, f"{name} uses inline styles"
        assert re.search(r"#[0-9A-Fa-f]{6}\b", source) is None, f"{name} has hex colors"
        for glyph in ("❌", "📄", "✓", "⚠", "✗", "→", "○"):
            assert glyph not in source, f"{name} contains glyph {glyph!r}"


def test_validation_dialog_untrusted_signature_details_and_warning_banner(qapp):
    from datetime import UTC

    signature = make_signature(
        signer_name="Untrusted Signer",
        status=SignatureStatus.INTACT_UNTRUSTED,
        status_message="Signature is intact but signer certificate is not trusted",
        trusted=False,
        integrity_ok=True,
        trust_anchor=None,
        trust_problem="NO_CERTIFICATE_CHAIN_FOUND",
        revocation_source=None,
        timestamp_trusted=False,
        is_timestamp_valid=False,
        validation_time=datetime(2026, 1, 1, 12, 30, tzinfo=UTC),
    )
    result = make_result(
        signatures=[signature],
        signature_count=1,
        all_valid=False,
        all_trusted=False,
    )

    dialog = ValidationDialog(result=result)

    assert dialog.state == "signatures"
    assert dialog.summary_label is not None
    text = dialog.summary_label.text()
    assert "All signatures are valid" not in text
    assert "0/1 valid and trusted signatures" == text
    assert dialog.summary_chip is not None
    assert dialog.summary_chip.text() == "Untrusted"
    assert dialog.summary_chip.property("status") == "warning"
    assert dialog.summary_card is not None
    assert dialog.summary_card.property("status") == "warning"

    card = dialog.signature_cards[0]
    texts = "\n".join(label.text() for label in card.findChildren(QLabel))
    assert "Intact, untrusted signer" in texts
    assert "not trusted" in texts
    assert "Trust problem: NO_CERTIFICATE_CHAIN_FOUND" in texts
    assert "Revocation source: revocation not checked" in texts
    assert "Timestamp: not trusted" in texts
    assert "Validation time: 01/01/2026 12:30" in texts
    headline = card.findChild(QLabel, "signatureStatusHeadline")
    assert headline is not None
    assert headline.text() == "Intact, untrusted signer"

    icon = card.findChild(QLabel, "signatureStatusIcon")
    assert isinstance(icon, IconLabel)
    assert icon.property("status") == "warning"
    assert card.property("status") == "intact_untrusted"


@pytest.mark.parametrize(
    ("status", "headline", "icon_status"),
    [
        (SignatureStatus.REVOKED, "Revoked", "invalid"),
        (SignatureStatus.EXPIRED, "Expired", "warning"),
        (SignatureStatus.INVALID, "Modified or invalid", "invalid"),
        (SignatureStatus.INDETERMINATE, "Validation indeterminate", "warning"),
        (SignatureStatus.VALID, "Valid & trusted", "valid"),
    ],
)
def test_validation_dialog_status_mapping(qapp, status, headline, icon_status):
    signature = make_signature(
        status=status,
        status_message=f"Message for {status.value}",
        trusted=status == SignatureStatus.VALID,
        integrity_ok=status not in (SignatureStatus.INVALID,),
        timestamp_trusted=status == SignatureStatus.VALID,
        is_timestamp_valid=status == SignatureStatus.VALID,
    )
    result = make_result(
        signatures=[signature],
        signature_count=1,
        all_valid=status == SignatureStatus.VALID,
        all_trusted=status == SignatureStatus.VALID,
    )
    dialog = ValidationDialog(result=result)
    card = dialog.signature_cards[0]
    headline_label = card.findChild(QLabel, "signatureStatusHeadline")
    assert headline_label is not None
    assert headline_label.text() == headline
    icon = card.findChild(QLabel, "signatureStatusIcon")
    assert isinstance(icon, IconLabel)
    assert icon.property("status") == icon_status
    assert card.property("status") == status.value


def test_validation_dialog_shows_anchor_fingerprint_and_trusted_timestamp(qapp, cert_der):
    from datetime import UTC

    signature = make_signature(
        certificate_bytes=cert_der,
        status=SignatureStatus.VALID,
        trusted=True,
        integrity_ok=True,
        trust_anchor="CN=Test Root CA",
        trust_problem=None,
        revocation_source="DSS CRL",
        timestamp_trusted=True,
        is_timestamp_valid=True,
        validation_time=datetime(2026, 2, 3, 9, 15, tzinfo=UTC),
    )
    result = make_result(
        signatures=[signature],
        signature_count=1,
        all_valid=True,
        all_trusted=True,
    )
    dialog = ValidationDialog(result=result)
    texts = "\n".join(label.text() for label in dialog.signature_cards[0].findChildren(QLabel))
    assert "Trust anchor: CN=Test Root CA" in texts
    assert "Certificate fingerprint (SHA-256):" in texts
    assert "Revocation source: DSS CRL" in texts
    assert "Timestamp: trusted" in texts
    assert "Validation time: 03/02/2026 09:15" in texts
    assert dialog.summary_label.text() == "All signatures are valid and trusted (1)"
    assert dialog.summary_chip.text() == "Valid"


def test_validation_dialog_renders_document_timestamps(qapp):
    from datetime import UTC

    from pdfsigner.core.validator.validator_types import DocumentTimestampValidation

    doc_ts = DocumentTimestampValidation(
        field_name="Timestamp1",
        signing_time=datetime(2026, 1, 2, 10, 0, tzinfo=UTC),
        valid=True,
        intact=True,
        trusted=True,
        status=SignatureStatus.VALID,
        message="Valid and trusted document timestamp",
        validation_time=datetime(2026, 1, 2, 10, 1, tzinfo=UTC),
    )
    result = make_result(
        signatures=[make_signature(trusted=True, timestamp_trusted=True)],
        signature_count=1,
        all_valid=True,
        all_trusted=True,
        document_timestamps=[doc_ts],
    )
    dialog = ValidationDialog(result=result)
    assert len(dialog.document_timestamp_cards) == 1
    card = dialog.document_timestamp_cards[0]
    assert card.objectName() == "documentTimestampCard"
    assert card.property("status") == "valid"
    texts = "\n".join(label.text() for label in card.findChildren(QLabel))
    assert "Document timestamp: Timestamp1" in texts
    assert "Valid & trusted" in texts
    assert "Valid and trusted document timestamp" in texts
    assert "Timestamp: trusted" in texts
    assert "Validation time: 02/01/2026 10:01" in texts


def test_validation_dialog_requires_all_trusted_for_success_banner(qapp):
    signature = make_signature(
        status=SignatureStatus.VALID,
        trusted=True,
        integrity_ok=True,
        timestamp_trusted=True,
    )
    not_trusted_result = make_result(
        signatures=[signature],
        all_valid=True,
        all_trusted=False,
    )
    dialog = ValidationDialog(result=not_trusted_result)
    assert dialog.summary_chip is not None
    assert dialog.summary_chip.text() != "Valid"
    assert "All signatures are valid" not in dialog.summary_label.text()
    assert dialog.summary_card is not None
    assert dialog.summary_card.property("status") == "warning"

    trusted_result = make_result(
        signatures=[signature],
        all_valid=True,
        all_trusted=True,
    )
    trusted_dialog = ValidationDialog(result=trusted_result)
    assert trusted_dialog.summary_chip.text() == "Valid"
    assert trusted_dialog.summary_label.text() == "All signatures are valid and trusted (1)"


def test_validation_dialog_document_timestamp_only_unsigned_displays_cards(qapp):
    from datetime import UTC

    from pdfsigner.core.validator.validator_types import DocumentTimestampValidation

    doc_ts = DocumentTimestampValidation(
        field_name="ArchiveTimestamp1",
        signing_time=datetime(2026, 1, 2, 10, 0, tzinfo=UTC),
        valid=True,
        intact=True,
        trusted=True,
        status=SignatureStatus.VALID,
        message="Valid and trusted document timestamp",
        validation_time=datetime(2026, 1, 2, 10, 1, tzinfo=UTC),
    )
    result = ValidationResult(
        file_path=Path("/documents/timestamp-only.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=True,
        all_trusted=False,
        signatures=[],
        document_timestamps=[doc_ts],
    )
    dialog = ValidationDialog(result=result)
    assert dialog.state == "unsigned"
    assert dialog.unsigned_label is not None
    assert len(dialog.document_timestamp_cards) == 1
    texts = "\n".join(
        label.text() for label in dialog.document_timestamp_cards[0].findChildren(QLabel)
    )
    assert "Document timestamp: ArchiveTimestamp1" in texts
    assert "Valid & trusted timestamp" in texts


def test_validation_dialog_document_timestamp_untrusted_uses_timestamp_wording(qapp):
    from datetime import UTC

    from pdfsigner.core.validator.validator_types import DocumentTimestampValidation

    doc_ts = DocumentTimestampValidation(
        field_name="Timestamp1",
        signing_time=datetime(2026, 1, 2, 10, 0, tzinfo=UTC),
        valid=True,
        intact=True,
        trusted=False,
        status=SignatureStatus.INTACT_UNTRUSTED,
        message="Document timestamp is intact but timestamp authority is not trusted",
        validation_time=datetime(2026, 1, 2, 10, 1, tzinfo=UTC),
    )
    result = make_result(
        signatures=[make_signature(trusted=True)],
        signature_count=1,
        all_valid=True,
        all_trusted=True,
        document_timestamps=[doc_ts],
    )
    dialog = ValidationDialog(result=result)
    card = dialog.document_timestamp_cards[0]
    assert card.property("status") == "intact_untrusted"
    texts = "\n".join(label.text() for label in card.findChildren(QLabel))
    assert "Intact, untrusted timestamp" in texts
    assert "Document timestamp: Timestamp1" in texts
    assert "Timestamp: not trusted" in texts
    assert "signer" not in texts.lower()
    icon = card.findChild(QLabel, "signatureStatusIcon")
    assert isinstance(icon, IconLabel)
    assert icon.property("status") == "warning"


def test_validation_status_labels_localized_spanish(qapp):
    from pdfsigner import i18n
    from pdfsigner.gui.dialogs.validation_dialog import (
        document_timestamp_status_label,
        signature_status_label,
    )

    previous = i18n._current_translation
    try:
        i18n.set_language("es")
        assert signature_status_label(SignatureStatus.INTACT_UNTRUSTED) == (
            "Íntegra, firmante no confiable"
        )
        assert signature_status_label(SignatureStatus.UNKNOWN) == ("Estado de firma desconocido")
        assert document_timestamp_status_label(SignatureStatus.INTACT_UNTRUSTED) == (
            "Íntegro, sello de tiempo no confiable"
        )
        assert i18n._("Needs review") == "Requiere revisión"
    finally:
        i18n._current_translation = previous
